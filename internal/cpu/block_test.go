package cpu

import (
	"bytes"
	"fmt"
	"testing"

	"winemu/internal/mem"
)

const (
	tCode = 0x400000
	tData = 0x500000 // 64 KiB data region; tData+0x10000 is unmapped
)

// tMachine builds a CPU with code at tCode and a zeroed data region.
func tMachine(t testing.TB, eng Engine, code []byte, setup func(c *CPU)) *CPU {
	t.Helper()
	m := mem.New()
	if _, err := m.Map(tCode, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "code"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Map(tData, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "data"); err != nil {
		t.Fatal(err)
	}
	m.Write(tCode, code)
	c := New(m)
	c.Engine = eng
	c.RIP = tCode
	c.R[RSP] = tData + 0x8000
	c.Hyper = func(c *CPU, idx uint32) {
		switch idx {
		case 0:
			c.Stop = true
		case 1: // Go-side store into guest memory (like an API writing code)
			c.Mem.W8(c.R[RDI], uint8(c.R[RSI]))
		case 2: // VirtualFree(MEM_RELEASE) of the chunk at rdi
			c.Mem.Unmap(c.R[RDI])
		case 3: // decommit + recommit of the chunk at rdi (reads as zero)
			c.Mem.Zero(c.R[RDI], mem.ChunkSize)
		}
	}
	if setup != nil {
		setup(c)
	}
	return c
}

type outcome struct {
	R             [16]uint64
	RIP, Flags    uint64
	ICount        uint64
	X             [16]Vec
	MXCSR         uint32
	data          []byte
	code          []byte // the code chunk (self-modifying code)
	shared        []byte // every shared-section view, in address order
	panicked      string
	stopped       bool
	ip0           uint64
	faultAddr     uint64
	excCode       uint32
	excAddr       uint64
	excRestoreRIP uint64
}

func runOutcome(c *CPU, n int) (o outcome) {
	defer func() { o = outcomeOf(c, recover()) }()
	c.Run(n)
	return
}

// outcomeOf is c's outcome after a run that panicked with r (nil: none).
func outcomeOf(c *CPU, r any) (o outcome) {
	o.R, o.RIP, o.Flags, o.ICount, o.X, o.MXCSR = c.R, c.RIP, c.Flags, c.ICount, c.X, c.MXCSR
	o.data = c.Mem.ReadBytes(tData, mem.ChunkSize)
	o.code = c.Mem.ReadBytes(tCode, mem.ChunkSize)
	for _, rg := range c.Mem.Regions() {
		if rg.Section != nil {
			o.shared = append(o.shared, c.Mem.ReadBytes(rg.Base, int(rg.Size))...)
		}
	}
	o.stopped = c.Stop
	if r != nil {
		o.ip0 = c.IP0
		switch v := r.(type) {
		case *mem.Fault:
			o.panicked = "fault"
			o.faultAddr = v.Addr
		case *Exception:
			o.panicked = "exception"
			o.excCode, o.excAddr = v.Code, v.Addr
		default:
			o.panicked = fmt.Sprint(r)
		}
	}
	return o
}

func diffOutcome(a, b outcome) string {
	var s string
	for i := range a.R {
		if a.R[i] != b.R[i] {
			s += fmt.Sprintf(" R%d %#x/%#x", i, a.R[i], b.R[i])
		}
	}
	if a.RIP != b.RIP && a.panicked == "" {
		s += fmt.Sprintf(" RIP %#x/%#x", a.RIP, b.RIP)
	}
	if a.Flags != b.Flags {
		s += fmt.Sprintf(" Flags %#x/%#x", a.Flags, b.Flags)
	}
	if a.ICount != b.ICount || a.stopped != b.stopped {
		s += fmt.Sprintf(" ICount %d/%d stop %v/%v", a.ICount, b.ICount, a.stopped, b.stopped)
	}
	if a.X != b.X {
		s += " XMM"
	}
	if a.MXCSR != b.MXCSR {
		s += fmt.Sprintf(" MXCSR %#x/%#x", a.MXCSR, b.MXCSR)
	}
	if !bytes.Equal(a.data, b.data) {
		s += " memory"
	}
	if !bytes.Equal(a.code, b.code) {
		s += " code memory"
	}
	if !bytes.Equal(a.shared, b.shared) {
		s += " shared memory"
	}
	if a.panicked != b.panicked || a.ip0 != b.ip0 || a.faultAddr != b.faultAddr || a.excCode != b.excCode || a.excAddr != b.excAddr {
		s += fmt.Sprintf(" panic %q@%#x(%#x %#x) / %q@%#x(%#x %#x)", a.panicked, a.ip0, a.faultAddr, a.excCode, b.panicked, b.ip0, b.faultAddr, b.excCode)
	}
	return s
}

// both runs code with the reference and the block engine and compares.
func both(t *testing.T, name string, code []byte, setup func(c *CPU), n int) outcome {
	t.Helper()
	ref := runOutcome(tMachine(t, EngineInterp, code, setup), n)
	for _, eng := range []Engine{EngineBlock, EngineCheck} {
		got := runOutcome(tMachine(t, eng, code, setup), n)
		if d := diffOutcome(ref, got); d != "" {
			t.Errorf("%s (engine %v): ref/new differ:%s", name, eng, d)
		}
	}
	if jitEngine != nil && !raceOn { // under race: the executor's own tests run EngineJIT
		if d := diffOutcome(ref, runJITOutcome(tMachine(t, EngineJIT, code, setup), n)); d != "" {
			t.Errorf("%s (engine jit): ref/new differ:%s", name, d)
		}
	}
	return ref
}

func stop() []byte { return []byte{0x0F, 0x04, 0, 0, 0, 0} }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestBlockLoopMatchesInterp(t *testing.T) {
	// rcx = 100; loop: add rax, rcx; mov [rbx+rcx*8], rax; dec rcx; jnz loop; stop
	code := cat([]byte{0x48, 0xC7, 0xC1, 100, 0, 0, 0},
		[]byte{0x48, 0x01, 0xC8, 0x48, 0x89, 0x04, 0xCB, 0x48, 0xFF, 0xC9, 0x75, 0xF4}, stop())
	setup := func(c *CPU) { c.R[RBX] = tData }
	r := both(t, "loop", code, setup, 1<<20)
	if r.R[RAX] != 5050 || !r.stopped {
		t.Fatalf("reference result rax=%d stopped=%v", r.R[RAX], r.stopped)
	}
	// slice budgets that cut the loop at every position
	for n := 1; n < 40; n++ {
		both(t, fmt.Sprintf("loop budget %d", n), code, setup, n)
	}
}

func TestBlockFaultIsPrecise(t *testing.T) {
	// mov rax, 1; mov rcx, [rbx] (faults: rbx unmapped); mov rdx, 2
	code := cat([]byte{0x48, 0xC7, 0xC0, 1, 0, 0, 0, 0x48, 0x8B, 0x0B, 0x48, 0xC7, 0xC2, 2, 0, 0, 0}, stop())
	r := both(t, "fault", code, func(c *CPU) { c.R[RBX] = tData + mem.ChunkSize }, 100)
	if r.panicked != "fault" || r.ip0 != tCode+7 {
		t.Fatalf("reference: %+v", r)
	}
	// div by zero raises a CPU exception at the instruction
	code = cat([]byte{0x48, 0xFF, 0xC0, 0x48, 0xF7, 0xF1}, stop()) // inc rax; div rcx
	both(t, "div0", code, nil, 100)
}

func TestBlockSelfModifyingCode(t *testing.T) {
	// The store patches the immediate of the very next instruction (same block):
	//   mov byte [rip+1], 7 ; mov eax, imm32(=1) ; stop      -> eax must be 7
	code := cat([]byte{0xC6, 0x05, 0x01, 0, 0, 0, 7}, []byte{0xB8, 1, 0, 0, 0}, stop())
	r := both(t, "smc same block", code, nil, 100)
	if r.R[RAX] != 7 {
		t.Fatalf("reference eax=%d", r.R[RAX])
	}
	// Go-side store from a hypercall into code that already ran once.
	//   loop: mov eax, imm32 ; hyper 1 (writes [rdi]=sil) ; dec ecx ; jnz loop ; stop
	code = cat([]byte{0xB8, 1, 0, 0, 0}, []byte{0x0F, 0x04, 1, 0, 0, 0}, []byte{0xFF, 0xC9, 0x75, 0xF1}, stop())
	setup := func(c *CPU) { c.R[RCX] = 2; c.R[RDI] = tCode + 1; c.R[RSI] = 9 }
	r = both(t, "smc from Go", code, setup, 100)
	if r.R[RAX] != 9 {
		t.Fatalf("reference eax=%d", r.R[RAX])
	}
}

func TestBlockStopAndICount(t *testing.T) {
	code := cat([]byte{0x90, 0x90}, stop(), []byte{0x90})
	r := both(t, "stop", code, nil, 1000)
	if !r.stopped || r.ICount != 3 {
		t.Fatalf("reference icount=%d stopped=%v", r.ICount, r.stopped)
	}
}

func TestBlockCallRetAndRipRelative(t *testing.T) {
	// call f; mov [rip+0x100], rax ; stop ; f: lea rax, [rip-5] ; push rax ; pop rcx ; ret
	code := cat([]byte{0xE8, 0x0D, 0, 0, 0}, []byte{0x48, 0x89, 0x05, 0x00, 0x01, 0, 0}, stop(),
		[]byte{0x48, 0x8D, 0x05, 0xFB, 0xFF, 0xFF, 0xFF, 0x50, 0x59, 0xC3})
	both(t, "call/ret", code, nil, 100)
}

// A jump to a low unmapped address right after the fetch cache was reset
// must raise an access violation, not a Go nil dereference (pre-existing
// interpreter bug: codeBase = ^0 made RIP < 64 KiB hit the nil chunk).
func TestLowRipFaultsAfterInvalidate(t *testing.T) {
	for _, eng := range []Engine{EngineInterp, EngineBlock, EngineCheck} {
		c := tMachine(t, eng, []byte{0x90}, nil)
		c.InvalidateCode()
		c.RIP = 0x10
		o := runOutcome(c, 10)
		if o.panicked != "fault" || o.faultAddr != 0x10 {
			t.Errorf("engine %v: %q fault at %#x", eng, o.panicked, o.faultAddr)
		}
	}
}

// LEA with a register operand is #UD (pre-existing interpreter bug: it
// loaded the stale effective address of the previous instruction).
func TestLeaRegisterOperandIsUD(t *testing.T) {
	// mov rax, [rbx+8] ; lea ecx, edx (8D CA)
	code := cat([]byte{0x48, 0x8B, 0x43, 0x08, 0x8D, 0xCA}, stop())
	r := both(t, "lea reg", code, func(c *CPU) { c.R[RBX] = tData }, 10)
	if r.panicked != "exception" || r.excCode != ExcIllegalInstr || r.ip0 != tCode+4 || r.R[RCX] != 0 {
		t.Fatalf("reference: %q code %#x at %#x rcx=%#x", r.panicked, r.excCode, r.ip0, r.R[RCX])
	}
}

// tExtra is an extra RWX chunk mapped by mapExtra.
const tExtra = 0x600000

func mapExtra(t *testing.T) func(c *CPU) {
	return func(c *CPU) {
		if _, err := c.Mem.Map(tExtra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
			t.Fatal(err)
		}
		c.R[RBX], c.R[RDI], c.R[RAX] = tExtra+0x100, tExtra, 0x1234
	}
}

// Chunks the CPU's cache holds must not be used after API code unmapped or
// decommitted them (the cache is revalidated after every hypercall).
func TestCacheRevalidatedAfterHypercall(t *testing.T) {
	// mov [rbx], rax ; mov rcx, [rbx] ; hyper 2 (unmap) ; mov rdx, [rbx] (faults)
	code := cat([]byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B}, []byte{0x0F, 0x04, 2, 0, 0, 0}, []byte{0x48, 0x8B, 0x13}, stop())
	r := both(t, "unmap", code, mapExtra(t), 100)
	if r.panicked != "fault" || r.faultAddr != tExtra+0x100 || r.R[RCX] != 0x1234 {
		t.Fatalf("reference: %q at %#x rcx=%#x", r.panicked, r.faultAddr, r.R[RCX])
	}
	// ... ; hyper 3 (decommit) ; mov rdx, [rbx] (0) ; mov [rbx], rax ; mov rsi, [rbx]
	code = cat([]byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B}, []byte{0x0F, 0x04, 3, 0, 0, 0},
		[]byte{0x48, 0x8B, 0x13, 0x48, 0x89, 0x03, 0x48, 0x8B, 0x33}, stop())
	r = both(t, "decommit", code, mapExtra(t), 100)
	if r.panicked != "" || r.R[RDX] != 0 || r.R[RSI] != 0x1234 {
		t.Fatalf("reference: %q rdx=%#x rsi=%#x", r.panicked, r.R[RDX], r.R[RSI])
	}
}

// A chunk cached for stores that then gets decoded code (WatchCode drops it
// from the store table) must no longer take the store fast path.
func TestCacheRevalidatedAfterDecode(t *testing.T) {
	// at tCode: mov [rbx], al (caches the extra chunk for stores) ; jmp rdi
	// at tExtra: mov byte [rip+1], 7 ; mov eax, imm32(=1) ; stop  -> eax = 7
	code := []byte{0x88, 0x03, 0xFF, 0xE7}
	setup := func(c *CPU) {
		mapExtra(t)(c)
		c.Mem.Write(tExtra, cat([]byte{0xC6, 0x05, 0x01, 0, 0, 0, 7}, []byte{0xB8, 1, 0, 0, 0}, stop()))
	}
	r := both(t, "store then decode", code, setup, 100)
	if r.R[RAX] != 7 || !r.stopped {
		t.Fatalf("reference eax=%d stopped=%v", r.R[RAX], r.stopped)
	}
}

// A chunk unmapped between two Run calls (another thread's API call, or
// another process under the run lock) must not be served from the cache
// filled in the earlier slice: Run revalidates on entry.
func TestCacheRevalidatedAtRunEntry(t *testing.T) {
	// mov [rbx], rax ; mov rcx, [rbx] | mov rdx, [rbx] ; mov [rbx], rax
	code := []byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B, 0x48, 0x8B, 0x13, 0x48, 0x89, 0x03}
	for _, eng := range []Engine{EngineInterp, EngineBlock, EngineCheck} {
		for _, second := range []struct {
			name string
			skip uint64 // bytes of the second slice's first instruction to skip
		}{{"load", 0}, {"store", 3}} {
			c := tMachine(t, eng, code, mapExtra(t))
			c.Run(2)
			if c.R[RCX] != 0x1234 {
				t.Fatalf("%v: first slice rcx=%#x", eng, c.R[RCX])
			}
			c.Mem.Unmap(tExtra)
			c.RIP += second.skip
			o := runOutcome(c, 1)
			if o.panicked != "fault" || o.faultAddr != tExtra+0x100 {
				t.Errorf("%v %s after unmap: %q at %#x, want a fault at %#x",
					eng, second.name, o.panicked, o.faultAddr, tExtra+0x100)
			}
		}
	}
}

// When the slice ends inside a block (block longer than the remaining
// budget) the reference finishes the slice; a side exit taken there can reach
// a hypercall that sets Stop, and the slice must end right after it, as in
// the reference Run (fuzz seed 202 case 4781: refSteps ignored Stop and ran
// on into the following bytes).
func TestBlockStopInsideBudgetCut(t *testing.T) {
	// jge +4 (taken) skips into: mov esi, imm ; std ; mov esi, imm ; adc cl, dl ; ds hyper 0 ; add [rax], al ...
	fuzzCase := []byte{0x66, 0x47, 0x69, 0xe6, 0x34, 0x01, 0x98, 0xf0, 0xd8, 0xd4, 0x7d, 0x04, 0x66, 0x66, 0x4b, 0xbc,
		0x3e, 0xbe, 0xf7, 0x2e, 0x44, 0xc3, 0xfd, 0xbe, 0xb3, 0x97, 0x28, 0x98, 0x10, 0xd1, 0x3e, 0x0f, 0x04, 0, 0, 0, 0}
	for _, n := range []int{8, 9, 10, 29} {
		r := both(t, fmt.Sprintf("fuzz case budget %d", n), fuzzCase, nil, n)
		if n >= 9 && (!r.stopped || r.ICount != 9 || r.panicked != "" || r.RIP != tCode+0x25) {
			t.Fatalf("reference budget %d: stopped=%v icount=%d panic=%q rip=%#x", n, r.stopped, r.ICount, r.panicked, r.RIP)
		}
	}
	// lead ; jz target ; 30 x inc rcx ; target: k x inc rdx ; hyper 0 ; mov rax, [0] (faults)
	incs := bytes.Repeat([]byte{0x48, 0xFF, 0xC1}, 30)
	for _, lead := range []struct {
		name  string
		code  []byte // sets ZF (or nothing: ZF comes from the setup)
		count int
	}{{"jcc", nil, 0}, {"fused test+jz", []byte{0x48, 0x85, 0xC0}, 1}} {
		for _, k := range []int{0, 1, 5} {
			code := cat(lead.code, []byte{0x74, byte(len(incs))}, incs, bytes.Repeat([]byte{0x48, 0xFF, 0xC2}, k),
				stop(), []byte{0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0})
			setup := func(c *CPU) { c.R[RAX] = 0; c.Flags |= 0x40 }
			stopAt := lead.count + 1 + k + 1
			for _, n := range []int{stopAt - 1, stopAt, stopAt + 1, stopAt + 10} {
				r := both(t, fmt.Sprintf("%s k=%d budget %d", lead.name, k, n), code, setup, n)
				if n >= stopAt && (!r.stopped || r.ICount != uint64(stopAt) || r.panicked != "") {
					t.Fatalf("reference %s k=%d budget %d: stopped=%v icount=%d panic=%q", lead.name, k, n, r.stopped, r.ICount, r.panicked)
				}
			}
		}
	}
}

// The empty fetch cache must not serve the 64 KiB of RIPs its sentinel base
// matches (fuzz seed 202 case 4871: jmp r9 to 1<<63 indexed the nil chunk on
// a CPU whose reference fetch cache was still empty).
func TestNonCanonicalRipFaults(t *testing.T) {
	for _, rip := range []uint64{noCode - 1, noCode, noCode + 0x10, noCode + mem.ChunkSize - 1, noCode + mem.ChunkSize} {
		for _, eng := range []Engine{EngineInterp, EngineBlock, EngineCheck} {
			c := tMachine(t, eng, []byte{0x90}, nil)
			c.RIP = rip
			if o := runOutcome(c, 10); o.panicked != "fault" || o.faultAddr != rip {
				t.Errorf("engine %v rip %#x: %q fault at %#x", eng, rip, o.panicked, o.faultAddr)
			}
		}
		// jmp r9 ; stop
		r := both(t, fmt.Sprintf("jmp r9 to %#x", rip), cat([]byte{0x41, 0xFF, 0xE1}, stop()),
			func(c *CPU) { c.R[R9] = rip }, 10)
		if r.panicked != "fault" || r.faultAddr != rip {
			t.Errorf("reference jmp r9 to %#x: %q fault at %#x", rip, r.panicked, r.faultAddr)
		}
	}
}

// SSE instructions that take a register operand only are #UD with a memory
// ModRM (pre-existing interpreter bug: they read the stale rm of the last
// instruction the interpreter decoded, which differs between engines; fuzz
// seed 200 case 717, 0F 50 3A).
func TestSSERegisterOnlyMemoryFormIsUD(t *testing.T) {
	for _, tc := range []struct {
		name  string
		op    []byte // up to the ModRM byte
		imm   []byte
		shift bool // ModRM.reg is an opcode extension (2: a valid shift)
	}{
		{"movmskps", []byte{0x0F, 0x50}, nil, false},
		{"movmskpd", []byte{0x66, 0x0F, 0x50}, nil, false},
		{"pextrw", []byte{0x66, 0x0F, 0xC5}, []byte{1}, false},
		{"psrlw imm", []byte{0x66, 0x0F, 0x71}, []byte{1}, true},
		{"psrad imm", []byte{0x66, 0x0F, 0x72}, []byte{1}, true},
		{"psrlq imm", []byte{0x66, 0x0F, 0x73}, []byte{1}, true},
		{"pmovmskb", []byte{0x66, 0x0F, 0xD7}, nil, false},
		{"maskmovdqu", []byte{0x66, 0x0F, 0xF7}, nil, false},
	} {
		reg := byte(7) // edi
		if tc.shift {
			reg = 2
		}
		for _, mod := range []byte{0, 1, 3} { // [rdx], [rdx+8], xmm2
			modrm := mod<<6 | reg<<3 | 2
			disp := []byte(nil)
			if mod == 1 {
				disp = []byte{8}
			}
			// test ebx, esi ; op ; stop
			code := cat([]byte{0x85, 0xF3}, tc.op, []byte{modrm}, disp, tc.imm, stop())
			setup := func(c *CPU) { c.R[RDX], c.R[RDI] = tData, tData+0x100; c.X[2][15] = 0x80 }
			r := both(t, fmt.Sprintf("%s mod %d", tc.name, mod), code, setup, 10)
			if ud := r.panicked == "exception" && r.excCode == ExcIllegalInstr && r.ip0 == tCode+2; ud != (mod != 3) {
				t.Errorf("reference %s mod %d: %q code %#x at %#x", tc.name, mod, r.panicked, r.excCode, r.ip0)
			}
		}
	}
}

// Memory-only instructions are #UD with a register ModRM, and RDRAND/RDSEED
// (register only) with a memory one. MOVBE and CMPXCHG8B/16B used the stale
// ea, RDRAND/RDSEED the stale rm of the last instruction the interpreter
// decoded (which differs between engines); the others silently ran as a
// register move or a no-op.
func TestMemoryOnlyRegisterFormIsUD(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   []byte // up to the ModRM byte
		reg  byte   // ModRM.reg
		mem  bool   // memory only (else register only)
	}{
		{"movlps store", []byte{0x0F, 0x13}, 7, true},
		{"movlpd store", []byte{0x66, 0x0F, 0x13}, 7, true},
		{"movhps store", []byte{0x0F, 0x17}, 7, true},
		{"movntps", []byte{0x0F, 0x2B}, 7, true},
		{"movntdq", []byte{0x66, 0x0F, 0xE7}, 7, true},
		{"lddqu", []byte{0xF2, 0x0F, 0xF0}, 7, true},
		{"movnti", []byte{0x0F, 0xC3}, 7, true},
		{"movntdqa", []byte{0x66, 0x0F, 0x38, 0x2A}, 7, true},
		{"movbe load", []byte{0x0F, 0x38, 0xF0}, 7, true},
		{"movbe store", []byte{0x0F, 0x38, 0xF1}, 7, true},
		{"cmpxchg8b", []byte{0x0F, 0xC7}, 1, true},
		{"cmpxchg16b", []byte{0x48, 0x0F, 0xC7}, 1, true},
		{"rdrand", []byte{0x0F, 0xC7}, 6, false},
		{"rdseed", []byte{0x0F, 0xC7}, 7, false},
	} {
		for _, mod := range []byte{0, 1, 3} { // [rdx], [rdx+16], register 2
			if !tc.mem && mod == 3 {
				continue // time dependent
			}
			disp := []byte(nil)
			if mod == 1 {
				disp = []byte{16}
			}
			// mov eax, [rdx] ; op ; stop
			code := cat([]byte{0x8B, 0x02}, tc.op, []byte{mod<<6 | tc.reg<<3 | 2}, disp, stop())
			setup := func(c *CPU) { c.R[RDX], c.R[RDI] = tData, 0x1122334455667788; c.X[7][3] = 0x80 }
			r := both(t, fmt.Sprintf("%s mod %d", tc.name, mod), code, setup, 10)
			if ud := r.panicked == "exception" && r.excCode == ExcIllegalInstr && r.ip0 == tCode+2; ud != ((mod == 3) == tc.mem) {
				t.Errorf("reference %s mod %d: %q code %#x at %#x", tc.name, mod, r.panicked, r.excCode, r.ip0)
			}
			if r.panicked != "" && (r.RIP != tCode+2 || r.R[RDX] != tData || r.R[RDI] != 0x1122334455667788) {
				t.Errorf("reference %s mod %d: state changed by the faulting instruction: rip %#x", tc.name, mod, r.RIP)
			}
		}
	}
}
