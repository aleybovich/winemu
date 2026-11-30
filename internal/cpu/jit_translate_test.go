package cpu_test

// Tests of the native translator (internal/jit, plan-jit.md J2b) under the
// checkjit checker and against the reference interpreter.

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

func newExec(t *testing.T, size int) *jit.Executor {
	t.Helper()
	if !jit.Available {
		t.Skip("JIT unavailable on this host")
	}
	x, err := jit.NewExecutor(size)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// setups give registers with high bits set (also RSP and R8–R15) and both
// CF values.
func setups() []func(c *cpu.CPU) {
	var fs []func(c *cpu.CPU)
	for s := range int64(6) {
		fs = append(fs, func(c *cpu.CPU) {
			r := rand.New(rand.NewSource(s))
			for i := range c.R {
				switch r.Intn(4) {
				case 0:
					c.R[i] = r.Uint64()
				case 1:
					c.R[i] = 0xFFFFFFFF_00000000 | uint64(r.Intn(4))
				case 2:
					c.R[i] = 0x80000000_7FFFFFFF + uint64(r.Intn(3))
				default:
					c.R[i] = uint64(r.Intn(3)) - 1
				}
			}
			c.Flags = 0x202 | uint64(s&1)*cpu.FlagCF | uint64(s&2)<<10 // CF, OF
		})
	}
	return fs
}

func hexBytes(s string) []byte {
	var b []byte
	for _, f := range strings.Fields(s) {
		var v byte
		if _, err := fmt.Sscanf(f, "%02x", &v); err != nil {
			panic(f)
		}
		b = append(b, v)
	}
	return b
}

// One case per supported kind and the edge cases: each runs as the first
// op of its block (so it is translated), followed by the stop hypercall.
func TestJITKinds(t *testing.T) {
	x := newExec(t, 1<<20)
	cases := []struct {
		kind cpu.OpKind
		code string
	}{
		{cpu.KindMovRR64, "48 89 c8"}, // mov rax, rcx
		{cpu.KindMovRR64, "49 89 e1"}, // mov r9, rsp
		{cpu.KindMovRR64, "4d 89 fe"}, // mov r14, r15
		{cpu.KindMovRR32, "89 c8"},    // mov eax, ecx
		{cpu.KindMovRR32, "45 89 d3"}, // mov r11d, r10d
		{cpu.KindMovRR32, "89 c0"},    // mov eax, eax (zero-extends)
		{cpu.KindMovRI64, "48 b8 88 77 66 55 44 33 22 11"},
		{cpu.KindMovRI64, "48 c7 c4 f0 ff ff ff"},  // mov rsp, -16
		{cpu.KindMovRI32, "41 b8 ff ff ff ff"},     // mov r8d, -1
		{cpu.KindLea64, "48 8d 44 cb f0"},          // lea rax, [rbx+rcx*8-0x10]
		{cpu.KindLea64, "4f 8d 94 63 ff ff ff 7f"}, // lea r10, [r11+r12*2+0x7fffffff]
		{cpu.KindLea64, "48 8d 04 8d 00 01 00 00"}, // lea rax, [rcx*4+0x100] (no base)
		{cpu.KindLea64, "48 8d 05 10 00 00 00"},    // lea rax, [rip+0x10]
		{cpu.KindLea64, "4a 8d 04 2c"},             // lea rax, [rsp+r13]
		{cpu.KindLea32, "8d 04 0b"},                // lea eax, [rbx+rcx]
		{cpu.KindLea32, "8d 84 c8 00 00 00 80"},    // lea eax, [rax+rcx*8-0x80000000]
		{cpu.KindLea32, "8d 05 f0 ff ff ff"},       // lea eax, [rip-0x10]
		{cpu.KindLea64B, "48 8d 43 08"},            // lea rax, [rbx+8]
		{cpu.KindLea64B, "48 8d 64 24 f8"},         // lea rsp, [rsp-8]
		{cpu.KindLea64B, "4d 8d 7f 80"},            // lea r15, [r15-0x80]
		{cpu.KindAdd64RR, "48 01 c8"},
		{cpu.KindAdd64RR, "4d 01 c0"}, // add r8, r8
		{cpu.KindAdd64RI, "48 83 c0 7f"},
		{cpu.KindAdd64RI, "49 81 c7 00 00 00 80"}, // add r15, -0x80000000
		{cpu.KindAdd32RR, "01 c8"},
		{cpu.KindAdd32RI, "83 c0 ff"},
		{cpu.KindSub64RR, "48 29 c8"},
		{cpu.KindSub64RI, "48 83 ec 28"}, // sub rsp, 0x28
		{cpu.KindSub32RR, "44 29 c8"},    // sub eax, r9d
		{cpu.KindSub32RI, "83 e8 05"},
		{cpu.KindCmp64RR, "48 39 c8"},
		{cpu.KindCmp64RI, "48 83 f8 05"},
		{cpu.KindCmp32RR, "39 c8"},
		{cpu.KindCmp32RI, "83 f8 ff"},
		{cpu.KindAnd64RR, "48 21 c8"},
		{cpu.KindAnd64RI, "48 83 e4 f0"}, // and rsp, -16
		{cpu.KindAnd32RR, "21 c8"},
		{cpu.KindAnd32RI, "83 e0 f0"},
		{cpu.KindOr64RR, "48 09 c8"},
		{cpu.KindOr64RI, "48 83 c8 01"},
		{cpu.KindOr32RR, "09 c8"},
		{cpu.KindOr32RI, "83 c8 01"},
		{cpu.KindXor64RR, "48 31 c8"},
		{cpu.KindXor64RI, "48 83 f0 ff"},
		{cpu.KindXor32RR, "45 31 c0"}, // xor r8d, r8d
		{cpu.KindXor32RI, "83 f0 ff"},
		{cpu.KindTest64RR, "4d 85 c9"},
		{cpu.KindTest64RI, "48 f7 c0 00 00 00 80"},
		{cpu.KindTest32RR, "85 c8"},
		{cpu.KindTest32RI, "f7 c0 01 00 00 80"},
		{cpu.KindInc64R, "48 ff c0"},
		{cpu.KindInc64R, "49 ff c4"},
		{cpu.KindDec64R, "48 ff c8"},
		{cpu.KindInc32R, "ff c0"},
		{cpu.KindDec32R, "41 ff cf"},
		{cpu.KindShl64RI, "48 d1 e0"},    // shl rax, 1
		{cpu.KindShl64RI, "48 c1 e0 3f"}, // shl rax, 63
		{cpu.KindShl64RI, "48 c1 f0 05"}, // sal rax, 5
		{cpu.KindShr64RI, "48 c1 e8 3f"},
		{cpu.KindShr64RI, "49 d1 eb"}, // shr r11, 1
		{cpu.KindSar64RI, "48 c1 f8 3f"},
		{cpu.KindSar64RI, "48 d1 f8"},
		{cpu.KindShl32RI, "c1 e0 1f"},
		{cpu.KindShl32RI, "c1 e0 21"}, // count 33 masks to 1
		{cpu.KindShr32RI, "d1 e8"},
		{cpu.KindShr32RI, "c1 e8 1f"},
		{cpu.KindSar32RI, "c1 f8 1f"},
		{cpu.KindSar32RI, "d1 f8"},
		{cpu.KindMovzxR8, "0f b6 c1"},    // movzx eax, cl
		{cpu.KindMovzxR8, "0f b6 c4"},    // movzx eax, ah
		{cpu.KindMovzxR8, "48 0f b6 c6"}, // movzx rax, sil
		{cpu.KindMovzxR8, "45 0f b6 c1"}, // movzx r8d, r9b
		{cpu.KindMovzxR8, "40 0f b6 e4"}, // movzx esp, spl
	}
	cases = append(cases, newRegCases...)
	for _, tc := range cases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(0).Kind; k != tc.kind {
			t.Fatalf("%s: op 0 is %v, want %v", tc.code, k, tc.kind)
		}
		before := x.Stats().Native
		for i, s := range setups() {
			for _, budget := range []int{1, 2, 100} {
				if d := cpu.CompareCheckJIT(t, x, code, s, budget); d != "" {
					t.Errorf("%v %s setup %d budget %d: ref/checkjit differ:%s", tc.kind, tc.code, i, budget, d)
				}
			}
		}
		if x.Stats().Native == before {
			t.Errorf("%v %s: never ran natively", tc.kind, tc.code)
		}
	}
}

// newRegCases are the register kinds of J2e1 (imul, neg, not, movzx/movsx,
// movsxd, cwde/cdq families, test r8, r8).
var newRegCases = []struct {
	kind cpu.OpKind
	code string
}{
	{cpu.KindImul2R, "48 0f af c1"},       // imul rax, rcx
	{cpu.KindImul2R, "0f af c1"},          // imul eax, ecx
	{cpu.KindImul2R, "66 0f af c1"},       // imul ax, cx
	{cpu.KindImul2R, "4c 0f af c0"},       // imul r8, rax
	{cpu.KindImul2R, "0f af c0"},          // imul eax, eax
	{cpu.KindImul3R, "48 6b c1 07"},       // imul rax, rcx, 7
	{cpu.KindImul3R, "48 6b c0 ff"},       // imul rax, rax, -1
	{cpu.KindImul3R, "69 c1 00 00 00 80"}, // imul eax, ecx, 0x80000000
	{cpu.KindImul3R, "48 69 c1 ff ff ff 7f"},
	{cpu.KindImul3R, "66 6b c1 ff"},    // imul ax, cx, -1
	{cpu.KindImul3R, "66 69 c1 00 80"}, // imul ax, cx, 0x8000
	{cpu.KindNegR, "48 f7 d8"},         // neg rax
	{cpu.KindNegR, "f7 d9"},            // neg ecx
	{cpu.KindNegR, "49 f7 df"},         // neg r15
	{cpu.KindNotR, "48 f7 d0"},         // not rax
	{cpu.KindNotR, "f7 d1"},            // not ecx
	{cpu.KindNotR, "66 f7 d2"},         // not dx
	{cpu.KindNotR, "f6 d4"},            // not ah
	{cpu.KindNotR, "40 f6 d4"},         // not spl
	{cpu.KindNotR, "f6 d0"},            // not al
	{cpu.KindMovxR, "0f be c1"},        // movsx eax, cl
	{cpu.KindMovxR, "0f be c4"},        // movsx eax, ah
	{cpu.KindMovxR, "48 0f be c7"},     // movsx rax, dil
	{cpu.KindMovxR, "48 0f bf c1"},     // movsx rax, cx
	{cpu.KindMovxR, "0f b7 c1"},        // movzx eax, cx
	{cpu.KindMovxR, "48 0f b7 c0"},     // movzx rax, ax
	{cpu.KindMovxR, "66 0f b6 c4"},     // movzx ax, ah
	{cpu.KindMovxR, "66 0f be c1"},     // movsx ax, cl
	{cpu.KindMovxR, "0f bf c0"},        // movsx eax, ax
	{cpu.KindMovsxdR, "48 63 c1"},      // movsxd rax, ecx
	{cpu.KindMovsxdR, "4c 63 c0"},      // movsxd r8, eax
	{cpu.KindMovsxdR, "63 c1"},         // movsxd eax, ecx (32-bit: a move)
	{cpu.KindMovsxdR, "66 63 c1"},      // movsxd ax, cx (16-bit)
	{cpu.KindCwde, "48 98"},            // cdqe
	{cpu.KindCwde, "98"},               // cwde
	{cpu.KindCwde, "66 98"},            // cbw
	{cpu.KindCdq, "48 99"},             // cqo
	{cpu.KindCdq, "99"},                // cdq
	{cpu.KindCdq, "66 99"},             // cwd
	{cpu.KindTest8RR, "84 c8"},         // test al, cl
	{cpu.KindTest8RR, "84 e5"},         // test ch, ah
	{cpu.KindTest8RR, "84 c0"},         // test al, al
	{cpu.KindTest8RR, "40 84 e4"},      // test spl, spl
	{cpu.KindTest8RR, "45 84 c8"},      // test r8b, r9b
	{cpu.KindTest8RR, "84 e0"},         // test al, ah
}

// imulVals are operands around the overflow boundaries of every size.
var imulVals = []uint64{0, 1, 2, 3, ^uint64(0), 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0xb505, 0x10000,
	0x7fffffff, 0x80000000, 0xffffffff, 0xb504f334, 0x1_0000_0000, 0xb504f333_f9de6484, 0x7fffffff_ffffffff,
	0x80000000_00000000, 0xffffffff_80000000, 0x80000000_7fffffff, 0x12345678_9abcdef0, 0xffff_ffff_ffff_8000}

// The J2e1 register kinds compared directly (no checker, so also with a
// record of every kind pending at entry) and under the checker, on all
// pairs of imulVals in RAX/RCX (other registers random).
func TestJITNewRegKindsDirect(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 0
	for _, tc := range newRegCases {
		code := cpu.Cat(hexBytes(tc.code+" 0f 92 c2 9c 5b"), cpu.Stop()) // then setb dl; pushf; pop rbx
		if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(0).Kind; k != tc.kind {
			t.Fatalf("%s: op 0 is %v, want %v", tc.code, k, tc.kind)
		}
		before := x.Stats().NativeInstrs
		for i, a := range imulVals {
			for j, b := range imulVals {
				if (cpu.RaceOn || testing.Short()) && (i+j)%4 != 0 {
					continue
				}
				s := int64(i*len(imulVals) + j)
				plain := func(c *cpu.CPU) {
					qaSetup(s, false)(c)
					c.R[0], c.R[1] = a, b
				}
				set := func(c *cpu.CPU) {
					plain(c)
					cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[s%4], a^b, b)
				}
				if _, d := cpu.CompareDirect(t, x, code, set, 100, nil, true); d != "" {
					t.Fatalf("%v %s a %#x b %#x: %s", tc.kind, tc.code, a, b, d)
				}
				if s%5 == 0 { // the checker never starts with a pending record
					if d := cpu.CompareCheckJIT(t, x, code, plain, 100); d != "" {
						t.Fatalf("%v %s a %#x b %#x: checkjit:%s", tc.kind, tc.code, a, b, d)
					}
				}
				n++
			}
		}
		if x.Stats().NativeInstrs == before {
			t.Errorf("%v %s: never ran natively", tc.kind, tc.code)
		}
	}
	t.Logf("%d cases: %+v", n, x.Stats())
}

// Flag chains: the CF of INC/DEC from a record the block wrote, and every
// flag-reading successor (adc, jcc, setcc, pushf run by the block engine
// after the native prefix).
func TestJITFlagChains(t *testing.T) {
	x := newExec(t, 1<<20)
	tail := []string{
		"",
		"48 11 c8",    // adc rax, rcx (reads CF; eager flags)
		"0f 92 c2",    // setb dl
		"0f 9f c2",    // setg dl
		"0f 9a c2",    // setp dl
		"9c 5a",       // pushf; pop rdx
		"73 00",       // jae +0
		"48 0f 44 c1", // cmove rax, rcx
	}
	heads := []string{
		"48 01 c8 48 ff c0",    // add rax, rcx; inc rax
		"01 c8 ff c8",          // add eax, ecx; dec eax
		"48 29 c8 48 ff c8",    // sub; dec
		"39 c8 ff c0",          // cmp eax, ecx; inc eax
		"48 21 c8 48 ff c0",    // and; inc
		"48 ff c0 48 ff c0",    // inc; inc
		"48 ff c8 ff c1",       // dec rax; inc ecx
		"48 c1 e0 3f 48 ff c0", // shl rax, 63; inc rax (prefix ends at inc)
		"48 89 c3 48 ff c0",    // mov rbx, rax; inc rax (CF from Flags)
		"48 85 c0 48 c1 f8 01", // test; sar
		"48 c1 e8 01 48 89 c3", // shr; mov (record kept)
		"83 f8 05 8d 04 0b",    // cmp; lea (record kept)
	}
	for _, h := range heads {
		for _, tl := range tail {
			code := cpu.Cat(hexBytes(h+" "+tl), cpu.Stop())
			for i, s := range setups() {
				for _, budget := range []int{1, 2, 3, 100} {
					if d := cpu.CompareCheckJIT(t, x, code, s, budget); d != "" {
						t.Errorf("%s | %s setup %d budget %d:%s", h, tl, i, budget, d)
					}
				}
			}
		}
	}
}

// lastMachine is the machine of the previous direct ExecBlock case:
// releaseLast releases its executor arenas (one address space at a time;
// a test machine's Memory is large, so tests do not keep them alive).
var lastMachine *cpu.CPU

func releaseLast(c *cpu.CPU) {
	if lastMachine != nil {
		cpu.ReleaseCode(lastMachine.Mem)
	}
	lastMachine = c
}

// exec runs one ExecBlock call directly on a fresh machine.
func exec(t *testing.T, x *jit.Executor, code []byte, setup func(c *cpu.CPU), budget int) (*cpu.CPU, cpu.BlockExit, [16]uint64) {
	t.Helper()
	c := cpu.TMachine(t, cpu.EngineBlock, code, setup)
	releaseLast(c)
	b := cpu.DecodeBlock(c)
	before := c.R
	return c, x.ExecBlock(c, b, budget), before
}

// The exit mapping: a prefix ending at op 1, 2 and n, the whole block
// (ExitLeft), the budget, a declined block and the INC/DEC bail-out.
func TestJITExits(t *testing.T) {
	x := newExec(t, 1<<20)
	imul := "48 87 c8" // xchg rax, rcx: not translated
	set := func(c *cpu.CPU) { c.R[0], c.R[1], c.R[3] = 5, 7, 9 }
	for _, tc := range []struct {
		name    string
		code    []byte
		budget  int
		want    cpu.BlockExit
		rip     uint64
		changed bool
	}{
		{"stop at 1", hexBytes("48 89 c3 " + imul), 100, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 1, Retired: 1}, cpu.TCode + 3, true},
		{"stop at 2", hexBytes("48 89 c3 48 01 c8 " + imul), 100, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 2, Retired: 2}, cpu.TCode + 6, true},
		{"ext at 3", cpu.Cat(hexBytes("48 89 c3 48 01 c8 ff c0"), cpu.Stop()), 100, cpu.BlockExit{Reason: cpu.ExitExt, Op: 3, Retired: 3}, cpu.TCode + 8, true},
		{"budget", hexBytes("48 89 c3 48 01 c8 " + imul), 1, cpu.BlockExit{Reason: cpu.ExitBudget}, cpu.TCode, false},
		{"budget exact", hexBytes("48 89 c3 48 01 c8 " + imul), 2, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 2, Retired: 2}, cpu.TCode + 6, true},
		{"declined", hexBytes(imul + " 48 89 c3"), 100, cpu.BlockExit{Reason: cpu.ExitDeclined}, cpu.TCode, false},
		{"declined ext", cpu.Stop(), 100, cpu.BlockExit{Reason: cpu.ExitDeclined}, cpu.TCode, false},
		{"folded nop", hexBytes("48 89 c3 90 0f 1f 00 48 01 c8 " + imul), 100, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 2, Retired: 4}, cpu.TCode + 10, true},
		{"jmp in page", hexBytes("48 89 c3 eb 02 cc cc 48 01 c8 " + imul), 100, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 2, Retired: 3}, cpu.TCode + 10, true},
	} {
		tc.code = cpu.Cat(tc.code, cpu.Stop())
		c, e, before := exec(t, x, tc.code, set, tc.budget)
		if e != tc.want || c.RIP != tc.rip || (c.R != before) != tc.changed {
			t.Errorf("%s: exit %+v rip %#x changed %v, want %+v rip %#x changed %v", tc.name, e, c.RIP, c.R != before, tc.want, tc.rip, tc.changed)
		}
		if d := cpu.CompareCheckJIT(t, x, tc.code, set, tc.budget); d != "" {
			t.Errorf("%s: ref/checkjit differ:%s", tc.name, d)
		}
	}

	// whole block: 64 ops, the block ends at maxBlockOps and falls through;
	// also with a trailing nop, which stays an op of its own (KindNop)
	for _, last := range [][]byte{{0x01, 0xC8}, {0x90}} {
		var code []byte
		for range 63 {
			code = append(code, 0x01, 0xC8) // add eax, ecx
		}
		code = cpu.Cat(code, last, cpu.Stop())
		c, e, _ := exec(t, x, code, set, 100)
		b := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil))
		rax := uint64(5 + 63*7)
		if last[0] != 0x90 {
			rax += 7
		} else if k := b.Op(63).Kind; k != cpu.KindNop {
			t.Errorf("trailing nop is %v", k)
		}
		if e != (cpu.BlockExit{Reason: cpu.ExitLeft, Op: 63, Retired: 64}) || c.RIP != cpu.TCode+126+uint64(len(last)) || c.R[0] != rax {
			t.Errorf("whole block % x: exit %+v rip %#x rax %d", last, e, c.RIP, c.R[0])
		}
		for _, budget := range []int{1, 63, 64, 65, 200} {
			if d := cpu.CompareCheckJIT(t, x, code, set, budget); d != "" {
				t.Errorf("whole block % x budget %d:%s", last, budget, d)
			}
		}
	}
}

// INC/DEC at the block entry with a pending record (never produced by the
// checker, which materialises first): the CF before it comes from the
// record of every kind and size (exactly cpu.carry's), except a pending
// shift record, which needs materialisation: stop before the inc/dec,
// state of ops[:i] only.
func TestJITIncDecPendingAtEntry(t *testing.T) {
	x := newExec(t, 64<<20)
	code := hexBytes("48 89 c3 48 ff c0 48 01 c8") // mov rbx, rax; inc rax; add rax, rcx
	pending := func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 7; cpu.SetPending(c, cpu.LazyShift, 8, ^uint64(0), 0x101) }
	// a pending shift record: its CF (shr of all ones: set) is computed natively (J2e5)
	c, e, _ := exec(t, x, hexBytes("48 89 c3 48 ff c0 48 87 c8"), pending, 100) // xchg: not translated
	if e != (cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 2, Retired: 2}) || c.RIP != cpu.TCode+6 ||
		c.R[0] != 6 || c.R[3] != 5 || cpu.LazyKind(c) != cpu.LazyInc || cpu.MaterialisedFlags(c)&cpu.FlagCF == 0 {
		t.Errorf("pending shift: exit %+v rip %#x rax %d rbx %d", e, c.RIP, c.R[0], c.R[3])
	}
	// no record pending: the whole prefix runs, CF from Flags
	c, e, _ = exec(t, x, cpu.Cat(code, hexBytes("48 87 c8")), func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 7; c.Flags |= cpu.FlagCF }, 100) // xchg: not translated
	if e != (cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 3, Retired: 3}) || c.R[0] != 13 || c.R[3] != 5 {
		t.Errorf("no record: exit %+v rax %d rbx %d", e, c.R[0], c.R[3])
	}
	// every other kind × size × boundary operands × the four inc/dec forms
	// (followed by setb/setnb and pushf, run on the handlers): native, and CF
	// equal to cpu.carry of the entry record
	vals := []uint64{0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff,
		0x7fffffff_ffffffff, 0x80000000_00000000, ^uint64(0), ^uint64(0) - 1, 0x1_0000_0000}
	if cpu.RaceOn || testing.Short() {
		vals = []uint64{0, 1, 0x80, 0xffff, 0x80000000, 0xffffffff, 0x80000000_00000000, ^uint64(0)}
	}
	n := 0
	for _, op := range []string{"48 ff c0", "48 ff c8", "ff c0", "ff c8"} {
		code := cpu.Cat(hexBytes("48 89 c3 "+op+" 0f 92 c2 0f 93 c6 9c 5f"), cpu.Stop())
		for kind := cpu.LazyNone; kind <= cpu.LazyShift; kind++ {
			for _, sz := range []uint8{1, 2, 4, 8} {
				for _, a := range vals {
					for _, b := range vals {
						set := func(c *cpu.CPU) {
							c.R[0], c.R[1] = a, b
							c.Flags = 0x202 | b&cpu.FlagCF
							cpu.SetPending(c, kind, sz, a, b)
						}
						c, e, _ := exec(t, x, code, set, 100)
						ref := cpu.TMachine(t, cpu.EngineBlock, code, set)
						cf := cpu.Carry(ref)
						if e.Retired < 2 || cpu.MaterialisedFlags(c)&cpu.FlagCF != cf {
							t.Fatalf("%s kind %d sz %d a %#x b %#x: exit %+v CF %#x, want native and %#x",
								op, kind, sz, a, b, e, cpu.MaterialisedFlags(c)&cpu.FlagCF, cf)
						}
						if _, d := cpu.CompareDirect(t, x, code, set, 100, nil, true); d != "" {
							t.Fatalf("%s kind %d sz %d a %#x b %#x: %s", op, kind, sz, a, b, d)
						}
						n++
					}
				}
			}
		}
	}
	t.Logf("%d pending-entry cases", n)
}

// Arenas are per address space (one page each here): every machine gets its
// own, so every block is translated and nothing is flushed (a full arena
// within one address space: TestJITChainArenaExhaustion).
func TestJITArenaFull(t *testing.T) {
	x := newExec(t, 1) // one page
	for i := range 200 {
		code := cpu.Cat(hexBytes(fmt.Sprintf("48 83 c0 %02x 48 01 c8", i&0x7f)), cpu.Stop())
		for _, s := range setups()[:2] {
			if d := cpu.CompareCheckJIT(t, x, code, s, 100); d != "" {
				t.Fatalf("block %d:%s", i, d)
			}
		}
	}
	st := x.Stats()
	if st.Translated != 400 || st.Flushes != 0 || st.Released != 400 || st.Retranslated != 0 || st.FlushSpaces != 0 {
		t.Fatalf("translated %d blocks, flushed %d, released %d spaces; want 400, 0, 400", st.Translated, st.Flushes, st.Released)
	}
}

// The checker catches a wrong flag record and a wrong result of this
// translator.
func TestJITBrokenDetected(t *testing.T) {
	code := cpu.Cat(hexBytes("48 01 c8 48 89 c3"), cpu.Stop()) // add rax, rcx; mov rbx, rax
	set := func(c *cpu.CPU) { c.R[0], c.R[1] = 0x1234, 0x10 }
	for _, tc := range []struct {
		b    jit.Broken
		want string
	}{
		{jit.BrokenFlags, "jit/reference: RFLAGS="},
		{jit.BrokenResult, "jit/reference: R0=0x1245/0x1244"},
	} {
		x := newExec(t, 1<<20)
		x.SetBroken(tc.b)
		d := cpu.CompareCheckJIT(t, x, code, set, 100)
		if !strings.Contains(d, "jit block 0x400000") || !strings.Contains(d, tc.want) {
			t.Errorf("broken %d: %q, want a divergence containing %q", tc.b, d, tc.want)
		}
		x.SetBroken(jit.BrokenNone)
		if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
			t.Errorf("repaired %d:%s", tc.b, d)
		}
	}
}

// The block fuzz corpus under checkjit with the translator.
func TestJITFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 5000
	if testing.Short() {
		n = 1000
	}
	for _, seed := range []int64{31, 41, 51, 61} {
		cpu.CheckJITFuzz(t, x, n, seed)
	}
	st := x.Stats()
	t.Logf("fuzz: %+v", st)
	// the corpus is mostly random opcodes: about 13% of the cases start a
	// block with a translatable op
	if st.Native*20 < uint64(4*n) {
		t.Fatalf("only %d native block executions in %d cases", st.Native, 4*n)
	}
}

// genInstr returns one random instruction of the translated forms, or
// (rarely) a neighbouring form that is not translated or reads flags.
func genInstr(r *rand.Rand) []byte {
	rex := func(w bool) []byte {
		v := byte(0x40 | r.Intn(16))
		if w {
			v |= 8
		} else if r.Intn(2) == 0 {
			v &^= 8
		} else {
			return nil
		}
		return []byte{v}
	}
	w := r.Intn(2) == 0
	reg := func() byte { return byte(r.Intn(8)) }
	modrm := func(sub byte) byte { return 0xC0 | sub<<3 | reg() }
	imm32 := func() []byte {
		v := r.Uint32()
		if r.Intn(3) == 0 {
			v = uint32(r.Intn(5)) - 2
		}
		return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
	switch r.Intn(13) {
	case 0, 1: // ALU r/m, r (add sub cmp and or xor test mov)
		op := []byte{0x01, 0x29, 0x39, 0x21, 0x09, 0x31, 0x85, 0x89}[r.Intn(8)]
		return cpu.Cat(rex(w), []byte{op, modrm(reg())})
	case 2: // ALU r/m, imm8
		sub := []byte{0, 1, 4, 5, 6, 7}[r.Intn(6)]
		return cpu.Cat(rex(w), []byte{0x83, modrm(sub), byte(r.Intn(256))})
	case 3: // ALU r/m, imm32; test r/m, imm32
		if r.Intn(3) == 0 {
			return cpu.Cat(rex(w), []byte{0xF7, modrm(0)}, imm32())
		}
		sub := []byte{0, 1, 4, 5, 6, 7}[r.Intn(6)]
		return cpu.Cat(rex(w), []byte{0x81, modrm(sub)}, imm32())
	case 4: // mov r, imm
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(rex(false), []byte{0xB8 + reg()}, imm32())
		case 1:
			return cpu.Cat(rex(true), []byte{0xB8 + reg()}, imm32(), imm32())
		}
		return cpu.Cat(rex(true), []byte{0xC7, modrm(0)}, imm32())
	case 5, 6: // lea, every ModRM/SIB shape
		mod := byte(r.Intn(3))
		b := []byte{0x8D, mod<<6 | reg()<<3 | reg()}
		if b[1]&7 == 4 {
			b = append(b, byte(r.Intn(256)))
		}
		switch {
		case mod == 1:
			b = append(b, byte(r.Intn(256)))
		case mod == 2 || b[1]&7 == 5 || (len(b) == 3 && b[2]&7 == 5):
			b = append(b, imm32()...)
		}
		return cpu.Cat(rex(w), b)
	case 7: // inc, dec
		return cpu.Cat(rex(w), []byte{0xFF, modrm(byte(r.Intn(2)))})
	case 8: // shl shr sal sar by imm, 1 or CL (J2e3: also 8/16-bit; sometimes a rotate, not translated)
		sub := []byte{4, 5, 6, 7, 4, 5, 6, 7, 0, 1}[r.Intn(10)]
		switch r.Intn(8) {
		case 0:
			return cpu.Cat(rex(w), []byte{0xD1, modrm(sub)})
		case 1: // 16-bit by imm / 1
			if r.Intn(4) == 0 {
				return cpu.Cat([]byte{0x66}, rex(false), []byte{0xD1, modrm(sub)})
			}
			return cpu.Cat([]byte{0x66}, rex(false), []byte{0xC1, modrm(sub), byte(r.Intn(40))})
		case 2: // 8-bit by imm / 1 (AH..BH without REX)
			if r.Intn(4) == 0 {
				return cpu.Cat(rex(false), []byte{0xD0, modrm(sub)})
			}
			return cpu.Cat(rex(false), []byte{0xC0, modrm(sub), byte(r.Intn(40))})
		case 3, 4: // by CL, every size
			switch r.Intn(4) {
			case 0:
				return cpu.Cat(rex(false), []byte{0xD2, modrm(sub)})
			case 1:
				return cpu.Cat([]byte{0x66}, rex(false), []byte{0xD3, modrm(sub)})
			}
			return cpu.Cat(rex(w), []byte{0xD3, modrm(sub)})
		}
		return cpu.Cat(rex(w), []byte{0xC1, modrm(sub), byte(r.Intn(70))})
	case 9: // movzx r, r/m8
		return cpu.Cat(rex(w), []byte{0x0F, 0xB6, modrm(reg())})
	case 10:
		return []byte{0x90}
	case 11: // flag readers: setcc, cmovcc, adc, jcc +0
		cc := byte(r.Intn(16))
		switch r.Intn(4) {
		case 0:
			return cpu.Cat(rex(false), []byte{0x0F, 0x90 + cc, modrm(0)})
		case 1:
			return cpu.Cat(rex(w), []byte{0x0F, 0x40 + cc, modrm(reg())})
		case 2:
			return cpu.Cat(rex(w), []byte{0x11, modrm(reg())})
		}
		return []byte{0x70 + cc, 0}
	}
	if r.Intn(3) != 0 {
		return genNewRegInstr(r, rex, w, modrm, reg)
	}
	if r.Intn(4) != 0 {
		return genJ2e4Instr(r, rex, w, modrm, reg)
	}
	// untranslated register forms: 8/16-bit adc/sbb, 16-bit inc, rotate by cl
	switch r.Intn(3) {
	case 0:
		return cpu.Cat(rex(false), []byte{[]byte{0x10, 0x18}[r.Intn(2)], modrm(reg())})
	case 1:
		return []byte{0x66, 0xFF, modrm(0)}
	}
	return cpu.Cat(rex(w), []byte{0xD3, modrm(byte(r.Intn(4)))})
}

// genJ2e4Instr returns one of the J2e4 register forms: ALU r8/r16, r and
// r8/r16, imm (AH..BH without REX, SPL..DIL / R8B.. with), adc/sbb r32/r64,
// r and r, imm, test r16, r / r8, imm / r16, imm, neg r8/r16.
func genJ2e4Instr(r *rand.Rand, rex func(bool) []byte, w bool, modrm func(byte) byte, reg func() byte) []byte {
	sub := byte(r.Intn(8))
	switch r.Intn(8) {
	case 0, 1: // ALU r/m8, r8 (every sub-op: adc/sbb of 8 bits are not translated)
		return cpu.Cat(rex(false), []byte{sub << 3, modrm(reg())})
	case 2: // ALU r/m16, r16
		return cpu.Cat([]byte{0x66}, rex(false), []byte{sub<<3 | 1, modrm(reg())})
	case 3: // ALU r/m8, imm8; r/m16, imm8 / imm16
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(rex(false), []byte{0x80, modrm(sub), byte(r.Intn(256))})
		case 1:
			return cpu.Cat([]byte{0x66}, rex(false), []byte{0x83, modrm(sub), byte(r.Intn(256))})
		}
		return cpu.Cat([]byte{0x66}, rex(false), []byte{0x81, modrm(sub), byte(r.Intn(256)), byte(r.Intn(256))})
	case 4, 5: // adc/sbb r/m32/64, r32/64 and imm8 / imm32
		s := byte(2 + r.Intn(2))
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(rex(w), []byte{0x83, modrm(s), byte(r.Intn(256))})
		case 1:
			v := r.Uint32()
			return cpu.Cat(rex(w), []byte{0x81, modrm(s), byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
		}
		return cpu.Cat(rex(w), []byte{s<<3 | 1, modrm(reg())})
	case 6: // test r16, r16; test r8, imm8; test r16, imm16
		switch r.Intn(3) {
		case 0:
			return cpu.Cat([]byte{0x66}, rex(false), []byte{0x85, modrm(reg())})
		case 1:
			return cpu.Cat(rex(false), []byte{0xF6, modrm(0), byte(r.Intn(256))})
		}
		return cpu.Cat([]byte{0x66}, rex(false), []byte{0xF7, modrm(0), byte(r.Intn(256)), byte(r.Intn(256))})
	}
	if r.Intn(2) == 0 { // neg r8 / r16
		return cpu.Cat(rex(false), []byte{0xF6, modrm(3)})
	}
	return cpu.Cat([]byte{0x66}, rex(false), []byte{0xF7, modrm(3)})
}

// genNewRegInstr returns one of the J2e1 register forms: imul r, r/m and
// r, r/m, imm (16/32/64), neg, not (8..64), movzx/movsx (8/16 sources incl.
// AH..BH, 16/32/64 destinations), movsxd, cbw/cwde/cdqe, cwd/cdq/cqo,
// test r8, r8.
func genNewRegInstr(r *rand.Rand, rex func(bool) []byte, w bool, modrm func(byte) byte, reg func() byte) []byte {
	p66 := func() []byte {
		if r.Intn(4) == 0 {
			return []byte{0x66}
		}
		return nil
	}
	switch r.Intn(9) {
	case 0:
		return cpu.Cat(p66(), rex(w), []byte{0x0F, 0xAF, modrm(reg())})
	case 1:
		if r.Intn(2) == 0 {
			return cpu.Cat(p66(), rex(w), []byte{0x6B, modrm(reg()), byte(r.Intn(256))})
		}
		pre := p66()
		if pre != nil {
			return cpu.Cat(pre, rex(w), []byte{0x69, modrm(reg()), byte(r.Intn(256)), byte(r.Intn(256))})
		}
		v := r.Uint32()
		return cpu.Cat(rex(w), []byte{0x69, modrm(reg()), byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
	case 2:
		return cpu.Cat(rex(w), []byte{0xF7, modrm(3)}) // neg
	case 3:
		if r.Intn(3) == 0 {
			return cpu.Cat(rex(false), []byte{0xF6, modrm(2)}) // not r8 (AH..BH without REX)
		}
		return cpu.Cat(p66(), rex(w), []byte{0xF7, modrm(2)}) // not
	case 4, 5:
		return cpu.Cat(p66(), rex(w), []byte{0x0F, []byte{0xB6, 0xB7, 0xBE, 0xBF}[r.Intn(4)], modrm(reg())})
	case 6:
		return cpu.Cat(p66(), rex(w), []byte{0x63, modrm(reg())})
	case 7:
		return cpu.Cat(p66(), rex(w), []byte{0x98 + byte(r.Intn(2))})
	}
	return cpu.Cat(rex(false), []byte{0x84, modrm(reg())}) // test r8, r8
}

// Random blocks of the translated forms (mixed with flag readers and
// untranslated neighbours) under checkjit.
func TestJITRegFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 20000
	if testing.Short() {
		n = 4000
	}
	r := rand.New(rand.NewSource(77))
	fails := 0
	for i := range n {
		var code []byte
		for range 1 + r.Intn(16) {
			code = append(code, genInstr(r)...)
		}
		code = cpu.Cat(code, cpu.Stop())
		s := r.Int63()
		setup := func(c *cpu.CPU) {
			setups()[s%6](c)
			rr := rand.New(rand.NewSource(s))
			for j := range c.R {
				if rr.Intn(2) == 0 {
					c.R[j] ^= rr.Uint64()
				}
			}
		}
		if d := cpu.CompareCheckJIT(t, x, code, setup, 1+r.Intn(40)); d != "" {
			t.Errorf("case %d code % x:%s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	t.Logf("reg fuzz: %+v", st)
	if st.Native*2 < uint64(n) {
		t.Fatalf("only %d native block executions in %d cases", st.Native, n)
	}
}
