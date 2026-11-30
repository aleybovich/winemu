package cpu_test

// Tests of block chaining and the per-address-space code cache
// (plan-jit.md J2d3, docs/jit.md): complete outcomes under EngineJIT
// against the reference interpreter, with the blocks on separate pages so
// that they are separate blocks joined by links.

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

// x86 is a tiny assembler of test programs: code is placed at byte offsets
// from cpu.TCode (or from another base), unused bytes are int3.
type x86 struct {
	b    []byte
	base uint64
	pos  int
}

func newX86(size int, base uint64) *x86 {
	a := &x86{b: make([]byte, size), base: base}
	for i := range a.b {
		a.b[i] = 0xCC
	}
	return a
}

func (a *x86) org(off int) *x86 { a.pos = off; return a }

func (a *x86) raw(bs ...byte) *x86 {
	copy(a.b[a.pos:], bs)
	a.pos += len(bs)
	return a
}

func (a *x86) rel(to uint64) *x86 {
	d := int32(int64(to) - int64(a.base+uint64(a.pos)+4))
	return a.raw(byte(d), byte(d>>8), byte(d>>16), byte(d>>24))
}

func (a *x86) addr(off int) uint64         { return a.base + uint64(off) }
func (a *x86) jmp(to uint64) *x86          { return a.raw(0xE9).rel(to) }
func (a *x86) call(to uint64) *x86         { return a.raw(0xE8).rel(to) }
func (a *x86) jcc(cc byte, to uint64) *x86 { return a.raw(0x0F, 0x80+cc).rel(to) }
func (a *x86) hyper(idx byte) *x86         { return a.raw(0x0F, 0x04, idx, 0, 0, 0) }
func (a *x86) bytes() []byte               { return a.b }

const ccNZ, ccZ = 5, 4

func linkStats(t *testing.T, name string, st jit.Stats) {
	t.Helper()
	t.Logf("%s: links %d unlinks %d flushes %d chained calls %d chained instrs %d, native calls %d, budget exits %d, native instrs %d",
		name, st.Links, st.Unlinks, st.Flushes, st.ChainedCalls, st.ChainedInstrs, st.Native, st.BudgetExits, st.NativeInstrs)
}

// twoBlockLoop: P0: A: add rax, 1 ; mov [rbx], rax ; jmp B
// P1: B: dec ecx ; jnz A ; hyper 0
func twoBlockLoop() []byte {
	a := newX86(0x2000, cpu.TCode)
	a.org(0).raw(0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x03).jmp(a.addr(0x1000))
	a.org(0x1000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	return a.bytes()
}

// A two-block loop links both ways and runs 10^6 iterations in a handful
// of native calls (MaxCallBudget per call).
func TestJITChainTwoBlockLoop(t *testing.T) {
	x := newExec(t, 16<<20)
	const iters = 1_000_000
	setup := func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, iters }
	engineCase(t, x, "two-block loop", twoBlockLoop(), setup, []int{1 << 30})
	st := x.Stats()
	linkStats(t, "two-block loop", st)
	calls := st.Native + st.BudgetExits
	if st.Links < 2 || calls > 5*iters/jit.MaxCallBudget+20 || st.ChainedCalls == 0 || st.NativeInstrs < 5*iters-100 {
		t.Fatalf("loop not chained: %+v", st)
	}
	allBudgets(t, x, "two-block loop", twoBlockLoop(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 6 }, 30)
}

// Under checkjit nothing is ever linked (the checker compares one block per
// call), also for a loop that links under EngineJIT.
func TestJITChainNeverUnderCheckJIT(t *testing.T) {
	x := newExec(t, 16<<20)
	setup := func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, 300 }
	for _, n := range []int{1, 7, 100, 1 << 20} {
		if d := cpu.CompareCheckJIT(t, x, twoBlockLoop(), setup, n); d != "" {
			t.Fatalf("budget %d: %s", n, d)
		}
	}
	if st := x.Stats(); st.Links != 0 || st.ChainedCalls != 0 || st.NativeInstrs == 0 {
		t.Fatalf("checkjit linked: %+v", st)
	}
}

// A ring of five blocks (one per page) with different ops, cut at every
// budget and run long.
func TestJITChainRing(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x6000, cpu.TCode)
	a.org(0).raw(0x48, 0x01, 0xC2).jmp(a.addr(0x1000))                              // add rdx, rax
	a.org(0x1000).raw(0x48, 0x89, 0x13, 0x48, 0x8B, 0x43, 0x08).jmp(a.addr(0x2000)) // mov [rbx], rdx ; mov rax, [rbx+8]
	a.org(0x2000).raw(0x48, 0x83, 0xC0, 0x03, 0x48, 0x89, 0x43, 0x08)               // add rax, 3 ; mov [rbx+8], rax
	a.raw(0x50, 0x5E).jmp(a.addr(0x3000))                                           // push rax ; pop rsi
	a.org(0x3000).raw(0x48, 0x31, 0xF2, 0x48, 0x85, 0xD2).jcc(ccZ, a.addr(0x4000))  // xor rdx, rsi ; test rdx, rdx ; jz P4
	a.raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)                                 // dec ecx ; jnz P0 ; hyper 0
	a.org(0x4000).raw(0x48, 0xFF, 0xC2).jmp(a.addr(0))                              // inc rdx ; jmp P0
	setup := func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RAX], c.R[cpu.RDX] = cpu.TData+0x100, 7, 1, 1 }
	allBudgets(t, x, "ring", a.bytes(), setup, 80)
	engineCase(t, x, "ring long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 50000 }, []int{1 << 30})
	r := rand.New(rand.NewSource(77))
	for i := range 200 {
		engineCase(t, x, fmt.Sprintf("ring slices %d", i), a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 40 }, cpu.RandBudgets(r))
	}
	st := x.Stats()
	linkStats(t, "ring", st)
	if st.Links < 5 || st.ChainedCalls == 0 || st.Budget == 0 {
		t.Fatalf("ring not chained (or no budget exit inside a chain): %+v", st)
	}
}

// Chains that end in every kind of exit: an untranslated op, a slow-path
// miss, a hypercall (ext), the budget (every position), ret and indirect
// call; and Stop set by a hypercall reached through links.
func TestJITChainExitKinds(t *testing.T) {
	const page2 = 0x8000 // a page of the code chunk without code: stores there always miss
	type tc struct {
		name  string
		build func(a *x86)
		check func(st jit.Stats) bool
	}
	cases := []tc{
		{"untranslated", func(a *x86) { // B: add rdx, 1 ; xchg rax, rax (not translated) ; dec ecx ; jnz A
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0x48, 0x87, 0xC0, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, func(st jit.Stats) bool { return st.Untranslated > 0 }},
		{"slow path", func(a *x86) { // B: add rdx, 1 ; mov [rsi], edx (code chunk: always the slow path) ; dec ecx ; jnz A
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0x89, 0x16, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, func(st jit.Stats) bool { return st.SlowPath > 0 }},
		{"ext", func(a *x86) { // B: add rdx, 1 ; hyper 5 (no effect) ; dec ecx ; jnz A
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01).hyper(5).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, func(st jit.Stats) bool { return st.Ext > 0 }},
		{"stop", func(a *x86) { // B: add rdx, 1 ; hyper 0 (Stop) ; dec ecx ; jnz A
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01).hyper(0).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, func(st jit.Stats) bool { return st.Ext > 0 }},
		{"ret", func(a *x86) { // B: call F ; dec ecx ; jnz A ; F (P2): add rdx, rax ; ret
			a.org(0x1000).call(a.addr(0x2000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x2000).raw(0x48, 0x01, 0xC2, 0xC3)
		}, func(st jit.Stats) bool { return st.Left > 0 }},
		{"indirect", func(a *x86) { // B: call rdi (F) ; dec ecx ; jnz A ; F (P2): add rdx, rax ; jmp [rsp] via ret
			a.org(0x1000).raw(0xFF, 0xD7, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x2000).raw(0x48, 0x01, 0xC2, 0xC3)
		}, func(st jit.Stats) bool { return st.Left > 0 }},
	}
	for _, k := range cases {
		x := newExec(t, 16<<20)
		a := newX86(0x3000, cpu.TCode)
		a.org(0).raw(0x48, 0x83, 0xC0, 0x02, 0x48, 0x89, 0x03).jmp(a.addr(0x1000)) // A: add rax, 2 ; mov [rbx], rax ; jmp B
		k.build(a)
		code := a.bytes()
		setup := func(c *cpu.CPU) {
			c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RSI], c.R[cpu.RDI] = cpu.TData+0x100, 5, cpu.TCode+page2, cpu.TCode+0x2000
		}
		allBudgets(t, x, k.name, code, setup, 45)
		engineCase(t, x, k.name+" long", code, func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 3000 }, []int{1 << 20, 1 << 20, 1 << 20})
		st := x.Stats()
		linkStats(t, k.name, st)
		if st.Links == 0 || st.ChainedCalls == 0 || !k.check(st) {
			t.Errorf("%s: exit kind not reached through a chain: %+v", k.name, st)
		}
	}
}

// A nested Run (a callback hypercall) inside chained code, whose callback
// is itself a chain.
func TestJITChainNestedRun(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x4000, cpu.TCode)
	a.org(0).raw(0x48, 0x89, 0x0B).jmp(a.addr(0x1000))                              // A: mov [rbx], rcx ; jmp B
	a.org(0x1000).raw(0x48, 0x03, 0x4B, 0x08).hyper(4).jmp(a.addr(0))               // B: add rcx, [rbx+8] ; hyper 4 ; jmp A
	a.org(0x2000).raw(0x48, 0x8B, 0x03, 0x48, 0x83, 0xC0, 0x03).jmp(a.addr(0x3000)) // C: mov rax, [rbx] ; add rax, 3 ; jmp D
	a.org(0x3000).raw(0x48, 0x89, 0x43, 0x08, 0x50, 0x5A).hyper(0)                  // D: mov [rbx+8], rax ; push rax ; pop rdx ; hyper 0
	setup := func(c *cpu.CPU) {
		c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x80, 1
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			switch idx {
			case 0:
				c.Stop = true
			case 4:
				rip, rsp := c.RIP, c.R[4]
				c.RIP = cpu.TCode + 0x2000
				c.Run(1000)
				c.RIP, c.R[4], c.Stop = rip, rsp, false
			}
		}
	}
	allBudgets(t, x, "nested", a.bytes(), setup, 30)
	engineCase(t, x, "nested long", a.bytes(), setup, []int{20000})
	if st := x.Stats(); st.Links < 2 || st.ChainedCalls == 0 {
		t.Fatalf("not chained: %+v", st)
	}
}

// Self-modifying code with links: the modified block is the target of a
// link (its predecessor's stub must be unlinked), the source of one, and a
// block linked to itself.
func TestJITChainSelfModifying(t *testing.T) {
	type tc struct {
		name  string
		build func(a *x86)
		rdi   uint64
	}
	cases := []tc{
		{"target", func(a *x86) {
			// A: mov [rdi], ecx (B's imm32) ; jmp B ; B: mov eax, imm32 ; add edx, eax ; dec ecx ; jnz A ; hyper 0
			a.org(0).raw(0x89, 0x0F).jmp(a.addr(0x1000))
			a.org(0x1000).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, cpu.TCode + 0x1001},
		{"target, store every 4th", func(a *x86) {
			// A: test ecx, 3 ; jnz B ; mov [rdi], ecx ; jmp B ; B as above
			a.org(0).raw(0xF7, 0xC1, 3, 0, 0, 0).jcc(ccNZ, a.addr(0x1000)).raw(0x89, 0x0F).jmp(a.addr(0x1000))
			a.org(0x1000).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, cpu.TCode + 0x1001},
		{"source", func(a *x86) {
			// A: mov eax, imm32 ; add edx, eax ; jmp B ; B: mov [rdi], ecx (A's imm32) ; dec ecx ; jnz A ; hyper 0
			a.org(0).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2).jmp(a.addr(0x1000))
			a.org(0x1000).raw(0x89, 0x0F, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, cpu.TCode + 1},
		{"self", func(a *x86) {
			// L: mov eax, imm32 ; add edx, eax ; test ecx, 7 ; jnz skip ; mov [rdi], ecx (L's imm32) ;
			// skip: dec ecx ; jnz L ; hyper 0
			a.org(0).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xF7, 0xC1, 7, 0, 0, 0, 0x75, 0x02, 0x89, 0x0F, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, cpu.TCode + 1},
	}
	for _, k := range cases {
		x := newExec(t, 16<<20)
		a := newX86(0x2000, cpu.TCode)
		k.build(a)
		setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDX], c.R[cpu.RDI] = 9, 0, k.rdi }
		allBudgets(t, x, k.name, a.bytes(), setup, 50)
		engineCase(t, x, k.name+" long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 2000 }, []int{1 << 20})
		st := x.Stats()
		linkStats(t, k.name, st)
		if st.Links == 0 || k.name != "self" && k.name != "source" && st.Unlinks == 0 {
			t.Errorf("%s: no links or no unlinks: %+v", k.name, st)
		}
	}
}

// Unmap and decommit (hypercalls 2, 3) of a chunk whose code is linked
// (the caller's call stub, the callee's own links); after the decommit the
// program writes a ret there (hypercall 1) and calls it again.
func TestJITChainUnmapLinkedCode(t *testing.T) {
	const extra = 0x600000
	for _, hc := range []byte{2, 3} {
		x := newExec(t, 16<<20)
		a := newX86(0x1000, cpu.TCode)
		// loop: call X1 ; dec ecx ; jnz loop ; hyper hc ; hyper 1 (ret at X1) ; call X1 ; hyper 0
		a.org(0).call(extra).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(hc).hyper(1).call(extra).hyper(0)
		e := newX86(0x2000, extra)
		e.org(0).raw(0x48, 0x83, 0xC2, 0x01).jmp(e.addr(0x1000)) // X1: add rdx, 1 ; jmp X2
		e.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)                // X2: add rdx, rax ; ret
		setup := func(c *cpu.CPU) {
			if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
				t.Fatal(err)
			}
			c.Mem.Write(extra, e.bytes())
			c.R[cpu.RCX], c.R[cpu.RAX], c.R[cpu.RDI], c.R[cpu.RSI] = 20, 5, extra, 0xC3
		}
		allBudgets(t, x, fmt.Sprintf("hypercall %d", hc), a.bytes(), setup, 90)
		st := x.Stats()
		linkStats(t, fmt.Sprintf("hypercall %d", hc), st)
		if st.Links < 2 || st.Unlinks == 0 {
			t.Errorf("hypercall %d: no link into the unmapped code or no unlink: %+v", hc, st)
		}
	}
}

// ringOfPages: n blocks, one per page, each with k ALU ops, in a ring with
// a counter in ecx (block 0: dec ecx ; jz end).
func ringOfPages(n, k int) []byte {
	a := newX86((n+1)*0x1000, cpu.TCode)
	for i := range n {
		a.org(i * 0x1000)
		if i == 0 {
			a.raw(0xFF, 0xC9).jcc(ccZ, a.addr(n*0x1000))
		}
		for j := range k { // add rax / rdx, imm8
			a.raw(0x48, 0x83, 0xC0+2*byte(j%2), byte(i+j))
		}
		a.jmp(a.addr((i + 1) % n * 0x1000))
	}
	a.org(n * 0x1000).hyper(0)
	return a.bytes()
}

// A tiny arena (one host page): the space is flushed whenever it is full
// and everything still runs exactly. (64 ALU ops per block since J3b: the
// dead record stores of 40 no longer fill the page.)
func TestJITChainArenaExhaustion(t *testing.T) {
	x := newExec(t, 1)
	code := ringOfPages(14, 64)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 30 }
	engineCase(t, x, "ring of 14 in one page", code, setup, []int{1 << 20})
	for _, n := range []int{1, 13, 77, 500} {
		engineCase(t, x, fmt.Sprintf("ring slices %d", n), code, setup, []int{n, n, n, n, n, n, n, n})
	}
	st := x.Stats()
	linkStats(t, "exhaustion", st)
	if st.Flushes == 0 || st.Links == 0 || st.Translated < 2*14 {
		t.Fatalf("no flush or no links: %+v", st)
	}
	// every machine is a space of its own; each first translation of a
	// block in a space is not a re-translation
	if st.Retranslated == 0 || st.Retranslated > st.Translated-14 || st.FlushSpaces == 0 || st.FlushSpaces > st.Flushes ||
		st.MaxSpaceFlushes == 0 || st.MaxSpaceFlushes > st.Flushes || st.MaxArenaHighWater == 0 || st.MaxArenaHighWater > 1<<14 {
		t.Fatalf("flush counters: %+v", st)
	}
}

// Many invalidations of linked code do not leak arena space; process exit
// (cpu.ReleaseCode) closes the space's arena.
func TestJITChainNoLeakAndRelease(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	a := newX86(0x2000, cpu.TCode)
	// the "target" program of TestJITChainSelfModifying: B is rewritten every iteration
	a.org(0).raw(0x89, 0x0F).jmp(a.addr(0x1000))
	a.org(0x1000).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	c := cpu.TMachine(t, cpu.EngineJIT, a.bytes(), func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDI] = 100000, cpu.TCode+0x1001 })
	c.Run(400)
	info, ok := x.SpaceInfo(c.Mem)
	if !ok || info.Arena == nil {
		t.Fatal("no space")
	}
	base := info.Arena.Stats()
	before := x.Stats()
	c.Run(200000)
	after := x.Stats()
	info, _ = x.SpaceInfo(c.Mem)
	st := info.Arena.Stats()
	t.Logf("after 400: %+v; after 200400: %+v, %d translations, %d links; translated %d, unlinks %d", base, st, info.Translations, info.Links,
		after.Translated-before.Translated, after.Unlinks-before.Unlinks)
	if after.Translated-before.Translated < 20000 || after.Unlinks-before.Unlinks < 20000 {
		t.Fatalf("too little churn: %+v", after)
	}
	if st.Live > base.Live+2048 || st.LiveSlots > base.LiveSlots+1 || st.HighWater > 2*base.HighWater+4096 || info.Translations > 4 {
		t.Fatalf("arena grows with invalidations: %+v, was %+v (%d translations)", st, base, info.Translations)
	}
	ar := info.Arena
	cpu.ReleaseCode(c.Mem)
	if _, ok := x.SpaceInfo(c.Mem); ok {
		t.Fatal("space still there after ReleaseCode")
	}
	if _, err := ar.Alloc(16); !errors.Is(err, jit.ErrClosed) {
		t.Fatalf("arena not closed: %v", err)
	}
	if x.Stats().Released != after.Released+1 {
		t.Fatalf("release not counted: %+v", x.Stats())
	}
	// the machine still runs (a new space)
	ref := cpu.TMachine(t, cpu.EngineInterp, a.bytes(), func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDI] = 100000, cpu.TCode+0x1001 })
	ref.Run(400 + 200000 + 1000)
	c.Run(1000)
	if c.R != ref.R || c.RIP != ref.RIP {
		t.Fatalf("after release: rip %#x rdx %#x, reference rip %#x rdx %#x", c.RIP, c.R[cpu.RDX], ref.RIP, ref.R[cpu.RDX])
	}
	cpu.ReleaseCode(c.Mem)
}

// Stale store-table entries under chained execution (the J2c reviewer's
// case): A stores into a chunk natively (the CPU's store table holds it),
// A and B stay linked while a NEW block Q is decoded on that chunk (called
// every 8th iteration); the next native store of the chain into Q's imm must
// miss, take the Go path and invalidate Q, so the next call runs the new
// imm.
func TestJITChainStaleStoreTable(t *testing.T) {
	const extra = 0x600000
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	a := newX86(0x2000, cpu.TCode)
	// A: mov [rsi], ecx ; add ebp, 1 ; test ecx, 7 ; jnz B ; call Q ; jmp B
	a.org(0).raw(0x89, 0x0E, 0x83, 0xC5, 0x01, 0xF7, 0xC1, 7, 0, 0, 0).jcc(ccNZ, a.addr(0x1000)).call(extra + 0x1000).jmp(a.addr(0x1000))
	// B: dec ecx ; jnz A ; hyper 0
	a.org(0x1000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	q := newX86(0x2000, extra)
	q.org(0x1000).raw(0xBA, 1, 0, 0, 0, 0x01, 0xD0, 0xC3) // Q: mov edx, imm32 ; add eax, edx ; ret
	setup := func(c *cpu.CPU) {
		if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
			t.Fatal(err)
		}
		c.Mem.Write(extra, q.bytes())
		c.R[cpu.RSI], c.R[cpu.RCX], c.R[cpu.RAX] = extra+0x1001, 101, 0
	}
	engineCase(t, x, "stale store table", a.bytes(), setup, []int{1 << 20})
	for _, n := range []int{3, 17, 64, 200} {
		engineCase(t, x, fmt.Sprintf("stale store table slices %d", n), a.bytes(), setup, []int{n, n, n, n, n, n, n, n, n, n})
	}
	allBudgets(t, x, "stale store table", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 20 }, 60)
	st := x.Stats()
	linkStats(t, "stale store table", st)
	if st.Links < 3 || st.ChainedCalls == 0 || st.FastStores == 0 || st.SlowPath == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// The fuzz loop programs with their blocks spread over pages (each block a
// separate block, joined by links), many seeds.
func TestJITChainFuzzSpread(t *testing.T) {
	x := newExec(t, 16<<20)
	n := 1500
	if testing.Short() || cpu.RaceOn {
		n = 300
	}
	fails := 0
	for _, seed := range []int64{11, 22, 33, 44} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			kind := i % 3
			code := spreadLoopProgram(r, kind)
			setup := fuzzMemSetup(r.Int63(), true)
			if kind == 0 {
				setup = qaSetup(r.Int63(), r.Intn(2) == 0)
			}
			budgets := cpu.RandBudgets(r)
			if r.Intn(2) == 0 {
				for j := range budgets {
					budgets[j] *= 1 + r.Intn(20)
				}
			}
			if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
				t.Errorf("seed %d case %d code % x: %s", seed, i, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	st := x.Stats()
	linkStats(t, "spread fuzz", st)
	if st.Links < uint64(n) || st.ChainedCalls == 0 {
		t.Fatalf("too few links: %+v", st)
	}
}

// spreadLoopProgram is loopProgram with each block on its own page, the
// blocks joined by jmp rel32 (the last one back to the first).
func spreadLoopProgram(r *rand.Rand, kind int) []byte {
	nb := 1 + r.Intn(4)
	a := newX86((nb+1)*0x1000, cpu.TCode)
	for i := range nb {
		var code []byte
		switch kind {
		case 0:
			for range 1 + r.Intn(10) {
				code = append(code, genInstr(r)...)
			}
		case 1:
			for range 1 + r.Intn(10) {
				if r.Intn(2) == 0 {
					code = append(code, genMemInstr(r)...)
				} else {
					code = append(code, genInstr(r)...)
				}
			}
		default:
			b := genBranchBlock(r)
			code = b[:len(b)-len(cpu.Stop())]
		}
		a.org(i * 0x1000).raw(code...)
		if r.Intn(3) == 0 {
			a.raw(0x48, 0x85, 0xC0, 0x75, 0x00)
		}
		a.jmp(a.addr((i + 1) % nb * 0x1000))
	}
	a.org(nb * 0x1000).hyper(0)
	return a.bytes()
}

// A flush forgets the translations it drops on their blocks too: a block
// not run since the flush must not keep its stale translation (and through
// its exits and links the rest of the flushed epoch) reachable. Every
// handle on a cached block is a live translation or one of the executor's
// two shared markers.
func TestJITFlushForgetsHandles(t *testing.T) {
	x := newExec(t, 1)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	c := cpu.TMachine(t, cpu.EngineJIT, ringOfPages(14, 64), func(c *cpu.CPU) { c.R[cpu.RCX] = 30 })
	c.Run(1 << 20)
	info, ok := x.SpaceInfo(c.Mem)
	if !ok || info.Epoch == 0 {
		t.Fatalf("no flush: %+v", info)
	}
	handles := map[any]bool{}
	for _, b := range cpu.CachedBlocks(c.Mem) {
		if h := b.ExecHandle(); h != nil {
			handles[h] = true
		}
	}
	if len(handles) > info.Translations+2 {
		t.Fatalf("%d distinct handles on cached blocks, %d live translations: stale translations stay reachable", len(handles), info.Translations)
	}
}
