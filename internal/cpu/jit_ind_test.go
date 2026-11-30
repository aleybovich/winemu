package cpu_test

// Tests of the inline indirect-branch lookup (plan-jit.md J6a, docs/jit.md
// "Indirect lookup"): ret, ret n, jmp/call through a register or memory
// branch natively into the translation of their run-time target when the
// space's lookup table holds it. Complete outcomes under EngineJIT against
// the reference interpreter, plus the counters that show the path was taken.

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

func indStats(t *testing.T, name string, st jit.Stats) {
	t.Helper()
	t.Logf("%s: ind exits %d fills %d clears %d; links %d unlinks %d flushes %d chained calls %d, native calls %d, budget exits %d, native instrs %d",
		name, st.IndExits, st.IndFills, st.IndClears, st.Links, st.Unlinks, st.Flushes, st.ChainedCalls, st.Native, st.BudgetExits, st.NativeInstrs)
}

// leafCallLoop: P0: A: call F ; R: dec ecx ; jnz A ; hyper 0
// P1: F: add rdx, rax ; ret
func leafCallLoop() []byte {
	a := newX86(0x2000, cpu.TCode)
	a.org(0).call(a.addr(0x1000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
	return a.bytes()
}

// A leaf call in a loop: after the first ret has filled the table, the
// whole loop (call linked, ret through the lookup, jnz linked) runs in a
// handful of native calls; every budget cuts it exactly.
func TestJITIndLeafCallLoop(t *testing.T) {
	x := newExec(t, 16<<20)
	const iters = 1_000_000
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RAX] = iters, 3 }
	engineCase(t, x, "leaf call loop", leafCallLoop(), setup, []int{1 << 30})
	st := x.Stats()
	indStats(t, "leaf call loop", st)
	calls := st.Native + st.BudgetExits
	if st.IndFills == 0 || st.IndExits > 3 || calls > 5*iters/jit.MaxCallBudget+20 || st.NativeInstrs < 5*iters-100 {
		t.Fatalf("ret not chained through the lookup: %+v", st)
	}
	allBudgets(t, x, "leaf call loop", leafCallLoop(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 7 }, 45)
}

// Under checkjit nothing is filled and no call chains, though the probes
// are in the code (the table stays empty: every probe misses).
func TestJITIndNeverUnderCheckJIT(t *testing.T) {
	x := newExec(t, 16<<20)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RAX] = 300, 3 }
	for _, n := range []int{1, 7, 100, 1 << 20} {
		if d := cpu.CompareCheckJIT(t, x, leafCallLoop(), setup, n); d != "" {
			t.Fatalf("budget %d: %s", n, d)
		}
	}
	if st := x.Stats(); st.IndFills != 0 || st.ChainedCalls != 0 || st.Links != 0 || st.IndExits == 0 {
		t.Fatalf("checkjit filled or chained: %+v", st)
	}
}

type indCase struct {
	name  string
	build func(a *x86)
	setup func(c *cpu.CPU)
	size  int
	// minimum fills; a case whose targets thrash may need more
	fills uint64
}

// Every transfer form that probes, in loops (cut at every budget and run
// long, in slices).
func TestJITIndForms(t *testing.T) {
	cases := []indCase{
		{name: "nested calls", build: func(a *x86) {
			// A: call F ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, 1 ; call G ; add rdx, rax ; ret ; G (P2): add rax, 3 ; ret
			a.org(0).call(a.addr(0x1000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01).call(a.addr(0x2000)).raw(0x48, 0x01, 0xC2, 0xC3)
			a.org(0x2000).raw(0x48, 0x83, 0xC0, 0x03, 0xC3)
		}, fills: 2},
		{name: "recursion", build: func(a *x86) {
			// A: mov edi, 5 ; call F ; dec ecx ; jnz A ; hyper 0
			// F (P1): add rdx, rdi ; dec edi ; jz L ; call F ; L: add rdx, 1 ; ret
			a.org(0).raw(0xBF, 5, 0, 0, 0).call(a.addr(0x1000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x01, 0xFA, 0xFF, 0xCF, 0x74, 0x05).call(a.addr(0x1000)).raw(0x48, 0x83, 0xC2, 0x01, 0xC3)
		}, fills: 2},
		{name: "ret n", build: func(a *x86) {
			// A: push rcx ; call F ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, [rsp+8] ; ret 8
			a.org(0).raw(0x51).call(a.addr(0x1000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x03, 0x54, 0x24, 0x08, 0xC2, 0x08, 0x00)
		}, fills: 1},
		{name: "call reg", build: func(a *x86) {
			// A: call rdi ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, rax ; ret
			a.org(0).raw(0xFF, 0xD7, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
		}, setup: func(c *cpu.CPU) { c.R[cpu.RDI] = cpu.TCode + 0x1000 }, fills: 2},
		{name: "call mem", build: func(a *x86) {
			// A: call [rbx+8] ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, rax ; ret
			a.org(0).raw(0xFF, 0x53, 0x08, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
		}, setup: func(c *cpu.CPU) { c.Mem.W64(cpu.TData+0x108, cpu.TCode+0x1000) }, fills: 2},
		{name: "jmp reg", build: func(a *x86) {
			// A: mov esi, ecx ; and esi, 1 ; shl esi, 12 ; add rsi, rdi ; jmp rsi
			// H0 (P1): add rdx, 1 ; jmp B ; H1 (P2): add rdx, 5 ; jmp B ; B (P3): dec ecx ; jnz A ; hyper 0
			a.org(0).raw(0x89, 0xCE, 0x83, 0xE6, 0x01, 0xC1, 0xE6, 0x0C, 0x48, 0x01, 0xFE, 0xFF, 0xE6)
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01).jmp(a.addr(0x3000))
			a.org(0x2000).raw(0x48, 0x83, 0xC2, 0x05).jmp(a.addr(0x3000))
			a.org(0x3000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, setup: func(c *cpu.CPU) { c.R[cpu.RDI] = cpu.TCode + 0x1000 }, fills: 2},
		{name: "jump table", build: func(a *x86) {
			// A: mov eax, ecx ; and eax, 3 ; jmp [rbx+rax*8] ; Hi (P1..P4): add rdx, i+1 ; jmp B ; B (P5): dec ecx ; jnz A ; hyper 0
			a.org(0).raw(0x89, 0xC8, 0x83, 0xE0, 0x03, 0xFF, 0x24, 0xC3)
			for i := range 4 {
				a.org(0x1000*(i+1)).raw(0x48, 0x83, 0xC2, byte(i+1)).jmp(a.addr(0x5000))
			}
			a.org(0x5000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, setup: func(c *cpu.CPU) {
			for i := range 4 {
				c.Mem.W64(cpu.TData+0x100+8*uint64(i), cpu.TCode+0x1000*uint64(i+1))
			}
		}, size: 0x6000, fills: 4},
		{name: "overwritten return address", build: func(a *x86) {
			// A: call F ; R: add rdx, 1 ; dec ecx ; jnz A ; hyper 0
			// F (P1): test ecx, 1 ; jz K ; mov [rsp], rsi ; K: ret
			// S (P2): add rdx, 100 ; dec ecx ; jnz A ; hyper 0
			a.org(0).call(a.addr(0x1000)).raw(0x48, 0x83, 0xC2, 0x01, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0xF7, 0xC1, 1, 0, 0, 0, 0x74, 0x04, 0x48, 0x89, 0x34, 0x24, 0xC3)
			a.org(0x2000).raw(0x48, 0x83, 0xC2, 0x64, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}, setup: func(c *cpu.CPU) { c.R[cpu.RSI] = cpu.TCode + 0x2000 }, fills: 2},
		{name: "untranslated target", build: func(a *x86) {
			// A: call F ; R: hyper 5 (no effect; never translated: R is declined) ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, rax ; ret
			a.org(0).call(a.addr(0x1000)).hyper(5).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
			a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
		}},
		{name: "stop through a hit", build: func(a *x86) {
			// A: call F ; R: dec ecx ; jnz A ; hyper 0 (Stop, in R: reached through the lookup) ; F (P1): add rdx, 1 ; ret
			a.org(0).call(a.addr(0x1000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0).jmp(a.addr(0))
			a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0xC3)
		}, fills: 1},
	}
	for _, k := range cases {
		x := newExec(t, 16<<20)
		size := k.size
		if size == 0 {
			size = 0x4000
		}
		a := newX86(size, cpu.TCode)
		k.build(a)
		code := a.bytes()
		setup := func(c *cpu.CPU) {
			c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RAX] = cpu.TData+0x100, 9, 2
			if k.setup != nil {
				k.setup(c)
			}
		}
		allBudgets(t, x, k.name, code, setup, 70)
		engineCase(t, x, k.name+" long", code, func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 3000 }, []int{1 << 20, 1 << 20})
		r := rand.New(rand.NewSource(int64(len(k.name))))
		for i := range 50 {
			engineCase(t, x, fmt.Sprintf("%s slices %d", k.name, i), code, func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 40 }, cpu.RandBudgets(r))
		}
		st := x.Stats()
		indStats(t, k.name, st)
		switch {
		case k.fills == 0:
			if st.IndFills != 0 || st.IndExits == 0 {
				t.Errorf("%s: a declined target was filled: %+v", k.name, st)
			}
		case st.IndFills < k.fills || st.ChainedCalls == 0 || st.IndExits > st.IndFills+st.Flushes+200:
			t.Errorf("%s: lookup not used: %+v", k.name, st)
		}
	}
}

// indCollisions returns n offsets in the code chunk (one per page from page
// 1 on, at least lo into the page) whose addresses share one lookup slot with
// TCode+o0.
func indCollisions(o0, lo, n int) []int {
	s := jit.IndSlot(cpu.TCode + uint64(o0))
	var offs []int
	for p := 1; len(offs) < n && p < 15; p++ {
		for o := lo; o < 0x1000-0x40; o++ {
			if jit.IndSlot(cpu.TCode+uint64(p*0x1000+o)) == s {
				offs = append(offs, p*0x1000+o)
				break
			}
		}
	}
	return offs
}

// Return targets that share a slot: the full tag compare tells them apart
// and every fill replaces the other one (the targets alternate).
func TestJITIndCollision(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x4000, cpu.TCode)
	// A (P0): call F ; R1: jmp C2 ; C2 (R2 = C2+5 collides with R1): call F ; R2: add rdx, 3 ; dec ecx ; jnz A ; hyper 0
	// F (P1+0x800): add rdx, 1 ; ret
	offs := indCollisions(5, 5, 1)
	if len(offs) < 1 || offs[0] >= 0x1800-0x20 && offs[0] < 0x2000 {
		t.Fatalf("no usable colliding offset: %#x", offs)
	}
	r2 := offs[0]
	a.org(0).call(a.addr(0x1000 + 0x800)).jmp(a.addr(r2 - 5))
	a.org(0x1000+0x800).raw(0x48, 0x83, 0xC2, 0x01, 0xC3)
	a.org(r2-5).call(a.addr(0x1000+0x800)).raw(0x48, 0x83, 0xC2, 0x03, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	if jit.IndSlot(cpu.TCode+5) != jit.IndSlot(cpu.TCode+uint64(r2)) {
		t.Fatal("targets do not collide")
	}
	setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 9 }
	allBudgets(t, x, "collision", a.bytes(), setup, 60)
	engineCase(t, x, "collision long", a.bytes(), func(c *cpu.CPU) { c.R[cpu.RCX] = 5000 }, []int{1 << 20})
	st := x.Stats()
	indStats(t, "collision", st)
	if st.IndFills < 5000 || st.IndExits < 5000 {
		t.Fatalf("collision not exercised (every ret should miss and refill): %+v", st)
	}
}

// Two return targets 4 GiB apart: equal low 32 bits, the same slot; only
// the full 64-bit tag compare tells them apart.
func TestJITIndCollision4G(t *testing.T) {
	const hi = cpu.TCode + 1<<32
	x := newExec(t, 16<<20)
	// A (P0): call F ; R: add rdx, 1 ; dec ecx ; jnz A ; hyper 0 (R = TCode+5)
	// F (P1): add rdx, rax ; test ecx, 1 ; jz K ; jmp rdi (H) ; K: ret
	// H (hi+3): call rsi (G) ; RH (hi+5, the low 32 bits of R): add rdx, 7 ; ret (to R)
	// G (P1+0x100): add rdx, 1 ; ret
	a := newX86(0x2000, cpu.TCode)
	a.org(0).call(a.addr(0x1000)).raw(0x48, 0x83, 0xC2, 0x01, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xF7, 0xC1, 1, 0, 0, 0, 0x74, 0x02, 0xFF, 0xE7, 0xC3)
	a.org(0x1100).raw(0x48, 0x83, 0xC2, 0x01, 0xC3)
	h := newX86(0x100, hi)
	h.org(3).raw(0xFF, 0xD6, 0x48, 0x83, 0xC2, 0x07, 0xC3)
	if jit.IndSlot(cpu.TCode+5) != jit.IndSlot(hi+5) {
		t.Fatal("targets do not collide")
	}
	setup := func(c *cpu.CPU) {
		if _, err := c.Mem.Map(hi, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "hi"); err != nil {
			t.Fatal(err)
		}
		c.Mem.Write(hi, h.bytes())
		c.R[cpu.RCX], c.R[cpu.RAX], c.R[cpu.RDI], c.R[cpu.RSI] = 9, 2, hi+3, cpu.TCode+0x1100
	}
	allBudgets(t, x, "collision 4G", a.bytes(), setup, 60)
	engineCase(t, x, "collision 4G long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 4000 }, []int{1 << 20})
	st := x.Stats()
	indStats(t, "collision 4G", st)
	if st.IndFills < 1000 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// A nested Run (callback hypercall) from a block reached through the
// lookup, whose callback is itself a ret chain.
func TestJITIndNestedRun(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x5000, cpu.TCode)
	// A: call F ; R: add rdi, 1 ; hyper 4 ; dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, rax ; ret
	a.org(0).call(a.addr(0x1000)).raw(0x48, 0x83, 0xC7, 0x01).hyper(4).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
	// callback C (P2): mov ebp, 4 ; L: call G ; dec ebp ; jnz L ; hyper 0 ; G (P3): add rsi, 3 ; ret
	a.org(0x2000).raw(0xBD, 4, 0, 0, 0).call(a.addr(0x3000)).raw(0xFF, 0xCD).jcc(ccNZ, a.addr(0x2005)).hyper(0)
	a.org(0x3000).raw(0x48, 0x83, 0xC6, 0x03, 0xC3)
	setup := func(c *cpu.CPU) {
		c.R[cpu.RCX], c.R[cpu.RAX] = 6, 1
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			switch idx {
			case 0:
				c.Stop = true
			case 4:
				rip, rsp := c.RIP, c.R[cpu.RSP]
				c.RIP = cpu.TCode + 0x2000
				c.Run(1000)
				c.RIP, c.R[cpu.RSP], c.Stop = rip, rsp, false
			}
		}
	}
	allBudgets(t, x, "nested", a.bytes(), setup, 40)
	engineCase(t, x, "nested long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 2000 }, []int{1 << 20})
	if st := x.Stats(); st.IndFills < 2 || st.ChainedCalls == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// Self-modifying code where the modified block is a lookup target: R (the
// return target) has its imm32 rewritten every 4th iteration; its entry must
// go with it, so the next ret reaches Go and runs the new code.
func TestJITIndSelfModifyingTarget(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x2000, cpu.TCode)
	// A: call F ; R: mov eax, imm32 ; add edx, eax ; dec ecx ; jnz A ; hyper 0
	// F (P1): test ecx, 3 ; jnz K ; mov [rdi], ecx (R's imm32) ; K: ret
	a.org(0).call(a.addr(0x1000)).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	a.org(0x1000).raw(0xF7, 0xC1, 3, 0, 0, 0, 0x75, 0x02, 0x89, 0x0F, 0xC3)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDX], c.R[cpu.RDI] = 13, 0, cpu.TCode+6 }
	allBudgets(t, x, "smc target", a.bytes(), setup, 60)
	engineCase(t, x, "smc target long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 4000 }, []int{1 << 20})
	st := x.Stats()
	indStats(t, "smc target", st)
	if st.IndFills < 500 || st.IndClears < 500 || st.ChainedCalls == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// Unmap and decommit (hypercalls 2, 3) of a chunk holding a lookup target
// (the return target of a call made from that chunk); after the decommit a
// ret is written there (hypercall 1) and called.
func TestJITIndUnmapTarget(t *testing.T) {
	const extra = 0x600000
	for _, hc := range []byte{2, 3} {
		x := newExec(t, 16<<20)
		a := newX86(0x2000, cpu.TCode)
		// loop: call X ; dec ecx ; jnz loop ; hyper hc ; hyper 1 (ret at X) ; call X ; hyper 0
		a.org(0).call(extra).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(hc).hyper(1).call(extra).hyper(0)
		a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3) // G (P1): add rdx, rax ; ret
		e := newX86(0x100, extra)
		e.org(0).call(cpu.TCode+0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0xC3) // X: call G ; RX: add rdx, 1 ; ret
		setup := func(c *cpu.CPU) {
			if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
				t.Fatal(err)
			}
			c.Mem.Write(extra, e.bytes())
			c.R[cpu.RCX], c.R[cpu.RAX], c.R[cpu.RDI], c.R[cpu.RSI] = 20, 5, extra, 0xC3
		}
		name := fmt.Sprintf("hypercall %d", hc)
		allBudgets(t, x, name, a.bytes(), setup, 120)
		st := x.Stats()
		indStats(t, name, st)
		if st.IndFills < 2 || st.IndClears == 0 {
			t.Errorf("%s: no entry for the unmapped code or not cleared: %+v", name, st)
		}
	}
}

// callRing: n functions, one per page from page 1, each called from the
// loop at P0 (call Fi ; ...), each ending in ret, with k ALU ops.
func callRing(n, k int) []byte {
	a := newX86((n+1)*0x1000, cpu.TCode)
	a.org(0)
	for i := range n {
		a.call(a.addr((i + 1) * 0x1000))
	}
	a.raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	for i := range n {
		a.org((i + 1) * 0x1000)
		for j := range k {
			a.raw(0x48, 0x83, 0xC0+2*byte(j%2), byte(i+j))
		}
		a.raw(0xC3)
	}
	return a.bytes()
}

// A tiny arena: flushes clear the table, everything stays exact.
func TestJITIndArenaExhaustion(t *testing.T) {
	x := newExec(t, 1)
	code := callRing(12, 40)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 30 }
	engineCase(t, x, "call ring in one page", code, setup, []int{1 << 20})
	for _, n := range []int{1, 13, 77, 500} {
		engineCase(t, x, fmt.Sprintf("call ring slices %d", n), code, setup, []int{n, n, n, n, n, n, n, n})
	}
	st := x.Stats()
	indStats(t, "exhaustion", st)
	if st.Flushes == 0 || st.IndFills == 0 || st.IndClears == 0 {
		t.Fatalf("no flush or no fills: %+v", st)
	}
}

// Generation changes (SetCountMem) with entries present: the space flushes,
// the table is emptied, nothing of the old generation is entered.
func TestJITIndSettingsChange(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x3000, cpu.TCode)
	// A: call F ; R: test ecx, 7 ; jnz B ; hyper 6 (toggle) ; B: dec ecx ; jnz A ; hyper 0 ; F (P1): add rdx, 1 ; ret
	a.org(0).call(a.addr(0x1000)).raw(0xF7, 0xC1, 7, 0, 0, 0).jcc(ccNZ, a.addr(0x2000)).hyper(6).jmp(a.addr(0x2000))
	a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0xC3)
	a.org(0x2000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	on := false
	setup := func(c *cpu.CPU) {
		c.R[cpu.RCX] = 40
		h := c.Hyper
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			if idx == 6 {
				if c.Engine == cpu.EngineJIT {
					on = !on
					x.SetCountMem(on)
				}
				return
			}
			h(c, idx)
		}
	}
	allBudgets(t, x, "settings", a.bytes(), setup, 40)
	engineCase(t, x, "settings long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 4000 }, []int{1 << 20})
	st := x.Stats()
	indStats(t, "settings", st)
	if st.Flushes < 100 || st.IndFills < 100 || st.IndClears < 100 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// A freed slot reused by a different block: R (a lookup target) dies by a
// write into its page, the next translation (Q, the same shape, other
// constants) takes R's arena slot, and a ret to R's guest RIP must not enter
// Q's code through a stale entry.
func TestJITIndFreedSlotReused(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	a := newX86(0x6000, cpu.TCode)
	const r, q = 0x1000, 0x4000
	// A (P0): push R ; jmp F ; F (P2): add rax, 1 ; ret
	// R (P1): add rdx, 1 ; dec ecx ; jnz A ; jmp P3
	// P3: hyper 0 (Stop: the check below) ; hyper 1 (a byte into R's page) ; jmp Q
	// Q (P4): add rdx, 7 ; dec ecx ; jnz A ; jmp P5 (R's shape: the same translation size)
	// P5: push R ; ret (to R's guest RIP)
	a.org(0).raw(0x68).raw(imm32(cpu.TCode + r)...).jmp(a.addr(0x2000))
	a.org(r).raw(0x48, 0x83, 0xC2, 0x01, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).jmp(a.addr(0x3000))
	a.org(0x2000).raw(0x48, 0x83, 0xC0, 0x01, 0xC3)
	a.org(0x3000).hyper(0).hyper(1).jmp(a.addr(q))
	a.org(q).raw(0x48, 0x83, 0xC2, 0x07, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).jmp(a.addr(0x5000))
	a.org(0x5000).raw(0x68).raw(imm32(cpu.TCode + r)...).raw(0xC3)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDI], c.R[cpu.RSI] = 6, cpu.TCode+r+0x800, 0x90 }
	engineCase(t, x, "freed slot", a.bytes(), setup, []int{1 << 20, 1 << 20})
	allBudgets(t, x, "freed slot", a.bytes(), setup, 60)
	st := x.Stats()
	indStats(t, "freed slot", st)
	if st.IndFills < 2 || st.IndClears == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

func imm32(v uint64) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// ReleaseCode with entries present: the table goes with the space; a new
// space starts empty and runs exactly.
func TestJITIndRelease(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RAX] = 100000, 3 }
	c := cpu.TMachine(t, cpu.EngineJIT, leafCallLoop(), setup)
	c.Run(5000)
	info, ok := x.SpaceInfo(c.Mem)
	if !ok || info.IndEntries == 0 {
		t.Fatalf("no entries: %+v", info)
	}
	ar := info.Arena
	cpu.ReleaseCode(c.Mem)
	if _, ok := x.SpaceInfo(c.Mem); ok {
		t.Fatal("space still there after ReleaseCode")
	}
	if _, err := ar.Alloc(16); !errors.Is(err, jit.ErrClosed) {
		t.Fatalf("arena not closed: %v", err)
	}
	c.Run(5000)
	if info, _ := x.SpaceInfo(c.Mem); info.IndEntries == 0 {
		t.Fatalf("new space not filled: %+v", info)
	}
	ref := cpu.TMachine(t, cpu.EngineInterp, leafCallLoop(), setup)
	ref.Run(10000)
	if c.R != ref.R || c.RIP != ref.RIP {
		t.Fatalf("after release: rip %#x regs %x, reference rip %#x regs %x", c.RIP, c.R, ref.RIP, ref.R)
	}
	cpu.ReleaseCode(c.Mem)
}

// Two threads of one address space in alternating slices with ret chains,
// and a write from outside between slices that kills the lookup target
// both threads return to.
func TestJITIndTwoThreadsAndOutsideWrite(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	a := newX86(0x2000, cpu.TCode)
	// A: call F ; R: mov esi, imm32 ; add edx, esi ; dec ecx ; jnz A ; hyper 0
	// F (P1): add rax, 1 ; mov [rbx], rax ; ret
	a.org(0).call(a.addr(0x1000)).raw(0xBE, 1, 0, 0, 0, 0x01, 0xF2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	a.org(0x1000).raw(0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x03, 0xC3)
	type machine struct{ t1, t2 *cpu.CPU }
	mk := func(eng cpu.Engine) machine {
		c1 := cpu.TMachine(t, eng, a.bytes(), func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, 1<<30 })
		c2 := cpu.New(c1.Mem)
		c2.Engine, c2.RIP, c2.Hyper = eng, cpu.TCode+0x1000, c1.Hyper // starts in F: its first ret pops the return address set below
		c2.R[cpu.RSP], c2.R[cpu.RBX], c2.R[cpu.RCX] = cpu.TData+0x4000, cpu.TData+0x200, 1<<30
		c1.Mem.W64(cpu.TData+0x4000, cpu.TCode+5)
		return machine{c1, c2}
	}
	ref, got := mk(cpu.EngineInterp), mk(cpu.EngineJIT)
	defer cpu.ReleaseCode(got.t1.Mem)
	slices := [][2]int{{7, 5}, {1, 1}, {64, 3}, {2, 300}, {1000, 999}, {5, 5}, {250, 1}, {33, 34}}
	for round := range 400 {
		s := slices[round%len(slices)]
		for _, m := range []machine{ref, got} {
			m.t1.Run(s[0])
			m.t2.Run(s[1])
			if round%3 == 2 { // the outside write: R's imm32
				m.t1.Mem.W8(cpu.TCode+6, uint8(round))
			}
		}
		for i, p := range [][2]*cpu.CPU{{ref.t1, got.t1}, {ref.t2, got.t2}} {
			if p[0].R != p[1].R || p[0].RIP != p[1].RIP || p[0].ICount != p[1].ICount {
				t.Fatalf("round %d thread %d: rip %#x icount %d regs %x, reference rip %#x icount %d regs %x",
					round, i+1, p[1].RIP, p[1].ICount, p[1].R, p[0].RIP, p[0].ICount, p[0].R)
			}
		}
		for _, off := range []uint64{0x100, 0x200} {
			if g, w := got.t1.Mem.R64(cpu.TData+off), ref.t1.Mem.R64(cpu.TData+off); g != w {
				t.Fatalf("round %d: data %#x = %#x, reference %#x", round, off, g, w)
			}
		}
	}
	st := x.Stats()
	indStats(t, "two threads", st)
	if st.IndFills < 100 || st.IndClears < 100 || st.ChainedCalls == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// safeInstrs keeps generated body instructions that leave RSP alone and do
// not branch (checked once on the interpreter), so that the call/ret
// structure of indProgram survives the random bodies; memory forms may
// still overwrite return addresses through RSP-based operands.
type safeInstrs struct{ c *cpu.CPU }

func newSafeInstrs(t *testing.T) *safeInstrs {
	return &safeInstrs{c: cpu.TMachine(t, cpu.EngineInterp, cpu.Stop(), nil)}
}

func (f *safeInstrs) ok(ins []byte) (ok bool) {
	c := f.c
	c.Mem.Write(cpu.TCode, cpu.Cat(ins, cpu.Stop()))
	for i := range c.R {
		c.R[i] = 0x9E3779B97F4A7C15 * uint64(i+3)
	}
	for _, i := range []int{3, 5, 6, 7} {
		c.R[i] = cpu.TData + 0x1000
	}
	const sp = cpu.TData + 0x8000
	c.R[cpu.RSP], c.R[cpu.RCX], c.RIP, c.Stop = sp, 5, cpu.TCode, false
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	c.Run(1)
	return c.R[cpu.RSP] == sp && c.RIP == cpu.TCode+uint64(len(ins))
}

func (f *safeInstrs) body(r *rand.Rand, max int) []byte {
	var code []byte
	for n := r.Intn(max + 1); n > 0; {
		ins := genInstr(r)
		if r.Intn(2) == 0 {
			ins = genMemInstr(r)
		}
		if f.ok(ins) {
			code = append(code, ins...)
			n--
		}
	}
	return code
}

// indProgram is an endless loop (the budgets end it) of call sites and
// indirect jumps: direct, register and memory calls of 1 to 4 functions
// (ret or ret 8, some nesting a call or recursing), jmp through a register,
// through memory and through a jump table, with random bodies between.
// Pointers live in a table at TCode+0xC000 reached RIP-relative.
func indProgram(r *rand.Rand, f *safeInstrs) []byte {
	const tab, cases = 0xC000, 0x8000
	a := newX86(0xD000, cpu.TCode)
	nt := 0
	ptr := func(to uint64) int { // a table slot holding to: its offset
		o := tab + 8*nt
		nt++
		v := to
		for i := range 8 {
			a.b[o+i] = byte(v >> (8 * i))
		}
		return o
	}
	ripRel := func(o int) *x86 { return a.rel(a.addr(o)) } // disp32 to TCode+o, after the opcode bytes
	nf := 1 + r.Intn(4)
	retN := make([]bool, nf)
	fn := func(i int) uint64 { return a.addr((i + 1) * 0x1000) }
	for i := range nf {
		retN[i] = r.Intn(4) == 0
	}
	for i := range nf {
		a.org((i + 1) * 0x1000).raw(f.body(r, 4)...)
		switch r.Intn(4) {
		case 0: // nested call of a later function
			if j := i + 1 + r.Intn(nf); j < nf {
				if retN[j] {
					a.raw(0x50)
				}
				a.call(fn(j))
			}
		case 1: // recursion while al & 3 == 0
			if retN[i] { // test al, 3 ; jnz over (push rax ; call self)
				a.raw(0xA8, 0x03, 0x75, 0x06, 0x50)
			} else {
				a.raw(0xA8, 0x03, 0x75, 0x05)
			}
			a.call(fn(i))
		}
		a.raw(f.body(r, 2)...)
		if retN[i] {
			a.raw(0xC2, 0x08, 0x00)
		} else {
			a.raw(0xC3)
		}
	}
	a.org(0)
	nc := 0
	caseBlock := func(cont uint64) uint64 { // body ; jmp cont
		at := cases + 0x100*nc
		nc++
		save := a.pos
		a.org(at).raw(f.body(r, 3)...).jmp(cont)
		a.pos = save
		return a.addr(at)
	}
	for range 1 + r.Intn(5) {
		a.raw(f.body(r, 3)...)
		i := r.Intn(nf)
		switch k := r.Intn(7); k {
		case 0, 1, 2: // call rel32 / mov rax, [rip+d] ; call rax / call [rip+d]
			if retN[i] {
				a.raw(0x50)
			}
			switch k {
			case 0:
				a.call(fn(i))
			case 1:
				o := ptr(fn(i))
				a.raw(0x48, 0x8B, 0x05)
				ripRel(o).raw(0xFF, 0xD0)
			default:
				o := ptr(fn(i))
				a.raw(0xFF, 0x15)
				ripRel(o)
			}
		case 3, 4: // mov rax, [rip+d] ; jmp rax / jmp [rip+d]
			// the continuation is the next instruction: 7+2 or 6 bytes on
			n := 9
			if k == 4 {
				n = 6
			}
			o := ptr(caseBlock(a.addr(a.pos + n)))
			if k == 3 {
				a.raw(0x48, 0x8B, 0x05)
				ripRel(o).raw(0xFF, 0xE0)
			} else {
				a.raw(0xFF, 0x25)
				ripRel(o)
			}
		default: // mov eax, ecx ; and eax, 3 ; lea r11, [rip+tab] ; jmp [r11+rax*8]
			cont := a.addr(a.pos + 2 + 3 + 7 + 4)
			first := -1
			for range 4 {
				if o := ptr(caseBlock(cont)); first < 0 {
					first = o
				}
			}
			a.raw(0x89, 0xC8, 0x83, 0xE0, 0x03, 0x4C, 0x8D, 0x1D)
			ripRel(first).raw(0x41, 0xFF, 0x24, 0xC3)
		}
	}
	a.jmp(a.addr(0))
	return a.bytes()
}

// Differential fuzz of call/ret and indirect-jump programs under EngineJIT
// against the reference, in random slices.
func TestJITIndFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	f := newSafeInstrs(t)
	n := 20100 // >= 20,000 after the time-dependent skips
	if testing.Short() || cpu.RaceOn {
		n = 1500
	}
	r := rand.New(rand.NewSource(6006))
	fails, cases := 0, 0
	for i := range n {
		code := indProgram(r, f)
		setup := fuzzMemSetup(r.Int63(), true)
		budgets := cpu.RandBudgets(r)
		if r.Intn(2) == 0 {
			for j := range budgets {
				budgets[j] *= 1 + r.Intn(40)
			}
		}
		if bytes.Contains(code, []byte{0x0F, 0x31}) || bytes.Contains(code, []byte{0x0F, 0x01, 0xF9}) || bytes.Contains(code, []byte{0x0F, 0xC7}) { // rdtsc, rdtscp, rdrand: as the block fuzz's timeDependent
			continue
		}
		cases++
		if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
			t.Errorf("case %d: %s", i, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	indStats(t, fmt.Sprintf("ind fuzz (%d cases)", cases), st)
	if cases < n*9/10 || st.IndFills < uint64(cases) || st.ChainedCalls < uint64(cases)/4 {
		t.Fatalf("lookup not exercised: %+v", st)
	}
}

// The freed-slot scenario of TestJITIndFreedSlotReused with the reuse
// asserted: after R died, another translation occupies R's old chained entry
// address while the table no longer names it for R's guest RIP; the ret to
// R's RIP then runs R's (re-decoded) code.
func TestJITIndFreedSlotReusedDirect(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	a := newX86(0x6000, cpu.TCode)
	const r, q = 0x1000, 0x4000
	// as TestJITIndFreedSlotReused, but P3 is: hyper 0 ; hyper 1 ; hyper 0 ; jmp Q
	// and Q ends in: jmp P5 ; P5: hyper 0 ; push R ; ret
	a.org(0).raw(0x68).raw(imm32(cpu.TCode + r)...).jmp(a.addr(0x2000))
	a.org(r).raw(0x48, 0x83, 0xC2, 0x01, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).jmp(a.addr(0x3000))
	a.org(0x2000).raw(0x48, 0x83, 0xC0, 0x01, 0xC3)
	a.org(0x3000).hyper(0).hyper(1).hyper(0).jmp(a.addr(q))
	a.org(q).raw(0x48, 0x83, 0xC2, 0x07, 0xFF, 0xC9).jcc(ccNZ, a.addr(0x5000)).jmp(a.addr(0x5000))
	a.org(0x5000).hyper(0).raw(0x68).raw(imm32(cpu.TCode + r)...).raw(0xC3)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDI], c.R[cpu.RSI] = 6, cpu.TCode+r+0x800, 0x90 }
	c := cpu.TMachine(t, cpu.EngineJIT, a.bytes(), setup)
	defer cpu.ReleaseCode(c.Mem)
	ref := cpu.TMachine(t, cpu.EngineInterp, a.bytes(), setup)
	runN := func(n int, stop bool) {
		t.Helper()
		c.Run(n)
		ref.Run(n)
		if c.Stop != stop || c.R != ref.R || c.RIP != ref.RIP {
			t.Fatalf("stop %v rip %#x regs %x, reference rip %#x regs %x", c.Stop, c.RIP, c.R, ref.RIP, ref.R)
		}
	}
	run := func() { t.Helper(); runN(1<<20, true) }
	run() // the loop through R: R is a lookup target
	old, entry := x.IndProbe(c.Mem, cpu.TCode+r)
	if old == 0 || entry != old {
		t.Fatalf("R not in the table: chain %#x entry %#x", old, entry)
	}
	run() // hyper 1: R dies
	if chain, entry := x.IndProbe(c.Mem, cpu.TCode+r); chain != 0 || entry != 0 {
		t.Fatalf("R dead but chain %#x entry %#x", chain, entry)
	}
	run() // jmp Q, Q: translated into R's slot
	reused := false
	for _, ip := range []uint64{cpu.TCode + 0x3000 + 3*uint64(len(cpu.Stop())), cpu.TCode + q} {
		if chain, _ := x.IndProbe(c.Mem, ip); chain == old {
			reused = true
		}
	}
	if _, entry := x.IndProbe(c.Mem, cpu.TCode+r); !reused || entry != 0 {
		t.Fatalf("R's arena slot not reused (%v) or R still in the table (entry %#x, old %#x)", reused, entry, old)
	}
	for range 50 { // push R ; ret: R's code, not the slot's new tenant; then the loop A, F, R
		runN(3, false)
	}
}

// A lookup target's chunk is unmapped and mapped again with different code
// at the same addresses (hypercall 7, every 8th iteration): the ret from G
// to RX must run the new RX, never the old translation through the table.
func TestJITIndRemapTarget(t *testing.T) {
	const extra = 0x600000
	x := newExec(t, 16<<20)
	a := newX86(0x3000, cpu.TCode)
	// A: call X ; test ecx, 7 ; jnz B ; hyper 7 ; jmp B ; G (P1): add rdx, rax ; ret
	// B (P2): dec ecx ; jnz A ; hyper 0
	a.org(0).call(extra).raw(0xF7, 0xC1, 7, 0, 0, 0).jcc(ccNZ, a.addr(0x2000)).hyper(7).jmp(a.addr(0x2000))
	a.org(0x1000).raw(0x48, 0x01, 0xC2, 0xC3)
	a.org(0x2000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	variant := func(k byte) []byte { // X: call G ; RX: add rdx, k ; ret
		e := newX86(0x100, extra)
		e.org(0).call(cpu.TCode+0x1000).raw(0x48, 0x83, 0xC2, k, 0xC3)
		return e.bytes()
	}
	setup := func(c *cpu.CPU) {
		k := byte(1)
		load := func() {
			if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
				t.Fatal(err)
			}
			c.Mem.Write(extra, variant(k))
		}
		load()
		c.R[cpu.RCX], c.R[cpu.RAX] = 40, 5
		h := c.Hyper
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			if idx == 7 {
				c.Mem.Unmap(extra)
				k += 8
				load()
				return
			}
			h(c, idx)
		}
	}
	allBudgets(t, x, "remap", a.bytes(), setup, 60)
	engineCase(t, x, "remap long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 4000 }, []int{1 << 20})
	st := x.Stats()
	indStats(t, "remap", st)
	if st.IndFills < 500 || st.IndClears < 500 || st.ChainedCalls == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}
