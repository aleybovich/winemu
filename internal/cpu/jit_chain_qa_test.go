package cpu_test

// QA tests of block chaining (plan-jit.md J2d3, docs/jit.md): the cases of
// the stale-link review that jit_chain_test.go does not reach.

import (
	"testing"

	"winemu/internal/cpu"
)

// The exiting block of a chain (not the block the call entered) overwrites
// its own code while its tail runs on the block engine: A is entered, the
// call chains A -> B, B stops before its store (the code chunk always
// misses), the Go handler stores into B's imm32, B dies (its translation is
// freed, A's stub unlinked) and the run loop continues after the store with
// the dead B as predecessor.
func TestJITChainExitingBlockModifiesItself(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x3000, cpu.TCode)
	// A: add rsi, 1 ; jmp B
	a.org(0).raw(0x48, 0x83, 0xC6, 0x01).jmp(a.addr(0x1000))
	// B: mov eax, imm32 ; add edx, eax ; test ecx, 3 ; jnz C ; mov [rdi], ecx (B's imm32, every 4th time) ; jmp C
	a.org(0x1000).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xF7, 0xC1, 3, 0, 0, 0).jcc(ccNZ, a.addr(0x2000)).raw(0x89, 0x0F).jmp(a.addr(0x2000))
	// C: dec ecx ; jnz A ; hyper 0
	a.org(0x2000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDX], c.R[cpu.RDI] = 13, 0, cpu.TCode+0x1001 }
	allBudgets(t, x, "exiting block", a.bytes(), setup, 60)
	engineCase(t, x, "exiting block long", a.bytes(), func(c *cpu.CPU) { setup(c); c.R[cpu.RCX] = 3000 }, []int{1 << 20})
	st := x.Stats()
	linkStats(t, "exiting block", st)
	if st.Links == 0 || st.Unlinks == 0 || st.ChainedCalls == 0 || st.SlowPath == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// The translation settings change (generation bump: SetCountMem) while
// blocks are linked: the space flushes before its next block, nothing of the
// old generation runs or stays linked, and the run stays exact.
func TestJITChainSettingsChangeWithLinks(t *testing.T) {
	x := newExec(t, 16<<20)
	a := newX86(0x3000, cpu.TCode)
	// A: add rax, 2 ; mov [rbx], rax ; jmp B
	a.org(0).raw(0x48, 0x83, 0xC0, 0x02, 0x48, 0x89, 0x03).jmp(a.addr(0x1000))
	// B: add rdx, 1 ; test ecx, 7 ; jnz C ; hyper 6 (toggles the setting) ; jmp C
	a.org(0x1000).raw(0x48, 0x83, 0xC2, 0x01, 0xF7, 0xC1, 7, 0, 0, 0).jcc(ccNZ, a.addr(0x2000)).hyper(6).jmp(a.addr(0x2000))
	// C: dec ecx ; jnz A ; hyper 0
	a.org(0x2000).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	on := false
	setup := func(c *cpu.CPU) {
		c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, 40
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
	linkStats(t, "settings", st)
	if st.Flushes < 100 || st.Links < 100 || st.ChainedCalls == 0 || st.FastStores == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
}

// Two threads of one address space (two CPUs on one Memory, one space) in
// alternating slices, with a write from outside between slices (as
// WriteProcessMemory under the run lock, or an API writing code): a stub
// exit taken by one thread is linked by the other, links made by one are
// run by the other, and the outside write kills a linked block that both
// use.
func TestJITChainTwoThreadsAndOutsideWrite(t *testing.T) {
	x := newExec(t, 16<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	a := newX86(0x2000, cpu.TCode)
	// A: add rax, 1 ; mov [rbx], rax ; jmp B
	a.org(0).raw(0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x03).jmp(a.addr(0x1000))
	// B: mov esi, imm32 ; add edx, esi ; dec ecx ; jnz A ; hyper 0
	a.org(0x1000).raw(0xBE, 1, 0, 0, 0, 0x01, 0xF2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
	type machine struct{ t1, t2 *cpu.CPU }
	mk := func(eng cpu.Engine) machine {
		c1 := cpu.TMachine(t, eng, a.bytes(), func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, 1<<30 })
		c2 := cpu.New(c1.Mem)
		c2.Engine, c2.RIP, c2.Hyper = eng, cpu.TCode+0x1000, c1.Hyper
		c2.R[cpu.RSP], c2.R[cpu.RBX], c2.R[cpu.RCX] = cpu.TData+0x4000, cpu.TData+0x200, 1<<30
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
			if round%3 == 2 { // the outside write: B's imm32
				m.t1.Mem.W8(cpu.TCode+0x1001, uint8(round))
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
	linkStats(t, "two threads", st)
	if st.Links < 100 || st.Unlinks < 100 || st.ChainedCalls == 0 {
		t.Fatalf("not exercised: %+v", st)
	}
	// live translations only (dead ones are dropped): 5 since J2e6, which also
	// translates the block that starts at B's jnz (a slice that ended before it)
	if info, ok := x.SpaceInfo(got.t1.Mem); !ok || info.Translations > 5 {
		t.Fatalf("space: %+v %v", info, ok)
	}
}
