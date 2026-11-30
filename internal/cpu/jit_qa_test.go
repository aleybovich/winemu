package cpu_test

// QA of the native translator (plan-jit.md J2b): direct ExecBlock calls
// compared with the reference interpreter without the checker in between
// (so also with a lazy record pending at entry, which the checker never
// produces), the exit contract on every return, and concurrent use of one
// Executor.

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// qaBlock is a random block of translated forms with folded no-ops (nop,
// jmp +0) at the start, in the middle and at the end, sometimes ending in a
// fused cmp+jcc or an untranslated op.
func qaBlock(r *rand.Rand) []byte {
	var code []byte
	nops := func() {
		for r.Intn(4) == 0 {
			if r.Intn(2) == 0 {
				code = append(code, 0x90)
			} else {
				code = append(code, 0xEB, 0x00)
			}
		}
	}
	for range 1 + r.Intn(10) {
		nops()
		code = append(code, genInstr(r)...)
	}
	nops()
	switch r.Intn(4) {
	case 0:
		code = append(code, 0x39, 0xC8, 0x74, 0x02, 0x89, 0xDB) // cmp eax, ecx; je +2 (fused); mov ebx, ebx
	case 1:
		code = append(code, 0x48, 0x0F, 0xAF, 0xC1) // imul rax, rcx
	}
	return cpu.Cat(code, cpu.Stop())
}

func qaSetup(s int64, pending bool) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		setups()[s%6](c)
		rr := rand.New(rand.NewSource(s))
		for j := range c.R {
			if rr.Intn(2) == 0 {
				c.R[j] ^= rr.Uint64()
			}
		}
		if pending {
			a := rr.Uint64()
			if rr.Intn(2) == 0 {
				a = ^uint64(0) - uint64(rr.Intn(2))
			}
			if k := uint8(rr.Intn(8)); k < 7 { // every record kind and size (INC/DEC at entry read its CF)
				cpu.SetPending(c, k, []uint8{1, 2, 4, 8}[rr.Intn(4)], a, rr.Uint64()>>uint(rr.Intn(64)))
			} else {
				cpu.SetPendingAdd(c, a, uint64(rr.Intn(3)))
			}
		}
	}
}

// checkExit checks one ExecBlock result against the contract of
// cpu.BlockExecutor and against the reference run of Retired instructions.
func checkExit(t testing.TB, code []byte, setup func(c *cpu.CPU), c *cpu.CPU, b *cpu.Block, e cpu.BlockExit, budget int) string {
	before := cpu.TMachine(t, cpu.EngineBlock, code, setup)
	if e.Reason == cpu.ExitDeclined || e.Reason == cpu.ExitBudget {
		if c.R != before.R || c.RIP != before.RIP || cpu.LazyKind(c) != cpu.LazyKind(before) || c.Flags != before.Flags ||
			cpu.MaterialisedFlags(c) != cpu.MaterialisedFlags(before) || e.Op != 0 || e.Retired != 0 {
			return fmt.Sprintf("%v changed state or reports progress: %+v", e.Reason, e)
		}
		return ""
	}
	if e.Op < 0 || e.Op >= b.Len() || e.Retired > budget {
		return fmt.Sprintf("invalid exit %+v (budget %d)", e, budget)
	}
	wantRet, wantRIP := 0, b.IP()
	switch {
	case e.Reason == cpu.ExitLeft:
		v := b.Op(e.Op)
		wantRet, wantRIP = int(v.Cnt), v.Next
		switch v.Kind {
		case cpu.KindJcc, cpu.KindCmp64RRJ, cpu.KindCmp64RIJ, cpu.KindCmp32RRJ, cpu.KindCmp32RIJ,
			cpu.KindTest64RRJ, cpu.KindTest64RIJ, cpu.KindTest32RRJ, cpu.KindTest32RIJ:
			// a taken jcc leaves at its target; fall-through only as the last op (which of the two: the reference below)
			if c.RIP == v.Disp || e.Op != b.Len()-1 {
				wantRIP = v.Disp
			}
		case cpu.KindJmp, cpu.KindCall:
			wantRIP = v.Disp
		case cpu.KindRet, cpu.KindRetN, cpu.KindJmpIndR, cpu.KindJmpIndM, cpu.KindCallIndR, cpu.KindCallIndM:
			wantRIP = c.RIP // a computed target: the reference below
		}
	case e.Op > 0:
		wantRet, wantRIP = int(b.Op(e.Op-1).Cnt), b.Op(e.Op-1).Next
	}
	if e.Retired != wantRet || c.RIP != wantRIP {
		return fmt.Sprintf("exit %+v rip %#x, want retired %d rip %#x", e, c.RIP, wantRet, wantRIP)
	}
	if (e.Reason == cpu.ExitExt) != (e.Reason != cpu.ExitLeft && b.Op(e.Op).Ext) {
		return fmt.Sprintf("exit %+v: ext mismatch", e)
	}
	ref := cpu.TMachine(t, cpu.EngineInterp, code, func(c *cpu.CPU) { setup(c); cpu.MaterialisedFlags(c) })
	if e.Retired > 0 {
		ref.Run(e.Retired)
	}
	if kind := cpu.LazyKind(c); kind == cpu.LazyNone && c.Flags != ref.Flags {
		return fmt.Sprintf("no record but Flags %#x, want %#x", c.Flags, ref.Flags)
	}
	var d string
	if f := cpu.MaterialisedFlags(c); f != ref.Flags {
		d += fmt.Sprintf(" RFLAGS %#x/%#x", f, ref.Flags)
	}
	if c.RIP != ref.RIP {
		d += fmt.Sprintf(" RIP %#x/%#x", c.RIP, ref.RIP)
	}
	for i := range c.R {
		if c.R[i] != ref.R[i] {
			d += fmt.Sprintf(" R%d %#x/%#x", i, c.R[i], ref.R[i])
		}
	}
	if d != "" {
		return fmt.Sprintf("exit %+v jit/reference:%s", e, d)
	}
	return ""
}

func TestJITQADirect(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 6000 // cases per seed
	if testing.Short() {
		n = 1000
	}
	for _, seed := range []int64{9001, 9002} {
		r := rand.New(rand.NewSource(seed))
		fails := 0
		for i := range n {
			code := qaBlock(r)
			setup := qaSetup(r.Int63(), r.Intn(3) == 0)
			budget := 1 + r.Intn(30)
			c := cpu.TMachine(t, cpu.EngineBlock, code, setup)
			b := cpu.DecodeBlock(c)
			e := x.ExecBlock(c, b, budget)
			d := checkExit(t, code, setup, c, b, e, budget)
			cpu.ReleaseCode(c.Mem) // the executor's arena of this address space
			if d != "" {
				t.Errorf("seed %d case %d budget %d code % x: %s", seed, i, budget, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("direct: %+v", st)
	if st.Native < uint64(2*n/3) || st.BudgetExits == 0 {
		t.Fatalf("too few native executions or budget exits: %+v", st)
	}
}

// Several goroutines, each with its own CPU and Memory, translate and
// execute shared blocks (the same *Block) and blocks of their own through
// one Executor; every result equals the one of a serial run. Run with -race.
func TestJITQAConcurrent(t *testing.T) {
	type result struct {
		e     cpu.BlockExit
		r     [16]uint64
		rip   uint64
		flags uint64
	}
	run := func(x *jit.Executor, c *cpu.CPU, b *cpu.Block, budget int) result {
		e := x.ExecBlock(c, b, budget)
		return result{e, c.R, c.RIP, cpu.MaterialisedFlags(c)}
	}
	const nShared, nOwn, workers, rounds = 40, 40, 8, 6
	type tcase struct {
		code   []byte
		seed   int64
		budget int
		b      *cpu.Block // shared cases only
		want   result
	}
	serial := newExec(t, 8<<20)
	r := rand.New(rand.NewSource(4242))
	mk := func() tcase {
		tc := tcase{code: qaBlock(r), seed: r.Int63(), budget: 1 + r.Intn(40)}
		c := cpu.TMachine(t, cpu.EngineBlock, tc.code, qaSetup(tc.seed, false))
		tc.b = cpu.DecodeBlock(c)
		tc.want = run(serial, c, tc.b, tc.budget)
		cpu.ReleaseCode(c.Mem)
		return tc
	}
	var shared []tcase
	for range nShared {
		shared = append(shared, mk())
	}
	own := make([][]tcase, workers)
	for w := range own {
		for range nOwn {
			own[w] = append(own[w], mk())
		}
	}
	x := newExec(t, 8<<20)
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range rounds {
				for i := range nShared + nOwn {
					tc := &shared[(i+w)%nShared]
					b := tc.b
					if i%2 == 1 {
						tc = &own[w][i/2]
						b = nil
					}
					c := cpu.TMachine(t, cpu.EngineBlock, tc.code, qaSetup(tc.seed, false))
					if b == nil {
						b = cpu.DecodeBlock(c) // a new *Block every round
					}
					got := run(x, c, b, tc.budget)
					cpu.ReleaseCode(c.Mem)
					if got != tc.want {
						errs <- fmt.Sprintf("worker %d round %d case %d: %+v, want %+v", w, round, i, got, tc.want)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if st := x.Stats(); st.Translated < nShared/2 || st.Native == 0 {
		t.Fatalf("stats %+v", st)
	}
}
