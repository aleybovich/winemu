package jit

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"winemu/internal/jit/a64"
)

// addCounter returns a body that adds k to the test state's Counter.
func addCounter(k uint64) func(a *a64.Asm, _ []a64.Label) {
	return func(a *a64.Asm, _ []a64.Label) {
		a.LDR(a64.X1, a64.Off(StateReg, counterOff))
		a.ADDImm(a64.X1, a64.X1, k)
		a.STR(a64.X1, a64.Off(StateReg, counterOff))
	}
}

func assemble(t testing.TB, ar *Arena, spec BlockSpec) *Block {
	t.Helper()
	b, err := AssembleBlock(ar, testLayout, spec)
	if err != nil {
		t.Fatalf("AssembleBlock: %v", err)
	}
	return b
}

// run calls code with s and returns the exit read back through testLayout.
func run(code uintptr, s *exitState) ExitInfo {
	s.Reason, s.Op, s.Retired, s.Aux = 0, 0, 0, 0
	Call(code, uintptr(unsafe.Pointer(s)))
	return ReadExit(unsafe.Pointer(s), testLayout)
}

func stubExit(st Stub) ExitInfo {
	return ExitInfo{Reason: ExitReasonStub, Op: st.Op, Retired: st.Retired, Aux: uint64(st.Addr)}
}

func budgetExit(b *Block) ExitInfo {
	return ExitInfo{Reason: ExitReasonBudget, Aux: uint64(b.Chain)}
}

func TestExitImmAndReg(t *testing.T) {
	ar := newArena(t, 1<<14)
	var a a64.Asm
	a.MOV(StateReg, a64.X0)
	if err := EmitExitImm(&a, testLayout, 77, 0x12345, 9, 0xdeadbeefcafef00d); err != nil {
		t.Fatal(err)
	}
	w, err := a.Finish()
	if err != nil {
		t.Fatal(err)
	}
	s := &exitState{}
	if got, want := run(emit(t, ar, w...), s), (ExitInfo{77, 0x12345, 9, 0xdeadbeefcafef00d}); got != want {
		t.Errorf("imm exit %+v, want %+v", got, want)
	}

	var b a64.Asm
	b.MOV(StateReg, a64.X0)
	b.MovImm(a64.X5, 0x1122334455667788)
	if err := EmitExitReg(&b, testLayout, 0xffffffff, 0, 1, a64.X5); err != nil {
		t.Fatal(err)
	}
	w, err = b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := run(emit(t, ar, w...), s), (ExitInfo{0xffffffff, 0, 1, 0x1122334455667788}); got != want {
		t.Errorf("reg exit %+v, want %+v", got, want)
	}
}

func TestBudget(t *testing.T) {
	ar := newArena(t, 1<<14)
	const n = 5
	blk := assemble(t, ar, BlockSpec{Insns: n, Stubs: []StubSpec{{Op: 2, Retired: n}}, Body: addCounter(1)})
	for _, c := range []struct {
		budget, after int64
		ran           bool
	}{{0, 0, false}, {n - 1, n - 1, false}, {-3, -3, false}, {n, 0, true}, {n + 7, 7, true}} {
		s := &exitState{Budget: c.budget}
		got := run(blk.Entry, s)
		want, cnt := budgetExit(blk), uint64(0)
		if c.ran {
			want, cnt = stubExit(blk.Stubs[0]), 1
		}
		if got != want || s.Counter != cnt || s.Budget != c.after {
			t.Errorf("budget %d: exit %+v counter %d budget %d, want %+v %d %d", c.budget, got, s.Counter, s.Budget, want, cnt, c.after)
		}
	}
}

func TestSelfLoop(t *testing.T) {
	ar := newArena(t, 1<<14)
	const n, budget = 3, 10_000_000
	blk := assemble(t, ar, BlockSpec{Insns: n, Stubs: []StubSpec{{Op: 0, Retired: n}}, Body: addCounter(1)})
	if err := ar.Link(blk.Stubs[0].Addr, blk.Chain); err != nil {
		t.Fatal(err)
	}
	s := &exitState{Budget: budget}
	start := time.Now()
	got := run(blk.Entry, s)
	el := time.Since(start)
	if got != budgetExit(blk) || s.Counter != budget/n || s.Budget != budget%n {
		t.Fatalf("exit %+v counter %d budget %d, want %+v %d %d", got, s.Counter, s.Budget, budgetExit(blk), budget/n, budget%n)
	}
	t.Logf("%d linked iterations in one Call: %v (%.2f ns each)", s.Counter, el, float64(el.Nanoseconds())/float64(s.Counter))
	if el > 2*time.Second {
		t.Errorf("self-loop took %v", el)
	}
}

func TestChainLinkUnlink(t *testing.T) {
	ar := newArena(t, 1<<14)
	a := assemble(t, ar, BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: 1, Retired: 2}}, Body: addCounter(1)})
	b := assemble(t, ar, BlockSpec{Insns: 3, Stubs: []StubSpec{{Op: 4, Retired: 3}}, Body: addCounter(100)})
	check := func(phase string, want ExitInfo, cnt uint64, budget int64) {
		t.Helper()
		s := &exitState{Budget: 10}
		if got := run(a.Entry, s); got != want || s.Counter != cnt || s.Budget != budget {
			t.Errorf("%s: exit %+v counter %d budget %d, want %+v %d %d", phase, got, s.Counter, s.Budget, want, cnt, budget)
		}
	}
	state := func(wantTarget uintptr, wantLinked bool) {
		t.Helper()
		tg, ok, err := ar.StubTarget(a.Stubs[0].Addr)
		if err != nil || tg != wantTarget || ok != wantLinked {
			t.Errorf("StubTarget = %#x %v %v, want %#x %v", tg, ok, err, wantTarget, wantLinked)
		}
	}
	check("unlinked", stubExit(a.Stubs[0]), 1, 8)
	state(0, false)
	if err := ar.Link(a.Stubs[0].Addr, b.Chain); err != nil {
		t.Fatal(err)
	}
	check("linked", stubExit(b.Stubs[0]), 101, 5)
	state(b.Chain, true)
	if err := ar.Unlink(a.Stubs[0].Addr); err != nil {
		t.Fatal(err)
	}
	check("unlinked again", stubExit(a.Stubs[0]), 1, 8)
	state(0, false)
}

func TestTwoStubs(t *testing.T) {
	ar := newArena(t, 1<<14)
	blk := assemble(t, ar, BlockSpec{
		Insns: 4,
		Stubs: []StubSpec{{Op: 3, Retired: 4}, {Op: 3, Retired: 4}}, // not taken / taken
		Body: func(a *a64.Asm, st []a64.Label) {
			a.LDR(a64.X1, a64.Off(StateReg, counterOff))
			a.CBNZ(a64.X1, st[1])
		},
	})
	if blk.Stubs[0].Addr == blk.Stubs[1].Addr {
		t.Fatal("stubs share an address")
	}
	for cnt, want := range []ExitInfo{stubExit(blk.Stubs[0]), stubExit(blk.Stubs[1])} {
		s := &exitState{Budget: 4, Counter: uint64(cnt)}
		if got := run(blk.Entry, s); got != want {
			t.Errorf("counter %d: exit %+v, want %+v", cnt, got, want)
		}
	}
}

func TestLinkErrors(t *testing.T) {
	ar := newArena(t, 256<<20)
	other := newArena(t, 1<<14)
	a := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}})
	near := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}})
	if _, err := ar.Alloc(130 << 20); err != nil {
		t.Fatal(err)
	}
	far := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}})
	foreign := assemble(t, other, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}})
	st := a.Stubs[0].Addr

	if err := ar.Link(st, far.Chain); !errors.Is(err, a64.ErrRange) {
		t.Errorf("link beyond 128 MiB: %v, want ErrRange", err)
	}
	for _, c := range []struct {
		name         string
		stub, target uintptr
	}{
		{"target in another arena", st, foreign.Chain},
		{"target nil", st, 0},
		{"target unaligned", st, near.Chain + 2},
		{"target past allocation", st, far.Chain + uintptr(far.Size) + 4096},
		{"stub in another arena", foreign.Stubs[0].Addr, near.Chain},
		{"stub unaligned", st + 1, near.Chain},
		{"not a stub", near.Chain, a.Chain},
	} {
		if err := ar.Link(c.stub, c.target); err == nil {
			t.Errorf("%s: Link accepted", c.name)
		}
	}
	if err := ar.Unlink(near.Chain); err == nil {
		t.Error("Unlink of a non-stub accepted")
	}
	if _, _, err := ar.StubTarget(near.Chain); err == nil {
		t.Error("StubTarget of a non-stub accepted")
	}
	// Everything above left the stubs unchanged.
	if tg, ok, err := ar.StubTarget(st); err != nil || ok || tg != 0 {
		t.Errorf("stub after failed links: %#x %v %v", tg, ok, err)
	}
	s := &exitState{Budget: 1}
	if got := run(a.Entry, s); got != stubExit(a.Stubs[0]) {
		t.Errorf("exit after failed links %+v, want %+v", got, stubExit(a.Stubs[0]))
	}
	s.Budget = 1
	if got := run(near.Entry, s); got != stubExit(near.Stubs[0]) {
		t.Errorf("non-stub target block changed: exit %+v", got)
	}
}

// TestConcurrentPatch runs block A on several goroutines while another
// goroutine links A's stub to B and unlinks it again thousands of times.
func TestConcurrentPatch(t *testing.T) {
	ar := newArena(t, 1<<14)
	a := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Op: 1, Retired: 1}}, Body: addCounter(1)})
	b := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Op: 2, Retired: 1}}, Body: addCounter(100)})
	const runners, patches = 4, 5000
	var stop atomic.Bool
	var wg sync.WaitGroup
	var counts [runners][2]int
	errs := make(chan string, runners)
	for g := range runners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := &exitState{}
			for !stop.Load() {
				s.Budget, s.Counter = 2, 0
				got := run(a.Entry, s)
				switch {
				case got == stubExit(a.Stubs[0]) && s.Counter == 1 && s.Budget == 1:
					counts[g][0]++
				case got == stubExit(b.Stubs[0]) && s.Counter == 101 && s.Budget == 0:
					counts[g][1]++
				default:
					errs <- "illegal outcome"
					return
				}
			}
		}()
	}
	for i := range patches {
		var err error
		if i%2 == 0 {
			err = ar.Link(a.Stubs[0].Addr, b.Chain)
		} else {
			err = ar.Unlink(a.Stubs[0].Addr)
		}
		if err != nil {
			t.Error(err)
			break
		}
	}
	stop.Store(true)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	var un, ln int
	for _, c := range counts {
		un += c[0]
		ln += c[1]
	}
	t.Logf("%d patches; calls: %d unlinked, %d linked", patches, un, ln)
	if un == 0 || ln == 0 {
		t.Logf("only one outcome observed (timing dependent)")
	}
}

// sideExitBlock has 5 instructions; when Counter != 0 it leaves through
// Stubs[1] after 2 of them, otherwise through Stubs[0] after all 5.
func sideExitBlock(t testing.TB, ar *Arena) *Block {
	return assemble(t, ar, BlockSpec{
		Insns: 5,
		Stubs: []StubSpec{{Op: 3, Retired: 5}, {Op: 1, Retired: 2}},
		Body: func(a *a64.Asm, st []a64.Label) {
			a.LDR(a64.X1, a64.Off(StateReg, counterOff))
			a.CBNZ(a64.X1, st[1])
		},
	})
}

// TestSideExitAccounting: Budget is exact at every block boundary, so after
// any exit initial - Budget is the number of instructions executed, also
// when a block left early and inside a linked chain.
func TestSideExitAccounting(t *testing.T) {
	ar := newArena(t, 1<<14)
	a := sideExitBlock(t, ar)
	b := assemble(t, ar, BlockSpec{Insns: 3, Stubs: []StubSpec{{Op: 2, Retired: 3}}, Body: addCounter(100)})
	type tc struct {
		name            string
		budget, counter int64
		want            ExitInfo
		after           int64
		cnt             uint64
	}
	check := func(cases []tc) {
		t.Helper()
		for _, c := range cases {
			s := &exitState{Budget: c.budget, Counter: uint64(c.counter)}
			if got := run(a.Entry, s); got != c.want || s.Budget != c.after || s.Counter != c.cnt {
				t.Errorf("%s: exit %+v budget %d counter %d, want %+v %d %d", c.name, got, s.Budget, s.Counter, c.want, c.after, c.cnt)
			}
		}
	}
	check([]tc{
		{"unlinked, full", 10, 0, stubExit(a.Stubs[0]), 5, 0},
		{"unlinked, side exit", 10, 1, stubExit(a.Stubs[1]), 8, 1},
		{"unlinked, side exit, budget == n", 5, 1, stubExit(a.Stubs[1]), 3, 1},
		// Budget covers the path taken (2) but not the block (5): budget
		// exit, nothing executed, Budget unchanged.
		{"budget < n", 4, 1, budgetExit(a), 4, 1},
		{"budget == path < n", 2, 1, budgetExit(a), 2, 1},
	})
	if err := ar.Link(a.Stubs[1].Addr, b.Chain); err != nil {
		t.Fatal(err)
	}
	check([]tc{
		{"linked, side exit", 10, 1, stubExit(b.Stubs[0]), 5, 101},
		// 2 + 3 instructions fit exactly; without the refund B would see 0.
		{"linked, side exit, exact", 5, 1, stubExit(b.Stubs[0]), 0, 101},
		// A's refund leaves 4: B runs. 2 left after A would stop B.
		{"linked, side exit, B out of budget", 6, 1, stubExit(b.Stubs[0]), 1, 101},
		{"linked, full path unaffected", 10, 0, stubExit(a.Stubs[0]), 5, 0},
	})
	// Budget exit in the successor: only A's two instructions are charged.
	bb := assemble(t, ar, BlockSpec{Insns: 4, Stubs: []StubSpec{{Retired: 4}}, Body: addCounter(100)})
	if err := ar.Link(a.Stubs[1].Addr, bb.Chain); err != nil {
		t.Fatal(err)
	}
	check([]tc{{"linked, successor budget exit", 5, 1, budgetExit(bb), 3, 1}})

	// A side-exit loop: every iteration costs exactly 2.
	loop := sideExitBlock(t, ar)
	if err := ar.Link(loop.Stubs[1].Addr, loop.Chain); err != nil {
		t.Fatal(err)
	}
	s := &exitState{Budget: 1001, Counter: 1}
	// Iterates while Budget >= 5: 1001, 999, ..., 5 -> 3.
	if got := run(loop.Entry, s); got != budgetExit(loop) || s.Budget != 3 {
		t.Errorf("side-exit loop: exit %+v budget %d, want %+v 3", got, s.Budget, budgetExit(loop))
	}
}

// TestRefundBeforeExit: a translator exit in the middle of a block refunds
// the instructions not executed.
func TestRefundBeforeExit(t *testing.T) {
	ar := newArena(t, 1<<14)
	blk := assemble(t, ar, BlockSpec{Insns: 9, Body: func(a *a64.Asm, _ []a64.Label) {
		if err := EmitRefund(a, testLayout, 9-4); err != nil {
			t.Error(err)
		}
		if err := EmitExitImm(a, testLayout, 50, 7, 4, 0); err != nil {
			t.Error(err)
		}
	}})
	s := &exitState{Budget: 20}
	if got, want := run(blk.Entry, s), (ExitInfo{Reason: 50, Op: 7, Retired: 4}); got != want || s.Budget != 16 {
		t.Errorf("exit %+v budget %d, want %+v 16", got, s.Budget, want)
	}
}

func TestLinkTargetMustBeChainEntry(t *testing.T) {
	ar := newArena(t, 1<<14)
	a := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}})
	b := sideExitBlock(t, ar)
	for name, target := range map[string]uintptr{
		"Call entry":     b.Entry,
		"stub":           b.Stubs[0].Addr,
		"refund prefix":  b.Stubs[1].Addr - StubRefundSize,
		"inside head":    b.Chain + 4,
		"last word":      b.Entry + uintptr(b.Size) - 4,
		"own Call entry": a.Entry,
	} {
		if err := ar.Link(a.Stubs[0].Addr, target); err == nil {
			t.Errorf("Link to %s accepted", name)
		}
	}
	if _, linked, err := ar.StubTarget(a.Stubs[0].Addr); err != nil || linked {
		t.Errorf("stub after rejected links: linked %v err %v", linked, err)
	}
	if err := ar.Link(a.Stubs[0].Addr, b.Chain); err != nil {
		t.Errorf("Link to chained entry: %v", err)
	}
}

func TestStubRetiredBeyondBlock(t *testing.T) {
	ar := newArena(t, 1<<14)
	if _, err := AssembleBlock(ar, testLayout, BlockSpec{Insns: 3, Stubs: []StubSpec{{Retired: 4}}}); err == nil {
		t.Error("AssembleBlock accepted a stub retiring more than the block charges")
	}
}

// TestPatchNeedsWholeStubSignature: a NOP or B in a block body is not a
// patch site; only NOP/B followed by the stub's ADR is.
func TestPatchNeedsWholeStubSignature(t *testing.T) {
	ar := newArena(t, 1<<14)
	blk := assemble(t, ar, BlockSpec{Insns: 1, Stubs: []StubSpec{{Retired: 1}}, Body: func(a *a64.Asm, st []a64.Label) {
		a.NOP()
		a.B(st[0])
		a.NOP()
	}})
	body := blk.Chain + 16 // after LDR, SUB, TBNZ, STR
	for i := range uintptr(3) {
		site := body + 4*i
		if err := ar.Link(site, blk.Chain); err == nil {
			t.Errorf("Link patched body word %d", i)
		}
		if err := ar.Unlink(site); err == nil {
			t.Errorf("Unlink patched body word %d", i)
		}
		if _, _, err := ar.StubTarget(site); err == nil {
			t.Errorf("StubTarget accepted body word %d", i)
		}
	}
	s := &exitState{Budget: 1}
	if got := run(blk.Entry, s); got != stubExit(blk.Stubs[0]) {
		t.Errorf("exit %+v, want %+v", got, stubExit(blk.Stubs[0]))
	}
}
