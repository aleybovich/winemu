package jit

import (
	"testing"
	"unsafe"

	"winemu/internal/jit/a64"
)

// pinState is an exitState followed by three pinned words.
type pinState struct {
	exitState
	P [3]uint64
}

// pinNative is testLayout with X20, X21 (a pair) and X14 pinned at pinState.P.
var pinNative = func() ExitLayout {
	l := testLayout
	o := int32(unsafe.Offsetof(pinState{}.P))
	l.Pins.N = copy(l.Pins.P[:], []Pin{{a64.X20, o}, {a64.X21, o + 8}, {a64.X14, o + 16}})
	return l
}()

func runPinned(code uintptr, s *pinState) ExitInfo {
	s.Reason, s.Op, s.Retired, s.Aux = 0, 0, 0, 0
	Call(code, uintptr(unsafe.Pointer(s)))
	return ReadExit(unsafe.Pointer(s), pinNative)
}

// The pin invariant at the block layer: the Call entry loads the pinned
// words, a linked stub carries the live registers into the target's chained
// entry (no reload, no write-back), and every exit to Call — an unlinked
// stub, the budget exit of a chained block, an EmitExitReg exit — writes
// them all back.
func TestPinnedChain(t *testing.T) {
	ar := newArena(t, 1<<14)
	add := func(k uint64) func(a *a64.Asm, _ []a64.Label) {
		return func(a *a64.Asm, _ []a64.Label) {
			a.ADDImm(a64.X20, a64.X20, k)
			a.ADDImm(a64.X21, a64.X21, 2*k)
			a.ADDImm(a64.X14, a64.X14, 3*k)
		}
	}
	mk := func(k uint64) *Block {
		b, err := AssembleBlock(ar, pinNative, BlockSpec{Insns: 1, Stubs: []StubSpec{{0, 1}}, Body: add(k)})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a, b := mk(1), mk(10)
	s := &pinState{P: [3]uint64{100, 200, 300}}
	s.Budget = 10
	if got := runPinned(a.Entry, s); got != stubExit(a.Stubs[0]) || s.P != [3]uint64{101, 202, 303} || s.Budget != 9 {
		t.Fatalf("unlinked: %+v %v budget %d", got, s.P, s.Budget)
	}
	if err := ar.Link(a.Stubs[0].Addr, b.Chain); err != nil {
		t.Fatal(err)
	}
	// the stale words in memory must not be reloaded by b's chained entry
	s.P, s.Budget = [3]uint64{100, 200, 300}, 10
	if got := runPinned(a.Entry, s); got != stubExit(b.Stubs[0]) || s.P != [3]uint64{111, 222, 333} || s.Budget != 8 {
		t.Fatalf("linked: %+v %v budget %d", got, s.P, s.Budget)
	}
	// b's head finds the budget too small: its budget exit writes back a's
	// results (live registers, not yet in memory)
	s.P, s.Budget = [3]uint64{100, 200, 300}, 1
	if got := runPinned(a.Entry, s); got != budgetExit(b) || s.P != [3]uint64{101, 202, 303} || s.Budget != 0 {
		t.Fatalf("budget in chain: %+v %v budget %d", got, s.P, s.Budget)
	}
	// a's own budget exit: the loaded values, unchanged
	s.P, s.Budget = [3]uint64{100, 200, 300}, 0
	if got := runPinned(a.Entry, s); got != budgetExit(a) || s.P != [3]uint64{100, 200, 300} {
		t.Fatalf("budget at entry: %+v %v", got, s.P)
	}
	// an EmitExitReg exit of the body (a slow-path-like exit)
	c, err := AssembleBlock(ar, pinNative, BlockSpec{Insns: 1, Body: func(asm *a64.Asm, _ []a64.Label) {
		add(5)(asm, nil)
		asm.MovImm(a64.X1, 0x1234)
		if err := EmitExitReg(asm, pinNative, 9, 0, 1, a64.X1); err != nil {
			t.Fatal(err)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	s.P, s.Budget = [3]uint64{100, 200, 300}, 5
	if got := runPinned(c.Entry, s); got != (ExitInfo{9, 0, 1, 0x1234}) || s.P != [3]uint64{105, 210, 315} {
		t.Fatalf("exit reg: %+v %v", got, s.P)
	}
}

// A linked stub executes no write-back (and nothing else of the stub): the
// target of the link reads the memory copy of a pinned word, which must
// still be the value from before the Call, while the register holds the
// first block's result. Unlinked again, the same stub writes back through
// the block's shared tail.
func TestLinkedStubNoWriteBack(t *testing.T) {
	ar := newArena(t, 1<<14)
	p0 := int64(pinNative.Pins.P[0].Off)
	a, err := AssembleBlock(ar, pinNative, BlockSpec{Insns: 1, Stubs: []StubSpec{{0, 1}}, Body: func(a *a64.Asm, _ []a64.Label) {
		a.ADDImm(a64.X20, a64.X20, 1)
		a.ADDImm(a64.X21, a64.X21, 2)
		a.ADDImm(a64.X14, a64.X14, 3)
	}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := AssembleBlock(ar, pinNative, BlockSpec{Insns: 1, Stubs: []StubSpec{{0, 1}}, Body: func(a *a64.Asm, _ []a64.Label) {
		a.LDR(a64.X1, a64.Off(StateReg, p0)) // the stale memory copy
		a.STR(a64.X1, a64.Off(StateReg, counterOff))
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ar.Link(a.Stubs[0].Addr, b.Chain); err != nil {
		t.Fatal(err)
	}
	s := &pinState{P: [3]uint64{100, 200, 300}}
	s.Budget = 10
	if got := runPinned(a.Entry, s); got != stubExit(b.Stubs[0]) || s.Counter != 100 || s.P != [3]uint64{101, 202, 303} || s.Budget != 8 {
		t.Fatalf("linked: %+v, memory copy seen by the target %d (want 100), %v budget %d", got, s.Counter, s.P, s.Budget)
	}
	if err := ar.Unlink(a.Stubs[0].Addr); err != nil {
		t.Fatal(err)
	}
	s.P, s.Budget, s.Counter = [3]uint64{100, 200, 300}, 10, 0
	if got := runPinned(a.Entry, s); got != stubExit(a.Stubs[0]) || s.Counter != 0 || s.P != [3]uint64{101, 202, 303} || s.Budget != 9 {
		t.Fatalf("unlinked: %+v counter %d %v budget %d", got, s.Counter, s.P, s.Budget)
	}
}
