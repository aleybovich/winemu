package jit

import (
	"bytes"
	"testing"

	"winemu/internal/jit/a64"
)

// qaBody is a block body for the asmScratch tests: good emits a label, a
// forward branch and a branch to a stub; the others fail in different places
// and leave labels, fixups, instructions and the sticky error behind.
type qaBody int

const (
	qaGood    qaBody = iota
	qaUnbound        // a branch to a label never bound: Finish fails
	qaBadImm         // an immediate that does not encode: the sticky error, mid-body
	qaTailErr        // a good body, then a label bound twice in the tail
)

func (q qaBody) body(a *a64.Asm, stubs []a64.Label) {
	l := a.NewLabel()
	a.CBZ(a64.X1, l)
	a.ADDImm(a64.X1, a64.X1, 7)
	switch q {
	case qaUnbound:
		a.B(a.NewLabel())
	case qaBadImm:
		a.ADDImm(a64.X1, a64.X1, 1<<40|1)
		a.B(a.NewLabel())
	}
	a.Bind(l)
	if len(stubs) > 1 {
		a.B(stubs[1])
	}
}

func (q qaBody) tail(a *a64.Asm) {
	l := a.NewLabel()
	a.Bind(l)
	a.ADDImm(a64.X2, a64.X2, 1)
	a.B(l)
	if q == qaTailErr {
		a.Bind(l)
	}
}

func arenaBytes(ar *Arena, b Block) []byte {
	o := int(b.Base - ar.base)
	return bytes.Clone(ar.mem[o : o+b.Size])
}

// A failed assemble (in the body, at Finish, in a stub, in the tail) leaves
// nothing in the scratch state: the next block is the one a fresh scratch
// assembles, with the same stubs.
func TestQAScratchAfterFailedAssemble(t *testing.T) {
	stubs := []StubSpec{{Op: 0, Retired: 2}, {Op: 1, Retired: 1}, {Op: 2, Retired: 0}}
	good := func(sc *asmScratch) ([]byte, []Stub) {
		t.Helper()
		ar := newArena(t, 1<<14)
		b, err := sc.assemble(ar, pinLayout, 2, stubs, qaGood)
		if err != nil {
			t.Fatalf("good block: %v", err)
		}
		st := make([]Stub, len(b.Stubs))
		for i, s := range b.Stubs {
			st[i] = Stub{Addr: s.Addr - b.Base, Op: s.Op, Retired: s.Retired}
		}
		return arenaBytes(ar, b), st
	}
	wantCode, wantStubs := good(new(asmScratch))
	fails := []struct {
		name  string
		insns uint32
		stubs []StubSpec
		bb    blockBody
	}{
		{"unbound label", 2, stubs, qaUnbound},
		{"bad immediate", 2, stubs, qaBadImm},
		{"tail error", 2, stubs, qaTailErr},
		{"stub beyond block", 1, stubs, qaGood},
		{"more stubs", 9, append([]StubSpec{{Op: 7, Retired: 9}, {Op: 8, Retired: 3}}, stubs...), qaUnbound},
	}
	sc := new(asmScratch) // one scratch through every failure
	for _, f := range fails {
		ar := newArena(t, 1<<14)
		if _, err := sc.assemble(ar, pinLayout, f.insns, f.stubs, f.bb); err == nil {
			t.Fatalf("%s: assemble succeeded", f.name)
		}
		code, st := good(sc)
		if !bytes.Equal(code, wantCode) {
			t.Errorf("after %s: code differs from a fresh scratch's", f.name)
		}
		if len(st) != len(wantStubs) {
			t.Fatalf("after %s: %d stubs, want %d", f.name, len(st), len(wantStubs))
		}
		for i := range st {
			if st[i] != wantStubs[i] {
				t.Errorf("after %s: stub %d = %+v, want %+v", f.name, i, st[i], wantStubs[i])
			}
		}
	}
}

// AssembleBlock's result is its own: a later AssembleBlock does not change
// the stubs of an earlier block.
func TestQAAssembleBlockStubsOwned(t *testing.T) {
	ar := newArena(t, 1<<14)
	a := assemble(t, ar, BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: 1, Retired: 2}, {Op: 0, Retired: 1}}})
	keep := append([]Stub(nil), a.Stubs...)
	assemble(t, ar, BlockSpec{Insns: 5, Stubs: []StubSpec{{Op: 4, Retired: 5}, {Op: 3, Retired: 4}}})
	for i := range keep {
		if a.Stubs[i] != keep[i] {
			t.Errorf("stub %d changed to %+v, was %+v", i, a.Stubs[i], keep[i])
		}
	}
}
