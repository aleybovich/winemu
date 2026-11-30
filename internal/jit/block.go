package jit

import (
	"encoding/binary"
	"errors"
	"fmt"

	"winemu/internal/jit/a64"
)

// StubSpec describes one exit stub of a block: the exit's Op and Retired
// (guest instructions the block retired on the way to this stub, at most
// BlockSpec.Insns; the stub refunds the rest of the head's charge).
type StubSpec struct{ Op, Retired uint32 }

// Stub is an emitted exit stub. Its linked state lives in the code
// (Arena.StubTarget), not here.
type Stub struct {
	Addr        uintptr // patch site, argument of Link/Unlink; also the Aux of its exit
	Op, Retired uint32
}

// BlockSpec is the input of AssembleBlock.
type BlockSpec struct {
	Insns uint32     // guest instructions charged by the head
	Stubs []StubSpec // exit stubs, emitted after the body in this order
	// Body emits the block body; stubs[i] is the label of Stubs[i]. Falling
	// off the end of the body enters Stubs[0] (the fall-through exit); with
	// no stubs the body must end in its own exit. An exit the body emits
	// itself after retiring fewer than Insns instructions must be preceded
	// by EmitRefund (see EmitHead). The body may clobber what the Call
	// contract allows except StateReg.
	Body func(a *a64.Asm, stubs []a64.Label)
	// Tail, if set, emits out-of-line code after the stubs, the budget exit
	// and the shared write-back tail (exits the body branches to, e.g.
	// memory slow paths); it must not fall off its end.
	Tail func(a *a64.Asm)
}

// Block is an assembled block in an arena.
type Block struct {
	Base  uintptr // start of the slot (Arena.Alloc); byte offsets of the Asm are relative to it
	Entry uintptr // Call entry (state in X0)
	Chain uintptr // chained entry, the target for Link
	Stubs []Stub
	Size  int // bytes
}

// blockBody is the body and the tail of a block for asmScratch.assemble
// (BlockSpec.Body and BlockSpec.Tail as methods: a translator passes itself,
// which needs no closure).
type blockBody interface {
	body(a *a64.Asm, stubs []a64.Label)
	tail(a *a64.Asm)
}

// specBody is the blockBody of a BlockSpec.
type specBody struct{ spec *BlockSpec }

func (s specBody) body(a *a64.Asm, stubs []a64.Label) {
	if s.spec.Body != nil {
		s.spec.Body(a, stubs)
	}
}

func (s specBody) tail(a *a64.Asm) {
	if s.spec.Tail != nil {
		s.spec.Tail(a)
	}
}

// asmScratch is what assembling one block needs and nothing outlives: the
// assembler (buffer, labels, fixups) and the per-stub slices. assemble
// reuses their memory for the next block. Ownership: an asmScratch is used
// by one goroutine at a time (it is part of a translator, see there);
// assemble copies the code into the arena, and of its result only
// Block.Stubs aliases the scratch (valid until the next assemble).
type asmScratch struct {
	a      a64.Asm
	labels []a64.Label
	offs   []int
	stubs  []Stub
	// wb is the shared write-back tail of the block being assembled (valid
	// from before the body to the end of its tail): what the block's stubs
	// and budget exit end in, and what an exit the translator emits itself
	// must end in (emitExitReg). Not shared for a layout without pins.
	wb wbTail
	// budgetLabel is the label of the block's budget exit (Probe.Exits).
	budgetLabel a64.Label
}

// resized returns s with length n and every element zero, reusing its
// memory when it is large enough.
func resized[T any](s []T, n int) []T {
	if cap(s) < n {
		return make([]T, n)
	}
	s = s[:n]
	clear(s)
	return s
}

// AssembleBlock emits head + body + stubs + budget exit + shared write-back
// tail (+ Tail), writes them into a new slot of ar and returns the
// addresses. The stubs and the budget exit store their exit fields and
// branch to the one tail (wbTail); an exit the body or Tail emits with
// EmitExitImm/EmitExitReg writes back inline.
func AssembleBlock(ar *Arena, l ExitLayout, spec BlockSpec) (*Block, error) {
	sc := new(asmScratch) // of this block alone: the result keeps its stubs
	blk, err := sc.assemble(ar, l, spec.Insns, spec.Stubs, specBody{&spec})
	if err != nil {
		return nil, err
	}
	return &blk, nil
}

// assemble is AssembleBlock with the scratch state sc; the result's Stubs
// alias sc (until the next assemble).
func (sc *asmScratch) assemble(ar *Arena, l ExitLayout, insns uint32, stubs []StubSpec, bb blockBody) (Block, error) {
	a := &sc.a
	a.Reset()
	h, err := EmitHead(a, l, insns)
	if err != nil {
		return Block{}, err
	}
	sc.budgetLabel = h.budget
	sc.labels = resized(sc.labels, len(stubs))
	labels := sc.labels
	sc.wb = wbTail{}
	if l.Pins.N != 0 {
		sc.wb = wbTail{l: a.NewLabel(), shared: true}
	}
	for i := range labels {
		labels[i] = a.NewLabel()
	}
	bb.body(a, labels)
	sc.offs = resized(sc.offs, len(stubs))
	offs := sc.offs
	for i, s := range stubs {
		a.Bind(labels[i])
		if s.Retired > insns {
			return Block{}, fmt.Errorf("jit: stub %d retires %d instructions, the block charges %d", i, s.Retired, insns)
		}
		if offs[i], err = emitStub(a, l, s.Op, s.Retired, insns-s.Retired, sc.wb); err != nil {
			return Block{}, err
		}
	}
	if err := emitBudgetExit(a, l, h, sc.wb); err != nil {
		return Block{}, err
	}
	emitSharedTail(a, l, sc.wb)
	bb.tail(a)
	words, err := a.Finish()
	if err != nil {
		return Block{}, fmt.Errorf("jit: assemble block: %w", err)
	}
	n := 4 * len(words)
	base, err := ar.Alloc(n)
	if err != nil {
		return Block{}, err
	}
	if err := ar.Write(base, n, func(b []byte) {
		for i, w := range words {
			binary.LittleEndian.PutUint32(b[4*i:], w)
		}
	}); err != nil { // the slot is nobody's: give it back
		return Block{}, errors.Join(err, ar.Free(base, n))
	}
	sc.stubs = resized(sc.stubs, len(offs))
	blk := Block{Base: base, Entry: base + uintptr(h.Entry), Chain: base + uintptr(h.Chain), Size: n, Stubs: sc.stubs}
	for i, o := range offs {
		blk.Stubs[i] = Stub{Addr: base + uintptr(o), Op: stubs[i].Op, Retired: stubs[i].Retired}
	}
	return blk, nil
}
