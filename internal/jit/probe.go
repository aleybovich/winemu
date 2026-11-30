package jit

import (
	"errors"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

// Probe translates blocks into an arena of its own, outside any address
// space: for tests and benchmarks of the translator (emitted bytes,
// allocations). Nothing it translates is ever executed. A Probe is used by
// one goroutine at a time; like a space it has a translator of its own (a
// new Probe translates with fresh scratch state).
type Probe struct {
	x  *Executor
	ar *Arena
	tr translator
}

// NewProbe creates a probe with an arena of arenaSize bytes.
func (x *Executor) NewProbe(arenaSize int) (*Probe, error) {
	ar, err := NewArena(arenaSize)
	if err != nil {
		return nil, err
	}
	return &Probe{x: x, ar: ar}, nil
}

// Translate translates b with x's settings and returns the emitted code: a
// view of the arena (valid until Reset or Close; not to be written). nil
// without an error: the block is declined (first op not translatable, or a
// branch out of range).
func (p *Probe) Translate(b *cpu.Block) ([]byte, error) {
	if b.Len() == 0 || !supported(b.Op(0), flagsUnknown) {
		return nil, nil
	}
	p.x.mu.Lock()
	broken, count := p.x.broken, p.x.count
	p.x.mu.Unlock()
	t, err := p.tr.translate(p.ar, p.x.layout, &p.x.lay, b, p.tr.plan(b), broken, count)
	if errors.Is(err, a64.ErrRange) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o := int(t.base - p.ar.base)
	return p.ar.mem[o : o+t.size : o+t.size], nil
}

// Reset frees everything translated so far.
func (p *Probe) Reset() error { return p.ar.Reset() }

// Close unmaps the arena.
func (p *Probe) Close() error { return p.ar.Close() }

// ProbeExitKind names the way out of a block a ProbeExit stands for.
type ProbeExitKind uint8

const (
	ProbeFinal  ProbeExitKind = iota // the final stub (block end, or the stop of an untranslated rest)
	ProbeSide                        // the stub of a taken jcc
	ProbeBail                        // the stub of an INC/DEC/ADC/SBB bail-out
	ProbeSlow                        // the out-of-line slow-path exit of a memory op
	ProbeBudget                      // the budget exit
)

// ProbeExit is an exit to Go of the block translated last: Off is the byte
// offset, in the code Translate returned, of its first own instruction (a
// stub's patch site; a slow-path exit's label; the budget exit's ADR).
type ProbeExit struct {
	Kind ProbeExitKind
	Off  int
}

// Exits lists every exit to Go of the block translated last (valid after a
// Translate that returned code), read from the translator's scratch state;
// indirect reports that the block probes the indirect lookup table before
// its final stub (a miss falls into it). chain is the offset of the chained
// entry, whose TBNZ leads to the budget exit.
func (p *Probe) Exits() (exits []ProbeExit, chain int, indirect bool) {
	tr := &p.tr
	for i := range tr.offs {
		k := ProbeFinal
		if op := tr.exits[i].Op; i != 0 && op < tr.p.n {
			switch i {
			case tr.sideStub[op]:
				k = ProbeSide
			case tr.bailStub[op]:
				k = ProbeBail
			}
		}
		exits = append(exits, ProbeExit{k, tr.offs[i]})
	}
	for i := range tr.p.n {
		if tr.slow[i] {
			exits = append(exits, ProbeExit{ProbeSlow, tr.slowOff[i]})
		}
	}
	chain = 4 + p.x.layout.WriteBackSize() // EmitHead: MOV, the pin load
	if off, ok := tr.a.LabelOffset(tr.budgetLabel); ok {
		exits = append(exits, ProbeExit{ProbeBudget, off})
	}
	return exits, chain, tr.probe
}

// WriteBack returns the instruction words of the write-back of x's pinned
// registers (the body of a block's shared tail, before its RET).
func (x *Executor) WriteBack() []uint32 {
	var a a64.Asm
	emitWriteBack(&a, x.layout)
	w, err := a.Finish()
	if err != nil {
		panic(err)
	}
	return w
}
