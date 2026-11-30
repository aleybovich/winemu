package jit

// Inline indirect-branch lookup (plan-jit.md J6a; docs/jit.md "Indirect
// lookup"): a block ending in ret, ret n, jmp r/m or call r/m probes a
// per-address-space direct-mapped table {guest RIP, chained entry} with the
// run-time target and, on a hit, branches straight into the translation of
// the block there instead of exiting to Go.
//
// Table: indEntries entries of 16 bytes ({tag, entry}), a Go heap array
// owned by the space (the Go heap does not move objects; the space keeps it
// referenced for its lifetime and never reallocates it). Native code reaches
// it through cpu.JITExit.IndTable, which ExecBlock sets before every Call.
// Go writes it only under the quiescence invariant (assertQuiet); native code
// only reads it.
//
// Invariant: a non-empty slot i holds {ip, t.chain} of a live translation t
// of the space's current epoch whose block starts at ip, and indSlot(ip) == i.
// An empty slot i holds the tag indEmptyTag(i), whose own slot is not i, so
// no target that probes slot i can match it (every 64-bit value is a
// possible target, so no single "impossible" tag exists).

import (
	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
	"winemu/internal/mem"
)

const (
	indBits    = 12 // 4096 entries, 64 KiB: the hot ret/indirect targets of a process fit, the table stays in L2
	indEntries = 1 << indBits
	indShift   = 12 // hash: low 12 bits XOR the next 12 (page number bits)
)

type indEntry struct {
	tag   uint64  // guest RIP of the target block
	entry uintptr // its translation's chained entry; 0: empty
}

type indTable [indEntries]indEntry

// indSlot is the slot of guest RIP ip: (ip ^ ip>>12) mod 4096. Code addresses
// differ mostly in their low bits; folding in the next 12 bits keeps targets
// at the same offset of different pages (function starts, aligned to 16) apart.
// The native probe computes the same (EOR with LSR #12, UBFIZ).
func indSlot(ip uint64) int { return int((ip ^ ip>>indShift) & (indEntries - 1)) }

// IndSlot is the lookup slot of guest RIP ip (tests construct collisions).
func IndSlot(ip uint64) int { return indSlot(ip) }

// indEmptyTag is the tag of empty slot i: i^1 (below 4096, so its slot is
// i^1 != i).
func indEmptyTag(i int) uint64 { return uint64(i ^ 1) }

func newIndTable() *indTable {
	t := new(indTable)
	t.reset()
	return t
}

func (t *indTable) reset() {
	for i := range t {
		t[i] = indEntry{tag: indEmptyTag(i)}
	}
}

// indProbeTarget: the run-time target register of a block-ending ret or
// indirect jmp/call (branch.go emitControl leaves it in rA).
const indProbeTarget = rA

// emitIndProbe emits the probe after a block-ending ret / indirect jmp /
// call whose effects are all done (registers, stack, RIP = target in
// target): on a hit it branches to the target's chained entry, whose budget
// check bounds the chain; on a miss it falls through (into the block's final
// stub). The block's final exit retires the whole block, so no refund is due
// before the branch (translate checks it). Clobbers X16, X17 (allowed by the
// Call contract) and nothing else; NZCV is left alone.
//
//	LDR   X16, [X19, #IndTable]
//	EOR   X17, Xt, Xt, LSR #12
//	UBFIZ X17, X17, #4, #12        ; slot * 16
//	ADD   X16, X16, X17
//	LDP   X17, X16, [X16]          ; tag, entry
//	EOR   X17, X17, Xt
//	CBNZ  X17, miss                ; full 64-bit compare
//	BR    X16
//
// miss:
func emitIndProbe(a *a64.Asm, tableOff uintptr, target a64.Reg) {
	miss := a.NewLabel()
	a.LDR(ScratchReg, a64.Off(StateReg, int64(tableOff)))
	a.EORShift(a64.X17, target, target, a64.LSR, indShift)
	a.UBFIZ(a64.X17, a64.X17, 4, indBits)
	a.ADD(ScratchReg, ScratchReg, a64.X17)
	a.LDP(a64.X17, ScratchReg, a64.Off(ScratchReg, 0))
	a.EOR(a64.X17, a64.X17, target)
	a.CBNZ(a64.X17, miss)
	a.BR(ScratchReg)
	a.Bind(miss)
}

// indFill enters t (a live translation of sp's current epoch, starting at
// op 0 of its block) into its block's slot, replacing whatever was there.
func (sp *space) indFill(t *translation) {
	sp.assertQuiet()
	ip := t.b.IP()
	e := &sp.ind[indSlot(ip)]
	if e.entry == 0 {
		sp.indUsed++
	}
	*e = indEntry{tag: ip, entry: t.chain}
	sp.x.indFills.Add(1)
}

// indDrop clears t's slot when it holds t (t is being dropped).
func (sp *space) indDrop(t *translation) {
	i := indSlot(t.b.IP())
	if e := &sp.ind[i]; e.entry == t.chain {
		*e = indEntry{tag: indEmptyTag(i)}
		sp.indUsed--
		sp.x.indClears.Add(1)
	}
}

// indFlush empties the whole table.
func (sp *space) indFlush() {
	if sp.indUsed != 0 {
		sp.ind.reset()
		sp.x.indClears.Add(uint64(sp.indUsed))
		sp.indUsed = 0
	}
	sp.indPending = false
}

// IndProbe reports, for tests, the chained entry of the live translation of
// the block at guest RIP ip in x's space for m (chain; 0: none) and the entry
// the space's lookup table holds for ip (entry; 0: none). Call it on the
// goroutine that runs m.
func (x *Executor) IndProbe(m *mem.Memory, ip uint64) (chain, entry uintptr) {
	sp, ok := cpu.ExecSpaceOf(m, x).(*space)
	if !ok || sp.ind == nil {
		return 0, 0
	}
	for b, t := range sp.cache {
		if b.IP() == ip {
			chain = t.chain
		}
	}
	if e := sp.ind[indSlot(ip)]; e.tag == ip {
		entry = e.entry
	}
	return chain, entry
}
