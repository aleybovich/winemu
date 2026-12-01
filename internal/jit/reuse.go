package jit

// Probe reuse (MA1, docs/jit.md "Probe reuse"): a block that accesses memory
// several times through one unmodified base register ([rsp+d] locals,
// push/pop/call/ret, [reg+d] fields) looks the chunk up once. The first
// access (the anchor) runs the full lookup and leaves in rAnc the host
// address of its guest address A — or 0 when the displacement range the
// later accesses of the block need, [A+lo, A+hi), does not lie in A's chunk.
// A later access at A+off inside that range is then
//
//	CBZ  X16, full          anchor range not in one chunk: the full lookup, out of line
//	LDR  X0, [X16, #off]    (or ADD/SUB X11, X16, #|off| first when off has no encoding)
//
// with no address computation, no table load and no straddle test.
//
// Exactness. rAnc != 0 means: the anchor's lookup hit chunk C in table T
// for A (C is then fully committed: a hit in the paged table, emitWay,
// leaves rAnc = 0), and every address of [A+lo, A+hi) is in C (offset test below), so
// the access [A+off, A+off+n) with lo <= off, off+n <= hi neither leaves C
// nor straddles; its host address is rAnc+off. The full lookup of the same
// access would hit the same entry: native code never writes the tables and
// runs no Go code (docs/jit.md "Quiescence invariant", "Sync rule with
// chains"; internal/mem/cachelayout.go: "Entries are filled and discarded
// only by Go code"), and an anchor lives only inside one execution of one
// block (the translator's state starts empty per block, a block has no
// label that is entered from elsewhere after its head, and every exit
// leaves). A hit of the full lookup may be in either way; the anchor's hit
// was through the same two entries.
//
// Tables. An anchor made by a load lookup serves loads only: a store through
// its base runs the full store lookup (and becomes the anchor). An anchor
// made by a store lookup serves stores and loads: a chunk in the store
// table is the chunk of the load table for that address (mem: w1 is filled
// only by publishW1 with the chunk just entered into l1, mem.go addChunk,
// and codewatch.go unwatch with lookup's chunk; every removal from l1
// removes it from w1, mem.go dropChunks), so the load reads the bytes the
// Go path would read; where the load table has no entry for it the Go path
// would only have filled one (a slow path without guest-visible effect).
// Under checkjit the store table is empty (storeTableArgument), so there
// every anchor is a load anchor and every reused load is one the full
// lookup would have hit.
//
// Tracking. The emitter's anchor names a guest base register and the bias
// with A = R[base] + bias (mod 2^64). Every write of a guest register goes
// through storeRaw, which drops an anchor on that register; the two
// exceptions keep it and move the bias: bump (RSP of push/pop/call/ret) and
// the constant adds of constAdjust (add/sub r64, imm; lea r, [r+d]). The
// decision what to anchor (planReuse) is a prediction over the block's ops
// and only chooses where anchors are made and how wide; what is reused is
// decided from the emitter's own state.
//
// rAnc is ScratchReg: used by the head (before the body), by the exits and
// stubs (which leave the block) and by the indirect probe (after the last
// op); nothing in a body uses it otherwise. The sequences change no flags.

import (
	"errors"
	"fmt"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const rAnc = ScratchReg

// reuseSpan bounds an anchor's range: lo >= -reuseSpan, hi <= reuseSpan, so
// every offset fits an ADD/SUB immediate.
const reuseSpan = 2048

// anchor is the emitter's (and planReuse's) knowledge of rAnc.
type anchor struct {
	on     bool
	store  bool  // made by a store lookup (serves loads too)
	base   uint8 // guest register
	bias   int64 // A = R[base] + bias
	lo, hi int64 // [A+lo, A+hi) is in A's chunk when rAnc != 0
}

// covers reports whether the n-byte access at R[base]+disp through the
// given table kind can use the anchor, and its offset from A.
func (an *anchor) covers(base uint8, disp uint64, n int, store bool) (int64, bool) {
	if !an.on || an.base != base || (store && !an.store) {
		return 0, false
	}
	off := int64(disp - uint64(an.bias))
	if off < an.lo || off > an.hi-int64(n) {
		return 0, false
	}
	return off, true
}

// adjust applies a register effect (regEffect) to the anchor.
func (an *anchor) adjust(eff int, delta int64) {
	switch eff {
	case effConst:
		an.bias -= delta
	case effClobber:
		an.on = false
	}
}

// anchorPlan is planReuse's decision for one op: make an anchor at its
// lookup, with the range [lo, hi) around its address.
type anchorPlan struct {
	on     bool
	lo, hi int64
}

// memRef describes the one memory access of a reusable op: the n-byte
// access at R[base]+disp, a store or a load. Reusable ops have exactly one
// lookup, immediately followed by its access with nothing guest-visible in
// between (emitMem, emitControl); the address has no index and no segment.
func memRef(v cpu.OpView) (base uint8, disp uint64, store, ok bool) {
	switch v.Kind {
	case cpu.KindPop, cpu.KindRet, cpu.KindRetN:
		return cpu.RSP, 0, false, true
	case cpu.KindPush, cpu.KindPushI, cpu.KindCall, cpu.KindCallCont, cpu.KindCallIndR:
		return cpu.RSP, ^uint64(7), true, true
	case cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovRM32, cpu.KindMovRM32B,
		cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovzxM16,
		cpu.KindAluRM64, cpu.KindAluRM32, cpu.KindMovRM, cpu.KindTestMR, cpu.KindTestMI,
		cpu.KindCmovM, cpu.KindImul2M, cpu.KindMovxM, cpu.KindMovsxdM:
	case cpu.KindAluMR64B, cpu.KindAluMR32B, cpu.KindAluMR, cpu.KindAluMI:
		if op, k := aluRMOp(v.Sub); !k || op != 'c' { // cmp m: the load only
			return 0, 0, false, false
		}
	case cpu.KindMovMR64, cpu.KindMovMR64B, cpu.KindMovMR32, cpu.KindMovMR32B,
		cpu.KindMovMI64, cpu.KindMovMI32, cpu.KindMovMI, cpu.KindMovMR8, cpu.KindMovMR16:
		store = true
	default:
		return 0, 0, false, false
	}
	if v.Base == cpu.NoReg || v.Idx != cpu.NoReg || v.Seg != cpu.SegNone {
		return 0, 0, false, false
	}
	return v.Base & 15, v.Disp, store, true
}

// Register effects of an op on one guest register.
const (
	effNone    = iota // not written
	effConst          // += delta
	effClobber        // written otherwise (or not known)
)

// constAdjust reports whether v adds a constant to guest register r and
// nothing else happens to r: add/sub r64, imm and lea r, [r+disp] (64-bit).
// The emitter keeps an anchor on r across such an op (body).
func constAdjust(v cpu.OpView, r uint8) (int64, bool) {
	switch v.Kind {
	case cpu.KindAdd64RI:
		if v.RM&15 == r {
			return int64(v.Imm), true
		}
	case cpu.KindSub64RI:
		if v.RM&15 == r {
			return -int64(v.Imm), true
		}
	case cpu.KindLea64B:
		if v.R&15 == r && v.Base&15 == r {
			return int64(v.Disp), true
		}
	case cpu.KindLea64:
		if v.R&15 == r && v.Base != cpu.NoReg && v.Base&15 == r && v.Idx == cpu.NoReg {
			return int64(v.Disp), true
		}
	}
	return 0, false
}

// regEffect predicts what v does to guest register r, for planReuse only
// (the emitter tracks the real writes: storeRaw, bump, constAdjust). A
// wrong "not written" costs an anchor range that is not used; a wrong
// "clobbered" a reuse.
func regEffect(v cpu.OpView, r uint8) (int, int64) {
	if d, ok := constAdjust(v, r); ok {
		return effConst, d
	}
	if r == cpu.RSP {
		switch v.Kind {
		case cpu.KindPush, cpu.KindPushI, cpu.KindCall, cpu.KindCallCont, cpu.KindCallIndR, cpu.KindCallIndM:
			return effConst, -8
		case cpu.KindPop:
			if v.R&15 == cpu.RSP {
				return effClobber, 0
			}
			return effConst, 8
		case cpu.KindRet, cpu.KindRetN, cpu.KindLeave, cpu.KindPushRM:
			return effClobber, 0
		}
	}
	kind := v.Kind
	if k, fused := fusedBase(kind); fused {
		kind = k
	}
	if op, _, _, ok := aluKind(kind); ok { // destination RM, not for cmp/test
		if op != 'c' && op != 't' && v.RM&15 == r {
			return effClobber, 0
		}
		return effNone, 0
	}
	switch kind {
	case cpu.KindNop, cpu.KindJcc, cpu.KindJmp, cpu.KindPush, cpu.KindPushI,
		cpu.KindCall, cpu.KindCallCont, cpu.KindCallIndR, cpu.KindCallIndM, cpu.KindJmpIndR, cpu.KindJmpIndM,
		cpu.KindTestRR, cpu.KindTestRI, cpu.KindTest8RR, cpu.KindTestMR, cpu.KindTestMI,
		cpu.KindMovMR64, cpu.KindMovMR64B, cpu.KindMovMR32, cpu.KindMovMR32B, cpu.KindMovMR8, cpu.KindMovMR16, cpu.KindMovMR,
		cpu.KindMovMI64, cpu.KindMovMI32, cpu.KindMovMI,
		cpu.KindAluMR64B, cpu.KindAluMR32B, cpu.KindAluMR, cpu.KindAluMI, cpu.KindIncDecM,
		cpu.KindSseLoad, cpu.KindSseStore:
		return effNone, 0
	case cpu.KindMovRR64, cpu.KindMovRR32, cpu.KindMovRI64, cpu.KindMovRI32, cpu.KindMovRI,
		cpu.KindInc64R, cpu.KindDec64R, cpu.KindInc32R, cpu.KindDec32R, cpu.KindIncDecR,
		cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI, cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI,
		cpu.KindNotR, cpu.KindNegR, cpu.KindSetccR: // destination RM
		if v.RM&15 == r {
			return effClobber, 0
		}
		return effNone, 0
	case cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovRM32, cpu.KindMovRM32B, cpu.KindMovRM,
		cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovzxM16, cpu.KindMovxM, cpu.KindMovsxdM,
		cpu.KindAluRM64, cpu.KindAluRM32, cpu.KindCmovM, cpu.KindImul2M,
		cpu.KindLea64, cpu.KindLea32, cpu.KindLea64B, cpu.KindPop: // destination R
		if v.R&15 == r {
			return effClobber, 0
		}
		return effNone, 0
	}
	// anything else: every register it names, and the implicit RAX/RDX
	if v.R&15 == r || v.RM&15 == r || r == cpu.RAX || r == cpu.RDX {
		return effClobber, 0
	}
	return effNone, 0
}

// future scans ops[from:] for the accesses an anchor an could serve as the
// block continues (the anchor's range is ignored when widen is set, and the
// range every served access needs is returned): their number.
func (tr *translator) future(an anchor, from int, widen bool) (k int, lo, hi int64) {
	ops := tr.p.ops[:tr.p.n]
	lo, hi = an.lo, an.hi
	for j := from; j < len(ops) && an.on; j++ {
		v := ops[j]
		if base, disp, store, ok := memRef(v); ok && base == an.base {
			if store && !an.store {
				break // a store through a load anchor makes its own
			}
			off := int64(disp - uint64(an.bias))
			n := int64(memWidth(v))
			switch {
			case widen && off >= -reuseSpan && off+n <= reuseSpan:
				lo, hi = min(lo, off), max(hi, off+n)
				k++
			case !widen && off >= an.lo && off+n <= an.hi:
				k++
			}
		}
		an.adjust(regEffect(v, an.base))
	}
	return k, lo, hi
}

// planReuse decides, per op, whether its lookup makes the anchor: when at
// least one later access of the block can use it, and more than the anchor
// it would replace still serves.
func (tr *translator) planReuse() {
	n := tr.p.n
	tr.ancPlan = resized(tr.ancPlan, n)
	if tr.broken != BrokenNone {
		return // a broken executor (checker tests) translates as before
	}
	var an anchor
	for i := range n {
		v := tr.p.ops[i]
		if base, disp, store, ok := memRef(v); ok {
			if _, hit := an.covers(base, disp, memWidth(v), store); !hit {
				w := int64(memWidth(v))
				cand := anchor{on: true, store: store, base: base, bias: int64(disp), lo: 0, hi: w}
				eff, d := regEffect(v, base)
				next := cand
				next.adjust(eff, d)
				k, lo, hi := tr.future(next, i+1, true)
				keep := 0
				if an.on {
					cur := an
					cur.adjust(regEffect(v, an.base))
					keep, _, _ = tr.future(cur, i+1, false)
				}
				if k > 0 && k > keep {
					tr.ancPlan[i] = anchorPlan{on: true, lo: lo, hi: hi}
					cand.lo, cand.hi = lo, hi
					an = cand
				}
			}
		}
		if an.on {
			an.adjust(regEffect(v, an.base))
		}
	}
}

// memRefState is the reference of the op being emitted (emitter.ref).
type memRefState struct {
	on   bool
	base uint8
	disp uint64
}

// pendingAccess is a reused access between ref and its loadHost/storeHost.
type pendingAccess struct {
	on         bool
	looked     bool // lookup has filled in the fields below
	off        int64
	base       uint8
	disp       uint64
	table, ctr uintptr
	n          int
	miss       a64.Label
}

// reuseTail is the out-of-line full lookup and access of a reused access
// whose anchor range was not in one chunk (emitReuse).
type reuseTail struct {
	lab, back, miss a64.Label
	base            uint8
	disp            uint64
	table, ctr      uintptr
	n               int
	reg             a64.Reg
	store           bool
}

// ancFix is the out-of-line "range not in one chunk" of an anchor.
type ancFix struct{ lab, back a64.Label }

// ref announces the op's access, n bytes at R[base]+disp through the given
// table, before its address computation. It reports whether the anchor
// serves it: then the caller computes no address (rM stays undefined), the
// op's lookup emits nothing and its loadHost/storeHost emits the reused
// access. Otherwise the caller goes on as without reuse, and the lookup
// may make the anchor (planReuse).
func (e *emitter) ref(base uint8, disp uint64, table uintptr, n int) bool {
	base &= 15
	e.acc = pendingAccess{}
	e.rf = memRefState{}
	if e.plan == nil || e.sh == shShared {
		return false
	}
	e.rf = memRefState{on: true, base: base, disp: disp}
	off, ok := e.anc.covers(base, disp, n, table == e.l.StoreTable)
	if !ok {
		return false
	}
	e.acc = pendingAccess{on: true, off: off, base: base, disp: disp, table: table, n: n}
	return true
}

// refOp is ref for the access memRef describes.
func (e *emitter) refOp(v cpu.OpView, n int) bool {
	base, disp, store, ok := memRef(v)
	if !ok {
		e.acc, e.rf = pendingAccess{}, memRefState{}
		return false
	}
	table := e.l.LoadTable
	if store {
		table = e.l.StoreTable
	}
	return e.ref(base, disp, table, n)
}

// makeAnchor follows the full lookup (rHost = chunk, rOff = offset of the
// address A in it) of the op ref announced, when planReuse chose it:
//
//	ADD  X16, X8, X10           host address of A
//	ADD  X11, X10, #hi-1        (hi > n) the last byte of the range
//	TBNZ X11, #16, fix          beyond the chunk
//	SUB  X11, X10, #-lo         (lo < 0) the first byte
//	TBNZ X11, #63, fix          before the chunk
//	back:
//	...
//	fix: MOV X16, #0 ; B back   (out of line)
//
// It reports whether it made the anchor. A lookup that hit the paged table
// skips this code and leaves rAnc = 0 (emitWay): the pages of a paged
// chunk are checked per access.
func (e *emitter) makeAnchor(table uintptr, n int) bool {
	rf := e.rf
	e.rf = memRefState{}
	if !rf.on || e.cur >= len(e.plan) {
		return false
	}
	pl := e.plan[e.cur]
	if !pl.on || pl.lo > 0 || pl.hi < int64(n) || pl.lo < -reuseSpan || pl.hi > reuseSpan {
		return false
	}
	a := e.a
	a.ADD(rAnc, rHost, rOff)
	if pl.hi > int64(n) || pl.lo < 0 {
		f := ancFix{lab: a.NewLabel(), back: a.NewLabel()}
		if pl.hi > int64(n) {
			a.ADDImm(rHit, rOff, uint64(pl.hi-1))
			a.TBNZ(rHit, chunkBits, f.lab)
		}
		if pl.lo < 0 {
			a.SUBImm(rHit, rOff, uint64(-pl.lo))
			a.TBNZ(rHit, 63, f.lab)
		}
		a.Bind(f.back)
		e.fixes = append(e.fixes, f)
	}
	e.anc = anchor{on: true, store: table == e.l.StoreTable, base: rf.base, bias: int64(rf.disp), lo: pl.lo, hi: pl.hi}
	e.ancOp = e.cur
	e.nAnc++
	return true
}

// reuseAddr is the address operand of a reused n-byte access at rAnc+off
// (through rHit when the offset has no load/store encoding).
func (e *emitter) reuseAddr(off int64, n int) a64.Addr {
	if (off >= 0 && off%int64(n) == 0 && off/int64(n) < 1<<12) || (off >= -256 && off <= 255) {
		return a64.Off(rAnc, off)
	}
	if off < 0 {
		e.a.SUBImm(rHit, rAnc, uint64(-off))
	} else {
		e.a.ADDImm(rHit, rAnc, uint64(off))
	}
	return a64.Off(rHit, 0)
}

// reuse emits the pending reused access (loadHost, storeHost) and records
// its out-of-line full path.
func (e *emitter) reuse(r a64.Reg, n int, store bool) {
	a := e.a
	p := e.acc
	e.acc = pendingAccess{}
	if !p.looked || p.n != n {
		e.err = errors.New("jit: reused access without its lookup")
		return
	}
	t := reuseTail{lab: a.NewLabel(), back: a.NewLabel(), miss: p.miss,
		base: p.base, disp: p.disp, table: p.table, ctr: p.ctr, n: n, reg: r, store: store}
	a.CBZ(rAnc, t.lab)
	if e.count {
		a.LDR(rHit, e.off(p.ctr))
		a.ADDImm(rHit, rHit, 1)
		a.STR(rHit, e.off(p.ctr))
	}
	m := e.reuseAddr(p.off, n)
	if store {
		e.storeAt(r, n, m)
	} else {
		e.loadAt(r, n, m)
	}
	a.Bind(t.back)
	e.reuses = append(e.reuses, t)
}

// emitReuse emits the full path of a reused access (translate's Tail): the
// address, the lookup as without reuse, the access, and back. This code is
// out of line and runs only when the anchor's range was not in one chunk or
// the chunk is paged, so the lookup is a call of the executor's complete one
// (emitLookupHelper, cpu.JITExit.Lookup) instead of a copy of it:
//
//	(X6 = the address)
//	ADR  X8, ret
//	LDR  X11, [X19, #lookup]    (the table and width)
//	BR   X11                    comes back to ret (miss) or ret+4 (hit)
//	ret: B miss                 the op's slow-path exit, or the shared
//	                            variant, which finds rM; also a straddle
//	(counter, as lookupAt)
//	(the access at [X8, X10])
//	B    back
func (e *emitter) emitReuse(t reuseTail) {
	a := e.a
	a.Bind(t.lab)
	e.addReg(rM, t.base, t.disp)
	c, ok := pagedClass(t.n)
	if !ok {
		e.err = fmt.Errorf("jit: no lookup helper for an access of %d bytes", t.n)
		return
	}
	ret := a.NewLabel()
	a.ADR(rHost, ret)
	a.LDR(rHit, e.off(e.l.ExitLookup+8*uintptr(e.storeKind(t.table)*cpu.JITPagedClasses+c)))
	a.BR(rHit)
	a.Bind(ret)
	a.B(t.miss)
	if e.count {
		a.LDR(rHit, e.off(t.ctr))
		a.ADDImm(rHit, rHit, 1)
		a.STR(rHit, e.off(t.ctr))
	}
	if t.store {
		e.storeAt(t.reg, t.n, host())
	} else {
		e.loadAt(t.reg, t.n, host())
	}
	a.B(t.back)
}

// emitFix emits an anchor's "range not in one chunk" (makeAnchor).
func (e *emitter) emitFix(f ancFix) {
	e.a.Bind(f.lab)
	e.a.MovImm(rAnc, 0)
	e.a.B(f.back)
}

// addReg emits d = R[r] + c (reading a pinned register in place).
func (e *emitter) addReg(d a64.Reg, r uint8, c uint64) {
	if h := e.pin[r&15]; h != a64.XZR && (a64.AddSubImmOK(c) || a64.AddSubImmOK(-c)) {
		e.addConst(d, h, c)
		return
	}
	e.load(d, r)
	e.addConst(d, d, c)
}

// bump emits R[r] += delta for the stack pointer updates of push, pop, call
// and ret (as storeRaw: without the deliberate bug of BrokenResult); an
// anchor on r stays, with its bias moved. It uses rM (and rT) when r is
// not pinned.
func (e *emitter) bump(r uint8, delta int64) {
	an := e.anc
	if h := e.pin[r&15]; h != a64.XZR {
		e.addConst(h, h, uint64(delta))
	} else {
		e.load(rM, r)
		e.addConst(rM, rM, uint64(delta))
		e.storeRaw(r, rM)
	}
	if an.on && an.base == r&15 {
		an.bias -= delta
		e.anc = an
	}
}

// Reuse reports, for the block translated last, how many lookups made an
// anchor and how many accesses were emitted as reused ones (tests).
func (p *Probe) Reuse() (anchors, reused int) { return p.tr.e.nAnc, len(p.tr.e.reuses) }
