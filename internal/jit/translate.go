package jit

// Translator for register-only ops (plan-jit.md J2b) and the plain load and
// store forms (J2c): a block's longest prefix of supported ops becomes one
// native block (head, body, exits).
//
// Code shape: guest registers RAX..R9 are pinned in host registers
// (guestPins, docs/jit.md "Register pinning"): while native code runs their
// current values are in pinnedHost, loaded by the Call entry and written back
// by every exit to Go (ExitLayout.Pins); R10..R15 stay in the CPU
// (cpu.JITLayout.R). Every op reads its operands (a move from a pinned
// register or a load), computes, writes its result (a move into the pinned
// register or a store) and, when it sets flags, the pending lazy-flag record
// in memory exactly as its handler (block_ops_alu.go, block_ops_fast.go)
// does — unless a later op of the block overwrites the record before
// anything reads it: then only the exits on the way store it (deadrec.go).
// Every access to a guest register goes through load, store or storeRaw
// (and the read-in-place forms src and addReg, the update bump).
//
// Host registers of the body (all allowed to be clobbered by the Call
// contract): X0 operand a, X1 operand b, X2 result, X3 the preserved CF of
// INC/DEC, X4 constants and temporaries, X5 the deliberate bug of a broken
// executor (test only); X12, X13 (rC, rV) the temporaries of setcc/cmov,
// of IMUL's eager flags and of 8/16-bit register writes (setNarrow, setR).
// StateReg (X19) is the *cpu.CPU; ScratchReg (X16) is left to the head and
// the exits and, inside the body, holds the anchor of the block's reused
// lookups (reuse.go); X17 is left to the indirect probe (after the last op) and, inside the
// body, with X7 and X5 to the fields of a deferred lazy-flag record
// (deadrec.go: nothing else may use them between ops). X14, X15 and
// X20..X27 hold the pinned guest registers (pinnedHost); no body temporary
// uses them.
//
// Memory ops (inline lookup in the CPU's mem.Cache tables, see lookup):
// X6 the guest address (also the Aux of a slow-path exit), X8 the host
// chunk base, X9 the table index, then the entry, X10 the offset in the
// chunk, X11 the entry's tag, the straddle test and the fast-path counter
// (X7: a deferred record's field, deadrec.go). A load lands in X0 (X1 for the memory operand of an ALU
// op); a store's value is in X0.
//
// Shared-section memory (J4b, plan-jit.md rule 11): the memory forms of
// emitMem (not push/pop, call/ret, jmp/call [m]) are emitted twice
// (sharedVariant): a tag miss of the op's first private lookup goes to an
// out-of-line copy that probes the CPU's shared-chunk table
// (mem.CacheLayout.Shared) and, for a naturally aligned access, performs the
// op with LDAR*/STLR* at X8 = host address; otherwise it takes the slow-path
// exit. See docs/jit.md "Shared memory".
//
// A memory op that misses (no entry, other chunk, access straddling the
// chunk end) branches to its own out-of-line slow-path exit before it has
// changed anything (no pinned host register either: every register write
// of a memory op follows its last lookup, so the exit's write-back stores
// the values before the op): ExitSlowPath with Op = the op, Retired = instructions
// before it, RIP = its address. The Go handler then performs the access
// (filling the table) and the block engine runs the rest of the block.
//
// Control transfers (J2d1, branch.go): a taken jcc leaves through its own
// side-exit stub (ExitLeft at the jcc, RIP = target), the fall-through
// continues the block; jmp/call/ret/indirect forms end it with RIP set from
// a constant or a register. A stub whose RIP is a constant of the stub
// (taken jcc, block end by fall-through, jmp, call) records it as its link
// target (exitRec.target): the executor may link it to the translation of
// the block there (docs/jit.md, space.go).
//
// Slow-path exits carry Aux = the address of their own code (as stubs do),
// so that the executor finds the exiting block also inside a chain.
//
// Stores need no CodeWritten check: a fast-path store hits only a chunk in
// the store table, and that table never holds a chunk with watched code or a
// shared-section chunk (see storeTableArgument).

import (
	"cmp"
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const (
	rA, rB, rR, rCF, rT, rBug = a64.X0, a64.X1, a64.X2, a64.X3, a64.X4, a64.X5

	rM, rHost, rEnt, rOff, rHit = a64.X6, a64.X8, a64.X9, a64.X10, a64.X11
)

// storeTableArgument (why a fast-path store never needs the CodeWritten
// handling of cpu's stored, nor the shared-memory path):
//
//   - The store table (mem.Cache.w) is filled only by Cache.storeSlow from
//     Memory.wlookup, i.e. from w1 (internal/mem/cache.go storeSlow,
//     internal/mem/codewatch.go wlookup).
//   - w1 never holds a chunk with a watched page: publishW1 skips such
//     chunks, and WatchCode removes the chunk from w1 (setW1(a, nil)), which
//     gives the Memory a new generation when an entry was there
//     (codewatch.go publishW1, WatchCode, setW1). Shared-section chunks are
//     never in l1/w1 (cache.go, type Cache comment). A shared-variant store
//     (STLR via the shared table) needs no CodeWritten check either: code in
//     a shared chunk is never decoded (cpu decodeBlock / decoder.u8 refuse
//     it), so no page of a shared chunk is ever watched.
//   - A stale entry (chunk watched after the entry was filled) survives only
//     until the next Cache.Sync; the CPU syncs after decoding a block
//     (cpu/block.go, blockCache.next) and at the other points of
//     docs/engine.md, and generated code runs no Go code, so it sees exactly
//     the entries the Go fast path (Cache.Put64 ...) would see at the same
//     point: a native store is a fast-path store of the block engine.
//   - Under checkjit DisableFastWrite keeps w1 (so the table) empty: every
//     native store misses and the journal sees it in Go.

// flagState is what the translator knows statically about the lazy-flag
// record at a point of the body: the kind the last flag-setting op wrote,
// flagsNone (an op of the block set every arithmetic flag eagerly: Flags
// is complete, the record kind is LazyNone), or flagsUnknown (the state at
// entry).
type flagState uint8

const (
	flagsUnknown flagState = iota
	flagsAdd
	flagsSub
	flagsLogic
	flagsInc
	flagsDec
	flagsShift
	flagsNone
)

// Broken selects a deliberate translator bug (tests of the checker only).
type Broken uint8

const (
	BrokenNone   Broken = iota
	BrokenFlags         // the lazy-flag record's a field (r when a is not written) has bit 0 flipped
	BrokenResult        // every register result has bit 0 flipped
	BrokenCond          // every native condition (jcc, fused or not, setcc, cmov) is inverted
	// BrokenTranslate makes every translation fail with an internal error
	// (errBrokenTranslate) after its code is in an arena slot: the test of
	// the path that declines such a block (space.lookup, translateFailed)
	// and gives the slot back.
	BrokenTranslate
)

// errBrokenTranslate is the translator-internal error BrokenTranslate injects.
var errBrokenTranslate = errors.New("jit: deliberate translator error (BrokenTranslate)")

// supported reports whether v can be translated when the flag record is in
// state fs.
func supported(v cpu.OpView, fs flagState) bool {
	if v.Ext {
		return false
	}
	if _, ok := fusedBase(v.Kind); ok {
		return v.Extra == 1 // every condition code is native for SUB and LOGIC records
	}
	if v.Extra != 0 {
		return false
	}
	switch v.Kind {
	case cpu.KindJcc: // every condition on every record (J2e6: materialises)
		return true
	case cpu.KindSetccR:
		return v.RMSh == 0 || v.RMSh == 8
	case cpu.KindCmovR:
		return v.Size == 2 || v.Size == 4 || v.Size == 8
	case cpu.KindCmovM, cpu.KindImul2M:
		return (v.Size == 2 || v.Size == 4 || v.Size == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindBtRR, cpu.KindBtRI:
		return v.Sub <= 3 && (v.Size == 2 || v.Size == 4 || v.Size == 8)
	case cpu.KindBitScanR:
		return v.Sub <= 4 && (v.Size == 2 || v.Size == 4 || v.Size == 8)
	case cpu.KindMovRI:
		return v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RMSh == 0 || v.RMSh == 8)
	case cpu.KindIncDecR:
		return v.Sub <= 1 && (v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RMSh == 0 || v.RMSh == 8))
	case cpu.KindMulDivR:
		return v.Sub >= 4 && v.Sub <= 7 && (v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RMSh == 0 || v.RMSh == 8))
	case cpu.KindJmp, cpu.KindJmpIndR, cpu.KindCallIndR, cpu.KindCall, cpu.KindCallCont, cpu.KindRet, cpu.KindRetN:
		return true
	case cpu.KindJmpIndM, cpu.KindCallIndM:
		return v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindNop, cpu.KindMovRR64, cpu.KindMovRR32, cpu.KindMovRI64, cpu.KindMovRI32,
		cpu.KindLea64, cpu.KindLea32, cpu.KindLea64B,
		cpu.KindAdd64RR, cpu.KindAdd64RI, cpu.KindAdd32RR, cpu.KindAdd32RI,
		cpu.KindSub64RR, cpu.KindSub64RI, cpu.KindSub32RR, cpu.KindSub32RI,
		cpu.KindCmp64RR, cpu.KindCmp64RI, cpu.KindCmp32RR, cpu.KindCmp32RI,
		cpu.KindAnd64RR, cpu.KindAnd64RI, cpu.KindAnd32RR, cpu.KindAnd32RI,
		cpu.KindOr64RR, cpu.KindOr64RI, cpu.KindOr32RR, cpu.KindOr32RI,
		cpu.KindXor64RR, cpu.KindXor64RI, cpu.KindXor32RR, cpu.KindXor32RI,
		cpu.KindTest64RR, cpu.KindTest64RI, cpu.KindTest32RR, cpu.KindTest32RI,
		cpu.KindMovRM64B, cpu.KindMovRM32B, cpu.KindMovzxM8B, cpu.KindMovMR64B, cpu.KindMovMR32B,
		cpu.KindPop, cpu.KindPush, cpu.KindPushI:
		return true
	case cpu.KindMovRM64, cpu.KindMovRM32, cpu.KindMovzxM8, cpu.KindMovzxM16,
		cpu.KindMovMR64, cpu.KindMovMR32, cpu.KindMovMI64, cpu.KindMovMI32:
		return v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindAluRM64, cpu.KindAluRM32:
		_, ok := aluRMOp(v.Sub)
		return ok && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovzxR8:
		return v.RMSh == 0 || v.RMSh == 8
	case cpu.KindInc64R, cpu.KindDec64R, cpu.KindInc32R, cpu.KindDec32R:
		return true
	case cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI:
		return v.Imm >= 1 && v.Imm <= 63
	case cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI:
		return v.Imm >= 1 && v.Imm <= 31
	case cpu.KindAluMR64B, cpu.KindAluMR32B:
		_, ok := aluRMOp(v.Sub)
		return ok
	case cpu.KindAluMR, cpu.KindAluMI:
		_, ok := aluRMOp(v.Sub)
		return ok && (v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.Kind == cpu.KindAluMI || v.RSh == 0 || v.RSh == 8)) &&
			v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindTestMR, cpu.KindTestMI:
		return (v.Size == 1 || v.Size == 2 || v.Size == 4 || v.Size == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindShiftR, cpu.KindShiftRCL: // shifts and rotates (J2e6) of any size
		return v.Sub <= 7 && (v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RMSh == 0 || v.RMSh == 8))
	case cpu.KindIncDecM:
		return v.Sub <= 1 && (v.Size == 1 || v.Size == 2 || v.Size == 4 || v.Size == 8) &&
			v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovMR8, cpu.KindMovMR16:
		return (v.Kind == cpu.KindMovMR16 || v.RSh == 0 || v.RSh == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovxM:
		return (v.Imm == 1 || v.Imm == 2) && (v.Size == 2 || v.Size == 4 || v.Size == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovsxdM:
		return (v.Size == 2 || v.Size == 4 || v.Size == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovxR:
		return (v.Imm == 1 && (v.RMSh == 0 || v.RMSh == 8) || v.Imm == 2) && (v.Size == 2 || v.Size == 4 || v.Size == 8)
	case cpu.KindMovsxdR, cpu.KindCwde, cpu.KindCdq, cpu.KindImul2R, cpu.KindImul3R:
		return v.Size == 2 || v.Size == 4 || v.Size == 8
	case cpu.KindAluRR, cpu.KindAluRI: // every size; ADC/SBB only 32/64-bit, CF before as for INC/DEC
		if v.Sub == 2 || v.Sub == 3 {
			return v.Size == 4 || v.Size == 8
		}
		return regOK(v)
	case cpu.KindTestRR, cpu.KindTestRI, cpu.KindNegR:
		return regOK(v)
	case cpu.KindMovMI:
		return (v.Size == 1 || v.Size == 2 || v.Size == 4 || v.Size == 8) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindMovRM:
		return (v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RSh == 0 || v.RSh == 8)) &&
			v.Scale <= 3 && v.Seg <= cpu.SegGS
	case cpu.KindNotR:
		return v.Size == 2 || v.Size == 4 || v.Size == 8 || v.Size == 1 && (v.RMSh == 0 || v.RMSh == 8)
	case cpu.KindTest8RR:
		return (v.RSh == 0 || v.RSh == 8) && (v.RMSh == 0 || v.RMSh == 8)
	}
	return sseSupported(v)
}

// regOK reports whether the register operands of a generic register form
// (AluRR, AluRI, TestRR, TestRI, NegR) have a supported size: 2, 4, 8, or 1
// with the low byte or AH..BH.
func regOK(v cpu.OpView) bool {
	switch v.Size {
	case 2, 4, 8:
		return true
	case 1:
		return (v.RMSh == 0 || v.RMSh == 8) && (v.RSh == 0 || v.RSh == 8)
	}
	return false
}

// isAdcSbb reports whether v is ADC or SBB of a register (reads CF before
// it, sets every arithmetic flag eagerly).
func isAdcSbb(v cpu.OpView) bool {
	return (v.Kind == cpu.KindAluRR || v.Kind == cpu.KindAluRI) && (v.Sub == 2 || v.Sub == 3)
}

// plan is the prefix to translate: ops[:n] of the block.
type plan struct {
	ops  []cpu.OpView
	n    int
	stop cpu.ExitReason // when n < len(ops): ExitExt or ExitUntranslated
}

// planBlock plans b; the plan's ops reuse the memory of buf (a translator's
// scratch: the plan is valid until its next translation).
func planBlock(b *cpu.Block, buf []cpu.OpView) plan {
	p := plan{ops: resized(buf, b.Len())}
	fs := flagsUnknown
	for i := range p.ops {
		p.ops[i] = b.Op(i)
	}
	for p.n < len(p.ops) {
		v := p.ops[p.n]
		if v.Ext {
			p.stop = cpu.ExitExt
			break
		}
		if !supported(v, fs) {
			p.stop = cpu.ExitUntranslated
			break
		}
		fs = nextFlags(v, fs)
		p.n++
	}
	return p
}

// nextFlags is the flag state after op v.
func nextFlags(v cpu.OpView, fs flagState) flagState {
	if materialises(v, fs) {
		return flagsNone
	}
	if sse2Flags(v) { // COMIS/UCOMIS: every arithmetic flag eagerly (sse2.go)
		return flagsNone
	}
	switch v.Kind {
	case cpu.KindAluRM64, cpu.KindAluRM32, cpu.KindAluMR64B, cpu.KindAluMR32B, cpu.KindAluMR, cpu.KindAluMI,
		cpu.KindAluRR, cpu.KindAluRI:
		if isAdcSbb(v) { // c.flags(), then every arithmetic flag eagerly
			return flagsNone
		}
		switch op, _ := aluRMOp(v.Sub); op {
		case 'a':
			return flagsAdd
		case 's', 'c':
			return flagsSub
		}
		return flagsLogic
	case cpu.KindCmp64RRJ, cpu.KindCmp64RIJ, cpu.KindCmp32RRJ, cpu.KindCmp32RIJ:
		return flagsSub
	case cpu.KindTest64RRJ, cpu.KindTest64RIJ, cpu.KindTest32RRJ, cpu.KindTest32RIJ:
		return flagsLogic
	case cpu.KindAdd64RR, cpu.KindAdd64RI, cpu.KindAdd32RR, cpu.KindAdd32RI:
		return flagsAdd
	case cpu.KindSub64RR, cpu.KindSub64RI, cpu.KindSub32RR, cpu.KindSub32RI,
		cpu.KindCmp64RR, cpu.KindCmp64RI, cpu.KindCmp32RR, cpu.KindCmp32RI:
		return flagsSub
	case cpu.KindAnd64RR, cpu.KindAnd64RI, cpu.KindAnd32RR, cpu.KindAnd32RI,
		cpu.KindOr64RR, cpu.KindOr64RI, cpu.KindOr32RR, cpu.KindOr32RI,
		cpu.KindXor64RR, cpu.KindXor64RI, cpu.KindXor32RR, cpu.KindXor32RI,
		cpu.KindTest64RR, cpu.KindTest64RI, cpu.KindTest32RR, cpu.KindTest32RI:
		return flagsLogic
	case cpu.KindInc64R, cpu.KindInc32R:
		return flagsInc
	case cpu.KindDec64R, cpu.KindDec32R:
		return flagsDec
	case cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI, cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI:
		return flagsShift
	case cpu.KindNegR:
		return flagsSub
	case cpu.KindTest8RR, cpu.KindTestMR, cpu.KindTestMI, cpu.KindTestRR, cpu.KindTestRI:
		return flagsLogic
	case cpu.KindImul2R, cpu.KindImul3R, cpu.KindImul2M:
		return flagsNone
	case cpu.KindShiftR: // rotates: materialises
		if shiftCount(v) != 0 {
			return flagsShift
		}
	case cpu.KindShiftRCL: // a new SHIFT record or, for a zero count, the previous state
		return flagsUnknown
	case cpu.KindIncDecM, cpu.KindIncDecR:
		if v.Sub == 0 {
			return flagsInc
		}
		return flagsDec
	case cpu.KindMulDivR: // MUL/IMUL: every arithmetic flag eagerly; DIV/IDIV: none
		if v.Sub < 6 {
			return flagsNone
		}
	}
	return fs
}

// shiftCount is the masked count of an immediate shift (as cpu.shift masks
// it: 63 for 64-bit operands, else 31, also for 8/16-bit ones).
func shiftCount(v cpu.OpView) uint64 {
	if v.Size == 8 {
		return v.Imm & 63
	}
	return v.Imm & 31
}

// readsCF reports whether v is an INC/DEC, ADC or SBB form (it reads CF
// before it; setcc/cmov of B / AE through carry: carryCond).
func readsCF(v cpu.OpView) bool {
	switch v.Kind {
	case cpu.KindInc64R, cpu.KindDec64R, cpu.KindInc32R, cpu.KindDec32R, cpu.KindIncDecM, cpu.KindIncDecR:
		return true
	}
	return isAdcSbb(v)
}

// condCarry reports whether condition cc (B / AE) is CF or its negation: a
// setcc/cmov whose record gives no native condition (condNative) evaluates
// it from the run-time CF of carry.
func condCarry(cc uint8) bool { return cc>>1 == 1 }

// carryCond reports whether v is a setcc/cmov that evaluates its condition
// through carry when the flag state before it is fs.
func carryCond(v cpu.OpView, fs flagState) bool {
	switch v.Kind {
	case cpu.KindSetccR, cpu.KindCmovR, cpu.KindCmovM:
		return !condNative(fs, v.Sub) && condCarry(v.Sub)
	}
	return false
}

// mayBail reports whether op v, with flag state fs before it, may stop
// before itself at run time through a bail-out stub (ExitUntranslated at
// the op, nothing changed): a reader of CF on a record known only at run
// time (carry), and DIV/IDIV (divide errors and the 128-bit dividends the
// native code does not divide are left to the Go handler).
func mayBail(v cpu.OpView, fs flagState) bool {
	if v.Kind == cpu.KindMulDivR && v.Sub >= 6 || sse2MayBail(v) {
		return true
	}
	return fs == flagsUnknown && (readsCF(v) || carryCond(v, fs))
}

// cntBefore is the number of the block's instructions before op v (and
// before the no-ops folded into it): BlockExit.Retired of a stop before it.
func cntBefore(v cpu.OpView) uint32 { return uint32(v.Cnt) - 1 - uint32(v.Extra) - uint32(v.Pre) }

// resumeRIP is RIP of a stop before ops[i].
func (p *plan) resumeRIP(b *cpu.Block, i int) uint64 {
	if i == 0 {
		return b.IP()
	}
	return p.ops[i-1].Next
}

// emitter emits the body of one block.
type emitter struct {
	a      *a64.Asm
	l      *cpu.CPULayout
	pin    [16]a64.Reg // host register of each pinned guest register (pinsOf), XZR: in memory
	broken Broken
	count  bool // count fast-path accesses (cpu.JITExit.Loads/Stores)

	fs  flagState // the flag state and record size before the current op (emitOp)
	fsz uint8

	// shared-memory variant of the current memory op (sharedVariant)
	sh      shMode
	shFirst bool         // the op's first lookup is still to be emitted
	shLabel a64.Label    // shPrivate: where the first lookup's tag miss goes
	tails   []sharedTail // out-of-line code emitted by translate's Tail (emitTail)
	ways    []wayTail    // second-way probes of the lookups, emitted by translate's Tail (emitWay)
	fpTails []fpTail     // bail-outs and zero tests of floating-point ops (emitFPTail)

	// dead record stores (deadrec.go): the op being emitted and the
	// translator's per-op modes and deferred records
	cur     int
	recMode []recMode
	recs    []defRec

	// probe reuse (reuse.go)
	plan   []anchorPlan  // per op: make the anchor at its lookup (planReuse)
	anc    anchor        // what rAnc holds
	ancOp  int           // the op whose lookup made the anchor last (-1: none)
	nAnc   int           // anchors made in this block
	rf     memRefState   // the current op's access, announced by ref
	acc    pendingAccess // a reused access, until its loadHost/storeHost
	reuses []reuseTail   // out-of-line full paths of reused accesses (emitReuse)
	fixes  []ancFix      // out-of-line range failures of anchors (emitFix)
	err    error         // first internal error of the reuse emitters
}

// sharedTail is the shared variant of one memory op, still to be emitted
// out of line (sharedVariant, emitTail).
type sharedTail struct {
	lab, done a64.Label // its entry (the private lookup's tag miss) and where it rejoins
	v         cpu.OpView
	n         int
	slow      a64.Label
	fs        flagState // the flag state and record size before the op (emitter.fs, fsz)
	fsz       uint8
	op        int  // the op's index (emitter.cur)
	anc       bool // the private copy made the anchor: this one leaves none (rAnc = 0)
}

// shMode is how lookup, loadHost and storeHost emit a memory op's accesses.
type shMode uint8

const (
	shNone    shMode = iota // private tables only; every miss goes to slow
	shPrivate               // private tables; the first lookup's tag miss goes to the shared variant
	shShared                // the shared variant: shared table, acquire/release accesses at [X8]
)

func (e *emitter) off(o uintptr) a64.Addr { return a64.Off(StateReg, int64(o)) }

// pinnedHost is the host register of each pinned guest register (RAX..R9,
// in pairs for LDP/STP); the others (XZR) are memory-resident. The six
// memory-resident registers R10..R15 are the least referenced ones of the
// translated code (static counts, docs/jit.md "Register pinning").
var pinnedHost = [16]a64.Reg{
	a64.X20, a64.X21, a64.X22, a64.X23, a64.X24, a64.X25, a64.X26, a64.X27, a64.X14, a64.X15,
	a64.XZR, a64.XZR, a64.XZR, a64.XZR, a64.XZR, a64.XZR,
}

// guestPins is the PinSet of the pinned guest registers in a CPU of layout
// lay (in register order: adjacent registers pair up).
func guestPins(lay *cpu.CPULayout) PinSet {
	var p PinSet
	for r, h := range pinnedHost {
		if h != a64.XZR {
			p.P[p.N] = Pin{Host: h, Off: int32(lay.R + 8*uintptr(r))}
			p.N++
		}
	}
	return p
}

// pinsOf maps guest registers to the host registers of l.Pins (XZR: in
// memory); pins of other words than R are not guest registers.
func pinsOf(l ExitLayout, lay *cpu.CPULayout) [16]a64.Reg {
	var m [16]a64.Reg
	for i := range m {
		m[i] = a64.XZR
	}
	for _, p := range l.Pins.P[:l.Pins.N] {
		if o := uintptr(p.Off); o >= lay.R && o < lay.R+16*8 && (o-lay.R)%8 == 0 {
			m[(o-lay.R)/8] = p.Host
		}
	}
	return m
}

// reg is the memory slot of a memory-resident guest register (load, src,
// store, storeRaw only).
func (e *emitter) reg(r uint8) a64.Addr { return e.off(e.l.R + 8*uintptr(r&15)) }

// load reads guest register r into d (a W destination zero-extends the low
// 32 bits, as the handlers' &0xFFFFFFFF does): a move from its pinned host
// register, or a load.
func (e *emitter) load(d a64.Reg, r uint8) {
	if h := e.pin[r&15]; h != a64.XZR {
		if d.Is32() {
			e.a.MOV(d, h.W())
		} else {
			e.a.MOV(d, h)
		}
		return
	}
	e.a.LDR(d, e.reg(r))
}

// src returns a host register holding guest register r, for an operand
// that is only read: its pinned register, or tmp after a load.
func (e *emitter) src(tmp a64.Reg, r uint8) a64.Reg {
	if h := e.pin[r&15]; h != a64.XZR {
		return h
	}
	e.a.LDR(tmp, e.reg(r))
	return tmp
}

// store writes the 64-bit host register s (a result computed in W form is
// already zero-extended) to guest register r: the whole 64-bit register
// (narrow writes merge first: setNarrow, setR).
func (e *emitter) store(r uint8, s a64.Reg) {
	s = s.X()
	if e.broken == BrokenResult {
		e.a.EORImm(rBug, s, 1)
		s = rBug
	}
	e.storeRaw(r, s)
}

// storeRaw is store without the deliberate bug of BrokenResult (stack
// pointer updates of push/pop/call/ret).
func (e *emitter) storeRaw(r uint8, s a64.Reg) {
	s = s.X()
	if e.anc.on && e.anc.base == r&15 { // the anchor's base changes (reuse.go)
		e.anc.on = false
	}
	if h := e.pin[r&15]; h != a64.XZR {
		e.a.MOV(h, s)
		return
	}
	e.a.STR(s, e.reg(r))
}

// record writes a lazy-flag record: kind, sz, op (shifts only) and the
// fields given (nil: not written, never read for that kind). A record that
// the block overwrites before anything reads it is not stored here but by
// the exits on the way (deferRecord, deadrec.go).
func (e *emitter) record(kind, sz uint8, shiftOp uint8, a, b, r, cf *a64.Reg) {
	if e.deferRecord(kind, sz, shiftOp, a, b, r, cf) {
		return
	}
	e.storeRecord(kind, sz, shiftOp, a, b, r, cf)
}

// storeRecord stores a lazy-flag record into the CPU (record, flushRec).
func (e *emitter) storeRecord(kind, sz uint8, shiftOp uint8, a, b, r, cf *a64.Reg) {
	e.a.MovImm(rT.W(), uint64(kind))
	e.a.STRB(rT.W(), e.off(e.l.LFKind))
	e.a.MovImm(rT.W(), uint64(sz))
	e.a.STRB(rT.W(), e.off(e.l.LFSz))
	if kind == cpu.LazyShift {
		e.a.MovImm(rT.W(), uint64(shiftOp))
		e.a.STRB(rT.W(), e.off(e.l.LFOp))
	}
	put := func(p *a64.Reg, o uintptr, bug bool) {
		if p == nil {
			return
		}
		s := p.X()
		if bug && e.broken == BrokenFlags {
			e.a.EORImm(rBug, s, 1)
			s = rBug
		}
		e.a.STR(s, e.off(o))
	}
	put(a, e.l.LFA, true)
	put(b, e.l.LFB, false)
	put(r, e.l.LFR, a == nil)
	put(cf, e.l.LFCF, false)
}

func ptr(r a64.Reg) *a64.Reg { return &r }

// carry computes the CF before an INC/DEC into rCF (FlagCF or 0), as
// cpu.carry does, from the record the block itself wrote (fs), or, at the
// block entry (flagsUnknown), from the pending record by its kind, read at
// run time (carry's cases: none Flags&CF, add r < a, sub a < b, logic 0,
// inc/dec cf; the fields are masked to the record size, so the compares
// are size-independent; shift: shiftCarry). A record kind that does not
// exist branches to bail, having set RIP for the stop. It clobbers rT and,
// for a shift record, rA and rR: every caller runs it before loading its
// operands.
func (e *emitter) carry(fs flagState, rip uint64, bail a64.Label) error {
	a := e.a
	switch fs {
	case flagsUnknown:
		a.MovImm(rT, rip)
		a.STR(rT, e.off(e.l.RIP))
		none, logic, hi, sub, done := a.NewLabel(), a.NewLabel(), a.NewLabel(), a.NewLabel(), a.NewLabel()
		a.LDRB(rT.W(), e.off(e.l.LFKind))
		a.CBZ(rT.W(), none)
		a.CMPImm(rT.W(), uint64(cpu.LazyLogic))
		a.BCond(a64.EQ, logic)
		a.BCond(a64.HI, hi)
		a.LDR(rCF, e.off(e.l.LFA)) // add or sub
		a.CMPImm(rT.W(), uint64(cpu.LazyAdd))
		a.BCond(a64.NE, sub)
		a.LDR(rT, e.off(e.l.LFR)) // add: r < a
		a.CMP(rT, rCF)
		a.CSET(rCF, a64.LO)
		a.B(done)
		a.Bind(sub) // sub: a < b
		a.LDR(rT, e.off(e.l.LFB))
		a.CMP(rCF, rT)
		a.CSET(rCF, a64.LO)
		a.B(done)
		a.Bind(hi) // inc, dec: cf; shift: from its operands; no other kind exists
		shift := a.NewLabel()
		a.CMPImm(rT.W(), uint64(cpu.LazyShift))
		a.BCond(a64.HI, bail)
		a.BCond(a64.EQ, shift)
		a.LDR(rCF, e.off(e.l.LFCF))
		a.B(done)
		a.Bind(shift)
		e.shiftCarry()
		a.B(done)
		a.Bind(logic)
		a.MovImm(rCF, 0)
		a.B(done)
		a.Bind(none)
		a.LDR(rCF, e.off(e.l.Flags))
		a.ANDImm(rCF, rCF, cpu.FlagCF)
		a.Bind(done)
	case flagsNone:
		a.LDR(rCF, e.off(e.l.Flags))
		a.ANDImm(rCF, rCF, cpu.FlagCF)
	case flagsAdd: // r < a
		a.LDR(rCF, e.off(e.l.LFA))
		a.LDR(rT, e.off(e.l.LFR))
		a.CMP(rT, rCF)
		a.CSET(rCF, a64.LO)
	case flagsSub: // a < b
		a.LDR(rCF, e.off(e.l.LFA))
		a.LDR(rT, e.off(e.l.LFB))
		a.CMP(rCF, rT)
		a.CSET(rCF, a64.LO)
	case flagsLogic:
		a.MovImm(rCF, 0)
	case flagsInc, flagsDec:
		a.LDR(rCF, e.off(e.l.LFCF))
	case flagsShift:
		e.shiftCarry()
	default:
		return fmt.Errorf("jit: no native CF for flag state %d", fs)
	}
	return nil
}

// shiftCarry computes into rCF (FlagCF or 0) the CF that materialising the
// pending SHIFT record gives (cpu.shift on its op, a, b = count 1..63, sz;
// carry()'s lfShift case), read at run time:
//
//	SHL/SAL  sz 8: (a >> (64-n)) & 1; else ((a << n) >> 8sz) & 1 (a is
//	         masked to sz <= 4 and n <= 31: nothing is lost in 64 bits)
//	SHR      (a >> (n-1)) & 1
//	SAR      (signExt(a, sz) >> (n-1)) & 1
//
// It clobbers rT, rA and rR (carry runs before its op loads anything).
func (e *emitter) shiftCarry() {
	a := e.a
	shr, sar, shl8, fin := a.NewLabel(), a.NewLabel(), a.NewLabel(), a.NewLabel()
	a.LDR(rCF, e.off(e.l.LFA))
	a.LDR(rT, e.off(e.l.LFB))
	a.LDRB(rR.W(), e.off(e.l.LFOp))
	a.LDRB(rA.W(), e.off(e.l.LFSz))
	a.CMPImm(rR.W(), 5)
	a.BCond(a64.EQ, shr)
	a.CMPImm(rR.W(), 7)
	a.BCond(a64.EQ, sar)
	a.CMPImm(rA.W(), 8) // SHL / SAL
	a.BCond(a64.EQ, shl8)
	a.LSLV(rCF, rCF, rT)
	a.LSL(rA, rA, 3)
	a.LSRV(rCF, rCF, rA)
	a.B(fin)
	a.Bind(shl8)
	a.NEG(rT, rT) // LSRV takes the count mod 64: 64-n
	a.LSRV(rCF, rCF, rT)
	a.B(fin)
	a.Bind(sar) // sign-extend a from sz: << and >> by 64-8sz (mod 64: 0 for sz 8)
	a.LSL(rA, rA, 3)
	a.NEG(rA, rA)
	a.LSLV(rCF, rCF, rA)
	a.ASRV(rCF, rCF, rA)
	a.Bind(shr)
	a.SUBImm(rT, rT, 1)
	a.LSRV(rCF, rCF, rT)
	a.Bind(fin)
	a.ANDImm(rCF, rCF, 1)
}

// aluKind maps a specialised ALU kind to (operation, 32-bit, immediate form).
// op: 'a' add, 's' sub, 'c' cmp, '&' and, '|' or, '^' xor, 't' test.
func aluKind(k cpu.OpKind) (op byte, w32, imm, ok bool) {
	switch k {
	case cpu.KindAdd64RR:
		return 'a', false, false, true
	case cpu.KindAdd64RI:
		return 'a', false, true, true
	case cpu.KindAdd32RR:
		return 'a', true, false, true
	case cpu.KindAdd32RI:
		return 'a', true, true, true
	case cpu.KindSub64RR:
		return 's', false, false, true
	case cpu.KindSub64RI:
		return 's', false, true, true
	case cpu.KindSub32RR:
		return 's', true, false, true
	case cpu.KindSub32RI:
		return 's', true, true, true
	case cpu.KindCmp64RR:
		return 'c', false, false, true
	case cpu.KindCmp64RI:
		return 'c', false, true, true
	case cpu.KindCmp32RR:
		return 'c', true, false, true
	case cpu.KindCmp32RI:
		return 'c', true, true, true
	case cpu.KindAnd64RR:
		return '&', false, false, true
	case cpu.KindAnd64RI:
		return '&', false, true, true
	case cpu.KindAnd32RR:
		return '&', true, false, true
	case cpu.KindAnd32RI:
		return '&', true, true, true
	case cpu.KindOr64RR:
		return '|', false, false, true
	case cpu.KindOr64RI:
		return '|', false, true, true
	case cpu.KindOr32RR:
		return '|', true, false, true
	case cpu.KindOr32RI:
		return '|', true, true, true
	case cpu.KindXor64RR:
		return '^', false, false, true
	case cpu.KindXor64RI:
		return '^', false, true, true
	case cpu.KindXor32RR:
		return '^', true, false, true
	case cpu.KindXor32RI:
		return '^', true, true, true
	case cpu.KindTest64RR:
		return 't', false, false, true
	case cpu.KindTest64RI:
		return 't', false, true, true
	case cpu.KindTest32RR:
		return 't', true, false, true
	case cpu.KindTest32RI:
		return 't', true, true, true
	}
	return 0, false, false, false
}

// aluRMOp maps the ALU sub-op of AluRM64/AluRM32 (cpu.aluL) to aluKind's
// operation byte; ADC and SBB (2, 3) are not translated.
func aluRMOp(sub uint8) (byte, bool) {
	switch sub {
	case 0:
		return 'a', true
	case 1:
		return '|', true
	case 4:
		return '&', true
	case 5:
		return 's', true
	case 6:
		return '^', true
	case 7:
		return 'c', true
	}
	return 0, false
}

// alu computes op on rA and rB (already loaded, W forms for 32 bits),
// stores the result into guest register dst unless op is cmp or test, and
// writes the lazy-flag record, as aluL/logicL do.
func (e *emitter) alu(op byte, w32 bool, dst uint8) {
	rr := e.aluOp(op, w32)
	if op != 'c' && op != 't' {
		e.store(dst, rr)
	}
	e.aluRecord(op, w32)
}

// aluOp computes op on rA and rB into rR (W form for 32 bits) and returns
// the result register.
func (e *emitter) aluOp(op byte, w32 bool) a64.Reg {
	a := e.a
	ra, rb, rr := rA, rB, rR
	if w32 {
		ra, rb, rr = rA.W(), rB.W(), rR.W()
	}
	switch op {
	case 'a':
		a.ADD(rr, ra, rb)
	case 's', 'c':
		a.SUB(rr, ra, rb)
	case '&', 't':
		a.AND(rr, ra, rb)
	case '|':
		a.ORR(rr, ra, rb)
	case '^':
		a.EOR(rr, ra, rb)
	}
	return rr
}

// aluRecord writes the lazy-flag record of op on rA, rB with result rR,
// as aluL/logicL do.
func (e *emitter) aluRecord(op byte, w32 bool) {
	var sz uint8 = 8
	if w32 {
		sz = 4
	}
	e.aluRecordSz(op, sz)
}

// aluSz computes op on rA and rB (zero-extended, masked to sz) into rR,
// masked to sz, and writes the lazy-flag record of size sz, as aluL/logicL
// do (32/64 bits: aluOp's W/X forms).
func (e *emitter) aluSz(op byte, sz uint8) {
	if sz >= 4 {
		e.aluOp(op, sz == 4)
		e.aluRecordSz(op, sz)
		return
	}
	e.aluOp(op, false)
	switch op {
	case 'a', 's', 'c': // logic results of masked operands are masked already
		e.a.ANDImm(rR, rR, sizeMask(sz))
	}
	e.aluRecordSz(op, sz)
}

// aluRecordSz is aluRecord for a record of size sz.
func (e *emitter) aluRecordSz(op byte, sz uint8) {
	switch op {
	case 'a':
		e.record(cpu.LazyAdd, sz, 0, ptr(rA), ptr(rB), ptr(rR), nil)
	case 's', 'c':
		e.record(cpu.LazySub, sz, 0, ptr(rA), ptr(rB), ptr(rR), nil)
	default:
		e.record(cpu.LazyLogic, sz, 0, nil, nil, ptr(rR), nil)
	}
}

// memWidth is the access width in bytes of a memory op, 0 for the others.
func memWidth(v cpu.OpView) int {
	switch v.Kind {
	case cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovMR8:
		return 1
	case cpu.KindMovzxM16, cpu.KindMovMR16:
		return 2
	case cpu.KindAluMR, cpu.KindAluMI, cpu.KindTestMR, cpu.KindTestMI, cpu.KindIncDecM, cpu.KindMovMI, cpu.KindMovRM, cpu.KindCmovM,
		cpu.KindImul2M:
		return int(v.Size)
	case cpu.KindMovxM:
		return int(v.Imm)
	case cpu.KindMovRM32, cpu.KindMovRM32B, cpu.KindMovMR32, cpu.KindMovMR32B, cpu.KindMovMI32, cpu.KindAluRM32,
		cpu.KindAluMR32B, cpu.KindMovsxdM:
		return 4
	case cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovMR64, cpu.KindMovMR64B, cpu.KindMovMI64, cpu.KindAluRM64, cpu.KindAluMR64B,
		cpu.KindPop, cpu.KindPush, cpu.KindPushI,
		cpu.KindCall, cpu.KindCallCont, cpu.KindCallIndR, cpu.KindCallIndM, cpu.KindRet, cpu.KindRetN, cpu.KindJmpIndM:
		return 8
	case cpu.KindSseLoad, cpu.KindSseStore:
		return int(v.Size)
	}
	return sse2MemWidth(v)
}

// addConst emits d = s + v (mod 2^64), with rT as a temporary for constants
// that do not fit an ADD/SUB immediate.
func (e *emitter) addConst(d, s a64.Reg, v uint64) {
	switch {
	case v == 0:
		if d != s {
			e.a.MOV(d, s)
		}
	case a64.AddSubImmOK(v):
		e.a.ADDImm(d, s, v)
	case a64.AddSubImmOK(-v):
		e.a.SUBImm(d, s, -v)
	default:
		e.a.MovImm(rT, v)
		e.a.ADD(d, s, rT)
	}
}

// ea computes the guest address of v's memory operand into rM, as opEA does
// (the B kinds: R[base] + disp, as their handlers do): the same sum mod 2^64,
// with pinned registers read in place (src, addReg).
func (e *emitter) ea(v cpu.OpView) error {
	a := e.a
	switch v.Kind {
	case cpu.KindMovRM64B, cpu.KindMovRM32B, cpu.KindMovzxM8B, cpu.KindMovMR64B, cpu.KindMovMR32B, cpu.KindAluMR64B, cpu.KindAluMR32B:
		e.addReg(rM, v.Base, v.Disp)
		return nil
	}
	if v.Scale > 3 {
		return fmt.Errorf("jit: EA scale %d", v.Scale)
	}
	switch {
	case v.Base != cpu.NoReg && v.Idx != cpu.NoReg:
		b := e.src(rM, v.Base)
		a.ADDShift(rM, b, e.src(rT, v.Idx), a64.LSL, uint(v.Scale))
		e.addConst(rM, rM, v.Disp)
	case v.Base != cpu.NoReg:
		e.addReg(rM, v.Base, v.Disp)
	case v.Idx != cpu.NoReg:
		a.MovImm(rM, v.Disp)
		a.ADDShift(rM, rM, e.src(rT, v.Idx), a64.LSL, uint(v.Scale))
	default:
		a.MovImm(rM, v.Disp)
	}
	switch v.Seg {
	case cpu.SegNone:
	case cpu.SegFS:
		a.LDR(rT, e.off(e.l.FSBase))
		a.ADD(rM, rM, rT)
	case cpu.SegGS:
		a.LDR(rT, e.off(e.l.GSBase))
		a.ADD(rM, rM, rT)
	default:
		return fmt.Errorf("jit: EA segment %d", v.Seg)
	}
	return nil
}

// chunkBits is log2 of the chunk size.
var chunkBits = uint(bits.TrailingZeros64(cpu.JITChunkMask + 1))

// cacheProbe emits the slot index and the tag compare of the address in rM
// against the mem.Cache table at byte offset table of the CPU, whose slots
// are 1<<shift bytes, branching to miss unless the slot's first entry (left
// in rEnt) holds rM's chunk. It is the one emitter of the index and tag,
// derived from the constants of mem.CacheIndex (the low bits of the chunk
// number) and mem.CacheTag (^chunk):
//
//	UBFX X9, X6, #16, #6        slot
//	ADD  X9, X19, X9, LSL #5    X19 + slot*slot size (#4 for the shared table)
//	LDR  X11, [X9, #table+tag]  entry tag: ^chunk (0: empty, never matches)
//	EON  X11, X11, X6, LSR #16  0 exactly when tag == ^(address >> 16)
//	CBNZ X11, miss
//
// It changes no flags and uses X9 and X11 only.
func (e *emitter) cacheProbe(table uintptr, shift uint, miss a64.Label) {
	a := e.a
	a.UBFX(rEnt, rM, chunkBits, cpu.JITCacheBits)
	a.ADDShift(rEnt, StateReg, rEnt, a64.LSL, shift)
	e.tagCheck(table, miss)
}

// tagCheck is the tag compare of cacheProbe for the entry at rEnt.
func (e *emitter) tagCheck(table uintptr, miss a64.Label) {
	e.a.LDR(rHit, a64.Off(rEnt, int64(table+e.l.CacheTag)))
	e.a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	e.a.CBNZ(rHit, miss)
}

// wayTail is the out-of-line probe of the second entry of a slot of the load
// or store table, entered from a lookup whose first entry missed (emitWay),
// and behind it the call of the paged-table probe (emitPagedHelper).
type wayTail struct {
	lab, back, miss a64.Label
	table           uintptr
	n               int       // the access width
	ctr             uintptr   // the lookup's access counter
	done            a64.Label // behind the lookup and the anchor it made (pagedDone)
	anc             bool      // the lookup made the anchor: a paged hit leaves none
	fix             a64.Label // anc: the anchor's "MOV X16, #0; B done", when it has one (hasFix)
	hasFix          bool
}

// emitWay emits the second-way probe t (translate's Tail) and, behind it,
// the call of the executor's paged-table probe for a chunk that is in
// neither entry (docs/jit.md "Paged chunks"):
//
//	ADD  X9, X9, #16            the slot's second entry
//	LDR  X11, [X9, #table+tag] ; EON X11, X11, X6, LSR #16
//	CBZ  X11, back              into the lookup, X9 = the entry that hit
//	ADR  X8, ret                in neither entry: the paged table
//	LDR  X11, [X19, #helper]    (cpu.JITExit.Paged: table and width)
//	BR   X11                    comes back to ret (miss) or ret+4 (hit)
//	ret: B miss                 the lookup's miss
//	(counter, as lookupAt)
//	B    done                   X8 = chunk, X10 = offset, as the lookup leaves
//	                            them; behind the lookup and its anchor code
//
// A lookup that made the anchor leaves none after a paged hit (the pages of
// the anchor's range may differ): B fix (the anchor's own MOV X16, #0; B
// done, emitFix) in place of B done, or MOV X16, #0 before it.
//
// The probe is not part of the translation: one copy per executor
// (Executor.paged), reached through the state, so translations stay
// position independent (templates) and a lookup costs four instructions
// more than its second-way probe alone.
func (e *emitter) emitWay(t wayTail) {
	a := e.a
	a.Bind(t.lab)
	a.ADDImm(rEnt, rEnt, uint64(e.l.CacheEntrySize))
	a.LDR(rHit, a64.Off(rEnt, int64(t.table+e.l.CacheTag)))
	a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	a.CBZ(rHit, t.back)
	c, ok := pagedClass(t.n)
	if !ok {
		e.err = fmt.Errorf("jit: no paged probe for an access of %d bytes", t.n)
		return
	}
	ret := a.NewLabel()
	a.ADR(rHost, ret)
	a.LDR(rHit, e.off(e.l.ExitPaged+8*uintptr(e.storeKind(t.table)*cpu.JITPagedClasses+c)))
	a.BR(rHit)
	a.Bind(ret)
	a.B(t.miss)
	if e.count {
		a.LDR(rHit, e.off(t.ctr))
		a.ADDImm(rHit, rHit, 1)
		a.STR(rHit, e.off(t.ctr))
	}
	if t.hasFix {
		a.B(t.fix)
		return
	}
	if t.anc {
		a.MovImm(rAnc, 0)
	}
	a.B(t.done)
}

// storeKind is 1 for the store table, 0 for the load table.
func (e *emitter) storeKind(table uintptr) int {
	if table == e.l.StoreTable {
		return 1
	}
	return 0
}

// pagedClass is the index of the paged probe for an access of n bytes
// (cpu.JITExit.Paged): the probe of class c serves accesses of up to 1<<c
// bytes.
func pagedClass(n int) (int, bool) {
	c := bits.Len(uint(n - 1))
	return c, n >= 1 && c < cpu.JITPagedClasses
}

// emitPagedHelper emits the probe of the paged table (mem.Cache,
// mem.CacheLayout.Paged; docs/jit.md "Paged chunks") for loads (kind 0) or
// stores (1) of up to n bytes at the guest address in X6, called by a lookup
// whose chunk is in neither entry of its slot (emitWay) with its return pair
// in X8. A chunk with an uncommitted page is served here when the page of
// the access is set in the chunk's live page word for loads or stores, read
// now. Everything else is the lookup's miss: Go then faults at the exact
// address, or does what the word excludes.
//
//	UBFX X9, X6, #16, #6 ; ADD X9, X19, X9, LSL #5     the slot (cacheProbe)
//	LDR  X11, [X9, #paged+tag] ; EON X11, X11, X6, LSR #16
//	CBZ  X11, hit
//	ADD  X9, X9, #16            the second entry
//	LDR  X11, [X9, #paged+tag] ; EON X11, X11, X6, LSR #16
//	CBNZ X11, out
//	hit:
//	LDR  X9, [X9, #paged+chunk] the chunk's page record
//	LDRH W11, [X9, #word]       pages a load / a store may access
//	UBFX X10, X6, #12, #4       the page of the address
//	LSRV W11, W11, W10
//	TBZ  W11, #0, out           not this page
//	AND  X10, X6, #0xfff        (n > 1) an access across the page end
//	ADD  X10, X10, #n-1         goes to Go as well (the next page may
//	TBNZ X10, #12, out          not be accessible)
//	AND  X10, X6, #0xffff       as the lookup leaves them: the offset in
//	ADD  X11, X8, #4            the chunk and the host chunk base
//	LDR  X8, [X9, #chunk]
//	BR   X11                    the hit return
//	out: BR X8                  the miss return
//
// Like the lookup it changes no flags and nothing guest-visible; it uses
// X8-X11 (which the lookup sets after it) and holds no address, so one copy
// serves every space of the executor.
func emitPagedHelper(a *a64.Asm, l *cpu.CPULayout, kind, n int) {
	hit, out := a.NewLabel(), a.NewLabel()
	entSh := uint(bits.TrailingZeros64(uint64(l.CacheEntrySize)))
	tag := a64.Off(rEnt, int64(l.PagedTable+l.CacheTag))
	a.UBFX(rEnt, rM, chunkBits, cpu.JITCacheBits)
	a.ADDShift(rEnt, StateReg, rEnt, a64.LSL, entSh+1)
	a.LDR(rHit, tag)
	a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	a.CBZ(rHit, hit)
	a.ADDImm(rEnt, rEnt, uint64(l.CacheEntrySize))
	a.LDR(rHit, tag)
	a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	a.CBNZ(rHit, out)
	a.Bind(hit)
	a.LDR(rEnt, a64.Off(rEnt, int64(l.PagedTable+l.CacheChunk)))
	word := l.PagedLoad
	if kind == 1 {
		word = l.PagedStore
	}
	a.LDRH(rHit.W(), a64.Off(rEnt, int64(word)))
	a.UBFX(rOff, rM, pageBits, chunkBits-pageBits)
	a.LSRV(rHit.W(), rHit.W(), rOff.W())
	a.TBZ(rHit, 0, out)
	if n > 1 {
		a.ANDImm(rOff, rM, 1<<pageBits-1)
		a.ADDImm(rOff, rOff, uint64(n-1))
		a.TBNZ(rOff, pageBits, out)
	}
	a.ANDImm(rOff, rM, cpu.JITChunkMask)
	a.ADDImm(rHit, rHost, 4)
	a.LDR(rHost, a64.Off(rEnt, int64(l.PagedChunk)))
	a.BR(rHit)
	a.Bind(out)
	a.BR(rHost)
}

// emitLookupHelper emits the complete lookup of an access of up to n bytes
// at the guest address in X6 in the load (kind 0) or store (1) table, for
// callers that are out of line already (the full path of a reused access,
// emitReuse): lookupAt, emitWay and, at paged, the paged-table probe for the
// same table and width, as one subroutine with the return pair of
// emitPagedHelper in X8 (X8: miss, also for an access that straddles the
// chunk end, which every miss path sends to the slow path; X8+4: hit with
// X8 = chunk and X10 = offset).
//
//	UBFX X9, X6, #16, #6 ; ADD X9, X19, X9, LSL #5     the slot (cacheProbe)
//	LDR  X11, [X9, #table+tag] ; EON X11, X11, X6, LSR #16
//	CBZ  X11, hit
//	ADD  X9, X9, #16            the second entry
//	LDR  X11, [X9, #table+tag] ; EON X11, X11, X6, LSR #16
//	CBNZ X11, paged             in neither: the paged probe returns for us
//	hit:
//	AND  X10, X6, #0xffff
//	ADD  X11, X10, #n-1         (n > 1)
//	TBNZ X11, #16, out          (n > 1) straddles
//	ADD  X11, X8, #4
//	LDR  X8, [X9, #table+chunk]
//	BR   X11
//	out: BR X8
func emitLookupHelper(a *a64.Asm, l *cpu.CPULayout, kind, n int, paged a64.Label) {
	hit, out := a.NewLabel(), a.NewLabel()
	table := l.LoadTable
	if kind == 1 {
		table = l.StoreTable
	}
	entSh := uint(bits.TrailingZeros64(uint64(l.CacheEntrySize)))
	tag := a64.Off(rEnt, int64(table+l.CacheTag))
	a.UBFX(rEnt, rM, chunkBits, cpu.JITCacheBits)
	a.ADDShift(rEnt, StateReg, rEnt, a64.LSL, entSh+1)
	a.LDR(rHit, tag)
	a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	a.CBZ(rHit, hit)
	a.ADDImm(rEnt, rEnt, uint64(l.CacheEntrySize))
	a.LDR(rHit, tag)
	a.EONShift(rHit, rHit, rM, a64.LSR, chunkBits)
	a.CBNZ(rHit, paged)
	a.Bind(hit)
	a.ANDImm(rOff, rM, cpu.JITChunkMask)
	if n > 1 {
		a.ADDImm(rHit, rOff, uint64(n-1))
		a.TBNZ(rHit, chunkBits, out)
	}
	a.ADDImm(rHit, rHost, 4)
	a.LDR(rHost, a64.Off(rEnt, int64(table+l.CacheChunk)))
	a.BR(rHit)
	a.Bind(out)
	a.BR(rHost)
}

// pageBits is log2 of the page size (the unit of mem's commit state).
const pageBits = 12

// pagedDone ends the lookup w (lookupAt's result) and the anchor code that
// followed it (anc: an anchor was made; nf: len(e.fixes) before it): a hit
// in the paged table continues here.
func (e *emitter) pagedDone(w int, anc bool, nf int) {
	if w < 0 {
		return
	}
	t := &e.ways[w]
	t.anc = anc
	if anc && len(e.fixes) > nf {
		t.fix, t.hasFix = e.fixes[nf].lab, true
	}
	e.a.Bind(t.done)
}

// lookup emits the inline lookup of the n-byte access at guest address rM in
// the table at byte offset table of the CPU (mem.CacheTables):
//
//	(cacheProbe: 5 instructions; a miss goes to the out-of-line probe of
//	 the slot's second entry, emitWay, which comes back here on a hit; else
//	 the paged table, emitPagedHelper, which continues behind the lookup on
//	 a hit and goes to slow otherwise)
//	AND  X10, X6, #0xffff       offset in the chunk
//	ADD  X11, X10, #n-1         (n > 1) last byte's offset;
//	TBNZ X11, #16, slow         (n > 1) beyond the chunk: straddles
//	LDR  X8, [X9, #table+chunk] host chunk base
//	(counter: LDR X11, [X19, #ctr]; ADD X11, X11, #1; STR X11, [X19, #ctr])
//
// It reads only the table (no guest-visible change), so the slow exit is a
// stop before the op. The access is then at [X8, X10].
func (e *emitter) lookup(table uintptr, n int, slow a64.Label, ctr uintptr) {
	a := e.a
	miss := slow
	switch e.sh {
	case shShared:
		if e.shFirst {
			e.shFirst = false
			e.sharedProbe(n, slow)
		}
		if e.count {
			a.LDR(rHit, e.off(e.l.ExitShared))
			a.ADDImm(rHit, rHit, 1)
			a.STR(rHit, e.off(e.l.ExitShared))
		}
		return
	case shPrivate:
		if e.shFirst {
			e.shFirst = false
			miss = e.shLabel
		}
	}
	if e.acc.on { // served by the anchor: the access emits everything (reuse)
		if e.acc.looked || e.acc.table != table || e.acc.n != n {
			e.err = errors.New("jit: reused access does not match its lookup")
		}
		e.acc.looked, e.acc.miss, e.acc.ctr = true, miss, ctr
		e.rf = memRefState{}
		return
	}
	w := e.lookupAt(table, n, miss, slow, ctr)
	nf := len(e.fixes)
	e.pagedDone(w, e.makeAnchor(table, n), nf)
}

// lookupAt is the lookup in the private table: a tag miss in both entries
// goes to the paged table and from there to miss (emitWay), a straddling
// access to slow. The caller ends it with pagedDone (the result is its
// argument).
func (e *emitter) lookupAt(table uintptr, n int, miss, slow a64.Label, ctr uintptr) int {
	a := e.a
	entSh := uint(bits.TrailingZeros64(uint64(e.l.CacheEntrySize)))
	w := -1
	if e.l.CacheWays == 2 {
		t := wayTail{lab: a.NewLabel(), back: a.NewLabel(), miss: miss, table: table, n: n, ctr: ctr, done: a.NewLabel()}
		w = len(e.ways)
		e.ways = append(e.ways, t)
		e.cacheProbe(table, entSh+1, t.lab)
		a.Bind(t.back)
	} else {
		e.cacheProbe(table, entSh, miss)
	}
	a.ANDImm(rOff, rM, cpu.JITChunkMask)
	if n > 1 {
		a.ADDImm(rHit, rOff, uint64(n-1))
		a.TBNZ(rHit, chunkBits, slow)
	}
	a.LDR(rHost, a64.Off(rEnt, int64(table+e.l.CacheChunk)))
	if e.count {
		a.LDR(rHit, e.off(ctr))
		a.ADDImm(rHit, rHit, 1)
		a.STR(rHit, e.off(ctr))
	}
	return w
}

// sharedProbe emits the lookup of the n-byte access at rM in the shared
// table (mem.CacheLayout.Shared: shared-section chunks, filled by Go under
// engine jit only), for the shared variant of a memory op:
//
//	(cacheProbe of the shared table: not a shared chunk of the table: Go)
//	TST  X6, #n-1               (n > 1) naturally aligned? (then it cannot
//	B.NE slow                   straddle the chunk); else Go
//	LDR  X8, [X9, #shared+chunk]
//	AND  X10, X6, #0xffff
//	ADD  X8, X8, X10            host address (LDAR/STLR take no offset)
//
// Like lookup it changes nothing guest-visible before a miss.
func (e *emitter) sharedProbe(n int, slow a64.Label) {
	a := e.a
	e.cacheProbe(e.l.SharedTable, uint(bits.TrailingZeros64(uint64(e.l.CacheEntrySize))), slow)
	if n > 1 {
		a.TSTImm(rM, uint64(n-1))
		a.BCond(a64.NE, slow)
	}
	a.LDR(rHost, a64.Off(rEnt, int64(e.l.SharedTable+e.l.CacheChunk)))
	a.ANDImm(rOff, rM, cpu.JITChunkMask)
	a.ADD(rHost, rHost, rOff)
}

// sharedVariant emits body (a memory op from just after its address
// computation: everything before its first lookup must be free of
// guest-visible effects and recompute what it uses, and every lookup of the
// body must be of the same n-byte access at rM) twice. Inline, the private
// variant, whose first lookup sends a tag miss to the shared variant instead
// of to slow; out of line (translate's Tail), the shared variant: the body
// again with the first lookup replaced by sharedProbe, the others by
// nothing (the same shared entry), and the accesses by LDAR*/STLR* at [X8];
// it rejoins after the private variant. A shared hit thus runs the op
// exactly as the private one, with acquire/release accesses (plan-jit.md
// rule 11, docs/jit.md "Shared memory").
func (e *emitter) sharedVariant(v cpu.OpView, n int, slow a64.Label) error {
	a := e.a
	e.sh, e.shFirst, e.shLabel = shPrivate, true, a.NewLabel()
	err := e.emitMemAt(v, n, slow)
	lab := e.shLabel
	e.sh = shNone
	if err != nil {
		return err
	}
	done := a.NewLabel()
	a.Bind(done)
	e.tails = append(e.tails, sharedTail{lab: lab, done: done, v: v, n: n, slow: slow, fs: e.fs, fsz: e.fsz, op: e.cur,
		anc: e.ancOp == e.cur})
	return nil
}

// emitTail emits the shared variant t recorded by sharedVariant.
func (e *emitter) emitTail(t sharedTail) error {
	a := e.a
	a.Bind(t.lab)
	e.sh, e.shFirst = shShared, true
	e.fs, e.fsz = t.fs, t.fsz // emitted after the body: the state before this op
	e.cur = t.op
	err := e.emitMemAt(t.v, t.n, t.slow)
	e.sh = shNone
	if t.anc { // the code after the op takes rAnc for the private copy's anchor
		a.MovImm(rAnc, 0)
	}
	a.B(t.done)
	return err
}

// host is the address operand [X8, X10] of an access after lookup.
func host() a64.Addr { return a64.Index(rHost, rOff, a64.UXTX, false) }

// loadHost loads the n-byte little-endian value after lookup into d,
// zero-extended (shared variant: load-acquire at [X8]).
func (e *emitter) loadHost(d a64.Reg, n int) {
	if e.sh == shShared {
		switch n {
		case 1:
			e.a.LDARB(d.W(), rHost)
		case 2:
			e.a.LDARH(d.W(), rHost)
		case 4:
			e.a.LDAR(d.W(), rHost)
		default:
			e.a.LDAR(d.X(), rHost)
		}
		return
	}
	if e.acc.on {
		e.reuse(d, n, false)
		return
	}
	e.loadAt(d, n, host())
}

// loadAt loads the n-byte little-endian value at m into d, zero-extended.
func (e *emitter) loadAt(d a64.Reg, n int, m a64.Addr) {
	switch n {
	case 1:
		e.a.LDRB(d.W(), m)
	case 2:
		e.a.LDRH(d.W(), m)
	case 4:
		e.a.LDR(d.W(), m)
	default:
		e.a.LDR(d.X(), m)
	}
}

// storeHost stores the low n bytes of s after lookup (shared variant:
// store-release at [X8]).
func (e *emitter) storeHost(s a64.Reg, n int) {
	if e.sh == shShared {
		switch n {
		case 1:
			e.a.STLRB(s.W(), rHost)
		case 2:
			e.a.STLRH(s.W(), rHost)
		case 4:
			e.a.STLR(s.W(), rHost)
		default:
			e.a.STLR(s.X(), rHost)
		}
		return
	}
	if e.acc.on {
		e.reuse(s, n, true)
		return
	}
	e.storeAt(s, n, host())
}

// storeAt stores the low n bytes of s at m.
func (e *emitter) storeAt(s a64.Reg, n int, m a64.Addr) {
	switch n {
	case 1:
		e.a.STRB(s.W(), m)
	case 2:
		e.a.STRH(s.W(), m)
	case 4:
		e.a.STR(s.W(), m)
	default:
		e.a.STR(s.X(), m)
	}
}

// emitMem emits the memory op v; slow is its slow-path exit. Every op
// computes its address and looks it up before its first change.
func (e *emitter) emitMem(v cpu.OpView, slow a64.Label) error {
	a := e.a
	n := memWidth(v)
	if isSSE(v.Kind) {
		return e.emitSSEMem(v, n, slow)
	}
	switch v.Kind {
	case cpu.KindPop: // load [RSP], RSP += 8, then the destination (pop rsp: the loaded value wins)
		if !e.refOp(v, n) {
			e.load(rM, cpu.RSP)
		}
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		e.bump(cpu.RSP, 8)
		e.store(v.R, rA)
		return nil
	case cpu.KindPush, cpu.KindPushI: // value (push rsp: the old RSP), store at RSP-8, then RSP
		if v.Kind == cpu.KindPush {
			e.load(rA, v.R)
		} else {
			a.MovImm(rA, v.Imm)
		}
		if !e.refOp(v, n) {
			e.addReg(rM, cpu.RSP, ^uint64(7))
		}
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		e.storeHost(rA, n)
		e.bump(cpu.RSP, -8)
		return nil
	}
	if !e.refOp(v, n) {
		if err := e.ea(v); err != nil {
			return err
		}
	}
	// every form below has one access, or a load and a store of the same
	// n bytes at rM, and nothing guest-visible before its first lookup
	return e.sharedVariant(v, n, slow)
}

// emitMemAt emits the memory op v (not push/pop) after its address is in rM.
func (e *emitter) emitMemAt(v cpu.OpView, n int, slow a64.Label) error {
	a := e.a
	switch v.Kind {
	case cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovRM32, cpu.KindMovRM32B,
		cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovzxM16:
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		e.store(v.R, rA)
	case cpu.KindAluRM64, cpu.KindAluRM32: // a = R[r], b = memory
		op, ok := aluRMOp(v.Sub)
		if !ok {
			return fmt.Errorf("jit: AluRM sub-op %d", v.Sub)
		}
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rB, n)
		w32 := v.Kind == cpu.KindAluRM32
		if w32 {
			e.load(rA.W(), v.R)
		} else {
			e.load(rA, v.R)
		}
		e.alu(op, w32, v.R)
	case cpu.KindMovMR64, cpu.KindMovMR64B, cpu.KindMovMR32, cpu.KindMovMR32B:
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		e.load(rA, v.R)
		e.storeHost(rA, n)
	case cpu.KindMovMI64, cpu.KindMovMI32, cpu.KindMovMI: // the low n bytes of the immediate
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		a.MovImm(rA, v.Imm)
		e.storeHost(rA, n)
	case cpu.KindMovRM: // setR(r, rSh, sz, memory)
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		e.setR(v.R, v.RSh, v.Size, rA)
	case cpu.KindMovMR8, cpu.KindMovMR16: // the low byte (or AH..BH) / word of R[r]
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		e.load(rA, v.R)
		if v.Kind == cpu.KindMovMR8 && v.RSh != 0 {
			a.LSR(rA, rA, uint(v.RSh))
		}
		e.storeHost(rA, n)
	case cpu.KindAluMR64B, cpu.KindAluMR32B, cpu.KindAluMR, cpu.KindAluMI:
		// read-modify-write, a = memory: the load lookup and (not for cmp)
		// the store lookup both come before any change, so a miss in
		// either is a stop before the op; the load itself changes nothing
		op, ok := aluRMOp(v.Sub)
		if !ok || (n != 1 && n != 2 && n != 4 && n != 8) {
			return fmt.Errorf("jit: %v sub-op %d size %d", v.Kind, v.Sub, n)
		}
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		if op != 'c' {
			e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		}
		e.operandB(v, uint8(n))
		e.aluSz(op, uint8(n))
		if op != 'c' {
			e.storeHost(rR, n)
		}
	case cpu.KindTestMR, cpu.KindTestMI: // memory & R[r] / imm: a LOGIC record
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		if n == 4 || n == 8 {
			w32 := n == 4
			e.operandB(v, uint8(n))
			e.aluOp('t', w32)
			e.aluRecord('t', w32)
			break
		}
		// 8/16 bits: rA is zero-extended, so the AND is masked to the size
		switch {
		case v.Kind == cpu.KindTestMI:
			a.MovImm(rB, v.Imm&sizeMask(uint8(n)))
		case v.RSh != 0: // AH..BH
			e.load(rB, v.R)
			a.LSR(rB, rB, uint(v.RSh))
		default:
			e.load(rB, v.R)
		}
		a.AND(rR, rA, rB)
		e.record(cpu.LazyLogic, uint8(n), 0, nil, nil, ptr(rR), nil)
	case cpu.KindIncDecM:
		// read-modify-write as AluMR; rCF already holds CF before (emitOp
		// computed it, and took any bail-out, before this op's first change)
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		kind := cpu.LazyInc
		if v.Sub != 0 {
			kind = cpu.LazyDec
			a.SUBImm(rR, rA, 1)
		} else {
			a.ADDImm(rR, rA, 1)
		}
		if n != 8 {
			a.ANDImm(rR, rR, sizeMask(uint8(n)))
		}
		e.storeHost(rR, n)
		e.record(kind, uint8(n), 0, ptr(rA), nil, ptr(rR), ptr(rCF))
	case cpu.KindCmovM:
		// the load happens whatever the condition (opCmovM); rCF already
		// holds CF for a condition read through carry (emitOp)
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rV, n)
		c := e.condOf(v, e.fs, e.fsz)
		e.load(rC, v.R)
		switch v.Size {
		case 8:
			a.CSEL(rC, rV, rC, c)
		case 4: // zero-extended also when the condition is false
			a.CSEL(rC.W(), rV.W(), rC.W(), c)
		default: // the low word, the upper 48 bits kept
			a.MOV(rA, rC)
			a.BFI(rA, rV, 0, 16)
			a.CSEL(rC, rA, rC, c)
		}
		e.store(v.R, rC)
	case cpu.KindImul2M: // imul r, m: the load, then imul2 as for a register operand
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rB, n)
		e.imul(v)
	case cpu.KindMovxM, cpu.KindMovsxdM:
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		e.loadHost(rA, n)
		switch {
		case v.Kind == cpu.KindMovsxdM && v.Size == 8:
			a.SXTW(rR, rA.W())
		case v.Kind == cpu.KindMovxM && v.Sub != 0:
			a.SBFX(rR, rA, 0, uint(8*n))
		default:
			a.MOV(rR, rA)
		}
		e.setNarrow(v.R, v.Size, rR)
	default:
		return fmt.Errorf("jit: no memory translation for %v", v.Kind)
	}
	return nil
}

// operandB loads the second operand of an ALU/TEST form of size sz into rB,
// zero-extended: the immediate (MI and RI forms) masked to sz, or getR of
// R[v.R] (AH..BH for RSh 8).
func (e *emitter) operandB(v cpu.OpView, sz uint8) {
	switch v.Kind {
	case cpu.KindAluMI, cpu.KindTestMI, cpu.KindAluRI, cpu.KindTestRI:
		e.a.MovImm(rB, v.Imm&sizeMask(sz))
		return
	}
	e.getR(rB, v.R, v.RSh, sz)
}

// getR loads the size-sz operand of guest register r (the byte at bit sh
// for sz 1: AH..BH for sh 8) into d, zero-extended, as cpu's getR.
func (e *emitter) getR(d a64.Reg, r, sh, sz uint8) {
	switch sz {
	case 8:
		e.load(d.X(), r)
	case 4:
		e.load(d.W(), r)
	case 2:
		e.load(d.X(), r)
		e.a.UBFX(d.X(), d.X(), 0, 16)
	default:
		e.load(d.X(), r)
		e.a.UBFX(d.X(), d.X(), uint(sh), 8)
	}
}

// adcSbb emits ADC/SBB r, r and r, imm of 32 or 64 bits (AluRR/AluRI sub 2,
// 3) as aluL's eager path does: c.flags() (pending flags materialised),
// then c.alu: add/sub with carry-in CF (in rCF, from carry), the result to
// R[rm] by setR, and every arithmetic flag eagerly (record kind LazyNone,
// the other bits of Flags kept): CF = carry out / borrow, OF = signed
// overflow (arm64 C / !C and V of ADCS / SBCS at the operand width), AF =
// bit 4 of a^b^r, ZF, SF, PF of r. Materialising first changes nothing
// else: it rewrites only the six arithmetic bits, which alu then replaces.
func (e *emitter) adcSbb(v cpu.OpView) {
	a := e.a
	sz := v.Size
	ra, rb, rr := rA, rB, rR
	if sz == 4 {
		ra, rb, rr = rA.W(), rB.W(), rR.W()
	}
	e.getR(rA, v.RM, v.RMSh, sz)
	e.operandB(v, sz)
	cf := a64.HS
	if v.Sub == 2 {
		a.CMPImm(rCF, 1) // C = CF
		a.ADCS(rr, ra, rb)
	} else {
		a.NEGS(a64.XZR, rCF) // C = !CF
		a.SBCS(rr, ra, rb)
		cf = a64.LO // x86 CF = borrow = !C
	}
	a.CSET(rCF, cf)
	a.CSET(rC, a64.VS)
	e.setNarrow(v.RM, sz, rR)
	e.eagerFlags(sz, rCF, rC, true)
}

// eagerFlags writes every arithmetic flag of a result rR of size sz (masked)
// into Flags as cpu.setFlags does, the other bits kept, and sets the record
// kind to LazyNone: CF and OF from cf, of (0 or 1), AF = bit 4 of rA^rB^rR
// when af (else 0), ZF, SF and PF of rR. It clobbers rT and rV.
func (e *emitter) eagerFlags(sz uint8, cf, of a64.Reg, af bool) {
	a := e.a
	f := func(flag uint64) uint { return uint(bits.TrailingZeros64(flag)) }
	a.LDR(rT, e.off(e.l.Flags))
	a.MovImm(rV, cpu.FlagCF|cpu.FlagPF|cpu.FlagAF|cpu.FlagZF|cpu.FlagSF|cpu.FlagOF)
	a.BIC(rT, rT, rV)
	a.ORRShift(rT, rT, cf, a64.LSL, f(cpu.FlagCF))
	a.ORRShift(rT, rT, of, a64.LSL, f(cpu.FlagOF))
	if af {
		a.EOR(rV, rA, rB)
		a.EOR(rV, rV, rR)
		a.UBFX(rV, rV, f(cpu.FlagAF), 1)
		a.ORRShift(rT, rT, rV, a64.LSL, f(cpu.FlagAF))
	}
	a.TST(rR, rR)
	a.CSET(rV, a64.EQ)
	a.ORRShift(rT, rT, rV, a64.LSL, f(cpu.FlagZF))
	a.UBFX(rV, rR, uint(8*sz-1), 1)
	a.ORRShift(rT, rT, rV, a64.LSL, f(cpu.FlagSF))
	// PF: even parity of the low byte: fold bits 0..7 into bit 0, invert
	a.EORShift(rV, rR, rR, a64.LSR, 4)
	a.EORShift(rV, rV, rV, a64.LSR, 2)
	a.EORShift(rV, rV, rV, a64.LSR, 1)
	a.MVN(rV, rV)
	a.ANDImm(rV, rV, 1)
	a.ORRShift(rT, rT, rV, a64.LSL, f(cpu.FlagPF))
	if e.broken == BrokenFlags {
		a.EORImm(rT, rT, cpu.FlagCF)
	}
	a.STR(rT, e.off(e.l.Flags))
	a.STRB(a64.WZR, e.off(e.l.LFKind))
}

// setNarrow writes the value in s (its low sz bytes; s is clobbered for
// sz 4) to guest register r as setR(r, 0, sz, s) does: sz 8 the whole
// register, sz 4 zero-extended, sz 2 the low word with the upper 48 bits
// kept (through rV).
func (e *emitter) setNarrow(r, sz uint8, s a64.Reg) {
	switch sz {
	case 8:
		e.store(r, s)
	case 4:
		e.a.MOV(s.W(), s.W())
		e.store(r, s)
	default:
		e.load(rV, r)
		e.a.BFI(rV, s.X(), 0, 16)
		e.store(r, rV)
	}
}

// sizeMask is the value mask of an operand size of 1, 2, 4 or 8 bytes.
func sizeMask(sz uint8) uint64 {
	if sz >= 8 {
		return ^uint64(0)
	}
	return 1<<(8*uint(sz)) - 1
}

// setR writes the value in s (its low sz bytes, s clobbered) to guest
// register r as cpu's setR(r, sh, sz, s) does: sz 1 the byte at bit sh
// (AH..BH for sh 8) with the other bits kept (through rV), else setNarrow.
func (e *emitter) setR(r, sh, sz uint8, s a64.Reg) {
	if sz != 1 {
		e.setNarrow(r, sz, s)
		return
	}
	e.load(rV, r)
	e.a.BFI(rV, s.X(), uint(sh), 8)
	e.store(r, rV)
}

// shift emits SHL/SAL/SHR/SAR r/m by an immediate (ShiftR) or by CL
// (ShiftRCL) for every size as opShiftR/opShiftRCL with cpu.shiftL do: the
// count is masked to 63 (64-bit) or 31 (every other size); a masked count of
// 0 changes no flag and writes no record (the previous one stays) and leaves
// the register as setR leaves it (a 32-bit one zero-extended); otherwise the
// result goes to the register and a SHIFT record (op = the sub-op, a = the
// masked operand, b = the count, r = the result) is written. For an
// immediate the count is static (0: only the 32-bit zero-extension); for CL
// it is tested at run time.
func (e *emitter) shift(v cpu.OpView) {
	a := e.a
	sz := v.Size
	var zero a64.Label
	if v.Kind == cpu.KindShiftRCL {
		e.load(rB, cpu.RCX) // before the destination is written (shl ecx, cl)
		cm := uint64(31)
		if sz == 8 {
			cm = 63
		}
		a.ANDImm(rB, rB, cm)
	} else {
		n := shiftCount(v)
		if n == 0 {
			if sz == 4 {
				e.load(rA.W(), v.RM)
				e.store(v.RM, rA)
			}
			return
		}
		a.MovImm(rB, n)
	}
	e.load(rA, v.RM) // the operand, zero-extended from sz
	switch sz {
	case 1:
		a.UBFX(rA, rA, uint(v.RMSh), 8)
	case 2:
		a.UBFX(rA, rA, 0, 16)
	case 4:
		a.MOV(rA.W(), rA.W())
	}
	if v.Kind == cpu.KindShiftRCL {
		zero = a.NewLabel()
		if sz == 4 { // count 0: the register is still zero-extended
			e.store(v.RM, rA)
		}
		a.CBZ(rB, zero)
	}
	switch v.Sub {
	case 4, 6: // the count is at most 31 below 64 bits: no bit is lost before the mask
		a.LSLV(rR, rA, rB)
	case 5:
		a.LSRV(rR, rA, rB)
	default:
		if sz != 8 {
			a.SBFX(rR, rA, 0, uint(8*sz))
			a.ASRV(rR, rR, rB)
		} else {
			a.ASRV(rR, rA, rB)
		}
	}
	if sz != 8 {
		a.ANDImm(rR, rR, sizeMask(sz))
	}
	e.record(cpu.LazyShift, sz, v.Sub, ptr(rA), ptr(rB), ptr(rR), nil)
	e.setR(v.RM, v.RMSh, sz, rR)
	if v.Kind == cpu.KindShiftRCL {
		a.Bind(zero)
	}
}

// imul emits IMUL r, r/m (Imul2R) and IMUL r, r/m, imm (Imul3R) of size 2,
// 4 or 8 as opImul2R/opImul3R and cpu.imul2 do: r = the low half of the
// signed product; every arithmetic flag eagerly (record kind LazyNone):
// CF = OF = the product does not fit (sign-extended r != product), AF = 0,
// ZF, SF, PF of r; the other bits of Flags kept.
func (e *emitter) imul(v cpu.OpView) {
	a := e.a
	src, sz := v.RM, v.Size
	ra, rb := rA, rB
	if sz != 8 {
		ra, rb = rA.W(), rB.W()
	}
	switch v.Kind {
	case cpu.KindImul2M: // the memory operand is in rB (emitMemAt)
		e.load(ra, v.R)
	case cpu.KindImul2R:
		e.load(ra, v.R)
		e.load(rb, v.RM)
	default:
		e.load(ra, src)
		iv := v.Imm // imul2 sign-extends the low sz bytes
		switch sz {
		case 4:
			iv &= 0xFFFFFFFF
		case 2:
			iv &= 0xFFFF
		}
		a.MovImm(rb, iv)
	}
	switch sz {
	case 8: // r = low 64 bits; fits iff the high half is r's sign
		a.MUL(rR, rA, rB)
		a.SMULH(rT, rA, rB)
		a.SUBSShift(a64.XZR, rT, rR, a64.ASR, 63)
	case 4: // the exact 64-bit product; fits iff it is sext(low 32)
		a.SMULL(rR, rA.W(), rB.W())
		a.SXTW(rT, rR.W())
		a.CMP(rT, rR)
		a.MOV(rR.W(), rR.W())
	default: // 16 bits: the product of the sign-extended halves fits in 32 bits
		a.SXTH(rA.W(), rA.W())
		a.SXTH(rB.W(), rB.W())
		a.MUL(rR.W(), rA.W(), rB.W())
		a.SXTH(rT.W(), rR.W())
		a.CMP(rT.W(), rR.W())
		a.ANDImm(rR.W(), rR.W(), 0xFFFF)
	}
	a.CSET(rC, a64.NE)       // overflow; rR = r masked to sz
	e.setNarrow(v.R, sz, rR) // keeps rR (masked already) and rC
	e.eagerFlags(sz, rC, rC, false)
}

// mulDiv emits the one-operand MUL, IMUL, DIV and IDIV of a register
// (MulDivR, sub 4..7) of every size as opMulDivR with cpu.mulDiv does.
//
// MUL/IMUL: the double-width product to AX (8-bit) or to xDX:xAX (setR of
// each half), and every arithmetic flag eagerly (record kind LazyNone): CF =
// OF = the high half is significant (MUL: not zero; IMUL: the product is not
// the sign-extended low half), AF = 0, ZF, SF, PF of the low half.
//
// DIV/IDIV change no flag (a pending record stays). The divide errors (a
// zero divisor, a quotient that does not fit) branch to bail with RIP = rip
// and nothing changed: the Go handler then raises the fault. A 64-bit
// division is native only when the dividend fits in RAX (DIV: RDX = 0;
// IDIV: RDX = the sign of RAX); any other RDX bails out too.
func (e *emitter) mulDiv(v cpu.OpView, rip uint64, bail a64.Label) {
	a := e.a
	sz := v.Size
	nb := uint(8 * sz)
	signed := v.Sub == 5 || v.Sub == 7
	e.getR(rB, v.RM, v.RMSh, sz) // the operand, zero-extended, before any write
	if v.Sub < 6 {
		switch sz {
		case 8:
			e.load(rA, cpu.RAX)
			a.MUL(rR, rA, rB)
			if signed {
				a.SMULH(rT, rA, rB)
				a.SUBSShift(a64.XZR, rT, rR, a64.ASR, 63)
			} else {
				a.UMULH(rT, rA, rB)
				a.CMPImm(rT, 0)
			}
			a.CSET(rC, a64.NE)
			e.store(cpu.RAX, rR)
			e.store(cpu.RDX, rT)
		case 1: // AX = AL * operand
			e.load(rA, cpu.RAX)
			if signed {
				a.SBFX(rA, rA, 0, 8)
				a.SBFX(rB, rB, 0, 8)
				a.MUL(rA, rA, rB)
				a.SBFX(rT, rA, 0, 8)
				a.CMP(rT, rA)
			} else {
				a.UBFX(rA, rA, 0, 8)
				a.MUL(rA, rA, rB)
				a.TSTImm(rA, 0xFF00)
			}
			a.CSET(rC, a64.NE)
			a.UBFX(rR, rA, 0, 8) // the flags are those of the low byte
			e.setNarrow(cpu.RAX, 2, rA)
		default: // the product of two 16/32-bit values fits in 64 bits
			e.getR(rA, cpu.RAX, 0, sz)
			if signed {
				a.SBFX(rA, rA, 0, nb)
				a.SBFX(rB, rB, 0, nb)
			}
			a.MUL(rA, rA, rB)
			a.UBFX(rR, rA, 0, nb)
			a.UBFX(rB, rA, nb, nb)
			if signed {
				a.SBFX(rT, rA, 0, nb)
				a.CMP(rT, rA)
			} else {
				a.CMPImm(rB, 0)
			}
			a.CSET(rC, a64.NE)
			e.setNarrow(cpu.RAX, sz, rR)
			e.setNarrow(cpu.RDX, sz, rB)
		}
		e.eagerFlags(sz, rC, rC, false)
		return
	}
	a.MovImm(rT, rip)
	a.STR(rT, e.off(e.l.RIP))
	a.CBZ(rB, bail) // #DE: zero divisor
	switch sz {
	case 8:
		e.load(rA, cpu.RAX)
		e.load(rT, cpu.RDX)
		if signed {
			ok := a.NewLabel()
			a.SUBSShift(a64.XZR, rT, rA, a64.ASR, 63)
			a.BCond(a64.NE, bail) // a 128-bit dividend
			a.CMNImm(rB, 1)
			a.BCond(a64.NE, ok)
			a.NEGS(rT, rA) // divisor -1: the quotient of the most negative dividend does not fit
			a.BCond(a64.VS, bail)
			a.Bind(ok)
			a.SDIV(rR, rA, rB)
		} else {
			a.CBNZ(rT, bail) // a 128-bit dividend (or a quotient that does not fit)
			a.UDIV(rR, rA, rB)
		}
		a.MSUB(rT, rR, rB, rA)
		e.store(cpu.RAX, rR)
		e.store(cpu.RDX, rT)
	case 1: // AX / operand: AL = quotient, AH = remainder
		e.load(rA, cpu.RAX)
		if signed {
			a.SBFX(rA, rA, 0, 16)
			a.SBFX(rB, rB, 0, 8)
			a.SDIV(rR, rA, rB)
			a.MSUB(rT, rR, rB, rA)
			a.SBFX(rC, rR, 0, 8)
			a.CMP(rC, rR)
			a.BCond(a64.NE, bail)
		} else {
			a.UBFX(rA, rA, 0, 16)
			a.UDIV(rR, rA, rB)
			a.MSUB(rT, rR, rB, rA)
			a.LSR(rC, rR, 8)
			a.CBNZ(rC, bail)
		}
		a.UBFX(rR, rR, 0, 8)
		a.BFI(rR, rT, 8, 8)
		e.setNarrow(cpu.RAX, 2, rR)
	default: // xDX:xAX (at most 64 bits) / operand
		e.getR(rA, cpu.RAX, 0, sz)
		e.getR(rT, cpu.RDX, 0, sz)
		a.ORRShift(rA, rA, rT, a64.LSL, nb)
		if signed {
			if sz == 2 {
				a.SXTW(rA, rA.W())
			}
			a.SBFX(rB, rB, 0, nb)
			a.SDIV(rR, rA, rB) // the most negative dividend / -1 gives itself: it does not fit either
			a.MSUB(rT, rR, rB, rA)
			a.SBFX(rC, rR, 0, nb)
			a.CMP(rC, rR)
			a.BCond(a64.NE, bail)
		} else {
			a.UDIV(rR, rA, rB)
			a.MSUB(rT, rR, rB, rA)
			a.LSR(rC, rR, nb)
			a.CBNZ(rC, bail)
		}
		e.setNarrow(cpu.RAX, sz, rR)
		e.setNarrow(cpu.RDX, sz, rT)
	}
}

var errNoControl = errors.New("jit: not a control op")

// emitOp emits op v (ops[i]); fs and sz are the flag state and record size
// before it. bail is the stop-before exit of an INC/DEC at the block entry
// with a pending record, slow the slow-path exit of a memory op, side the
// taken exit of a (fused) jcc.
func (e *emitter) emitOp(v cpu.OpView, fs flagState, sz uint8, rip uint64, bail, slow, side a64.Label) error {
	a := e.a
	e.fs, e.fsz = fs, sz
	e.rf, e.acc = memRefState{}, pendingAccess{}
	if v.Kind == cpu.KindIncDecM || carryCond(v, fs) { // CF before, before the op's first change
		if err := e.carry(fs, rip, bail); err != nil {
			return err
		}
	}
	if err := e.emitControl(v, fs, sz, side, slow); err != errNoControl {
		return err
	}
	if isSSE2(v.Kind) { // register and memory forms (sse2.go)
		return e.emitSSE2(v, rip, bail, slow)
	}
	if memWidth(v) != 0 {
		return e.emitMem(v, slow)
	}
	if isSSE(v.Kind) {
		return e.emitSSE(v)
	}
	kind, fused := fusedBase(v.Kind)
	if !fused {
		kind = v.Kind
	}
	if op, w32, imm, ok := aluKind(kind); ok {
		ra, rb := rA, rB
		if w32 {
			ra, rb = rA.W(), rB.W()
		}
		e.load(ra, v.RM)
		if imm {
			iv := v.Imm
			if w32 {
				iv &= 0xFFFFFFFF
			}
			a.MovImm(rb, iv)
		} else {
			e.load(rb, v.R)
		}
		e.alu(op, w32, v.RM)
		if fused { // the record stays pending after the branch
			fs, sz = nextFlags(v, fs), flagWidth(v, sz)
			a.BCond(e.cond(fs, sz, v.Sub), side)
		}
		return nil
	}
	switch v.Kind {
	case cpu.KindNop:
	case cpu.KindMovRR64:
		e.load(rA, v.R)
		e.store(v.RM, rA)
	case cpu.KindMovRR32:
		e.load(rA.W(), v.R)
		e.store(v.RM, rA)
	case cpu.KindMovRI64:
		a.MovImm(rA, v.Imm)
		e.store(v.RM, rA)
	case cpu.KindMovRI32:
		a.MovImm(rA, v.Imm&0xFFFFFFFF)
		e.store(v.RM, rA)
	case cpu.KindMovRI: // setR(rm, rmSh, sz, imm)
		a.MovImm(rA, v.Imm&sizeMask(v.Size))
		e.setR(v.RM, v.RMSh, v.Size, rA)
	case cpu.KindIncDecR: // incdecL at every size
		if err := e.carry(fs, rip, bail); err != nil {
			return err
		}
		e.getR(rA, v.RM, v.RMSh, v.Size)
		kind := cpu.LazyInc
		if v.Sub != 0 {
			kind = cpu.LazyDec
			a.SUBImm(rR, rA, 1)
		} else {
			a.ADDImm(rR, rA, 1)
		}
		if v.Size != 8 {
			a.ANDImm(rR, rR, sizeMask(v.Size))
		}
		e.record(kind, v.Size, 0, ptr(rA), nil, ptr(rR), ptr(rCF))
		e.setR(v.RM, v.RMSh, v.Size, rR)
	case cpu.KindMulDivR:
		e.mulDiv(v, rip, bail)
	case cpu.KindLea64, cpu.KindLea32, cpu.KindLea64B:
		a.MovImm(rR, v.Disp)
		if v.Kind == cpu.KindLea64B || v.Base != cpu.NoReg {
			e.load(rA, v.Base)
			a.ADD(rR, rR, rA)
		}
		if v.Kind != cpu.KindLea64B && v.Idx != cpu.NoReg {
			e.load(rB, v.Idx)
			if v.Scale > 3 {
				return fmt.Errorf("jit: lea scale %d", v.Scale)
			}
			a.ADDShift(rR, rR, rB, a64.LSL, uint(v.Scale))
		}
		if v.Kind == cpu.KindLea32 {
			a.MOV(rR.W(), rR.W())
		}
		e.store(v.R, rR)
	case cpu.KindMovzxR8:
		e.load(rA, v.RM)
		a.UBFX(rR, rA, uint(v.RMSh), 8)
		e.store(v.R, rR)
	case cpu.KindMovxR: // movzx/movsx r16/32/64, r/m8 (AH..BH too) or r/m16
		e.load(rA, v.RM)
		lsb, w := uint(0), uint(16)
		if v.Imm == 1 {
			lsb, w = uint(v.RMSh), 8
		}
		if v.Sub != 0 {
			a.SBFX(rR, rA, lsb, w)
		} else {
			a.UBFX(rR, rA, lsb, w)
		}
		e.setNarrow(v.R, v.Size, rR)
	case cpu.KindMovsxdR: // sz 8 sign-extends the low 32 bits; else a plain move of them
		e.load(rA.W(), v.RM)
		if v.Size == 8 {
			a.SXTW(rR, rA.W())
		} else {
			a.MOV(rR, rA)
		}
		e.setNarrow(v.R, v.Size, rR)
	case cpu.KindCwde: // cdqe / cwde / cbw
		e.load(rA, cpu.RAX)
		switch v.Size {
		case 8:
			a.SXTW(rR, rA.W())
		case 4:
			a.SXTH(rR.W(), rA.W())
		default:
			a.SXTB(rR.W(), rA.W())
		}
		e.setNarrow(cpu.RAX, v.Size, rR)
	case cpu.KindCdq: // cqo / cdq / cwd: RDX = the sign of RAX, all bits
		e.load(rA, cpu.RAX)
		a.SBFX(rR, rA, uint(8*v.Size-1), 1)
		e.setNarrow(cpu.RDX, v.Size, rR)
	case cpu.KindNegR: // aluL(5, 0, v): a SUB record with a = 0
		e.getR(rB, v.RM, v.RMSh, v.Size)
		a.MovImm(rA, 0)
		e.aluSz('s', v.Size)
		e.setR(v.RM, v.RMSh, v.Size, rR)
	case cpu.KindAluRR, cpu.KindAluRI, cpu.KindTestRR, cpu.KindTestRI: // aluL / logicL at every size
		if isAdcSbb(v) {
			if err := e.carry(fs, rip, bail); err != nil {
				return err
			}
			e.adcSbb(v)
			break
		}
		op := byte('t')
		if v.Kind == cpu.KindAluRR || v.Kind == cpu.KindAluRI {
			var ok bool
			if op, ok = aluRMOp(v.Sub); !ok {
				return fmt.Errorf("jit: %v sub-op %d", v.Kind, v.Sub)
			}
		}
		e.getR(rA, v.RM, v.RMSh, v.Size)
		e.operandB(v, v.Size)
		e.aluSz(op, v.Size)
		if op != 'c' && op != 't' {
			e.setR(v.RM, v.RMSh, v.Size, rR)
		}
	case cpu.KindNotR: // no flags
		e.load(rA, v.RM)
		switch v.Size {
		case 8:
			a.MVN(rR, rA)
		case 4:
			a.MVN(rR.W(), rA.W())
		case 2:
			a.EORImm(rR, rA, 0xFFFF)
		default:
			a.EORImm(rR, rA, 0xFF<<v.RMSh)
		}
		e.store(v.RM, rR)
	case cpu.KindTest8RR: // a LOGIC record of size 1
		e.load(rA, v.RM)
		e.load(rB, v.R)
		a.UBFX(rA, rA, uint(v.RMSh), 8)
		a.UBFX(rB, rB, uint(v.RSh), 8)
		a.AND(rR, rA, rB)
		e.record(cpu.LazyLogic, 1, 0, nil, nil, ptr(rR), nil)
	case cpu.KindImul2R, cpu.KindImul3R:
		e.imul(v)
	case cpu.KindInc64R, cpu.KindDec64R, cpu.KindInc32R, cpu.KindDec32R:
		w32 := v.Kind == cpu.KindInc32R || v.Kind == cpu.KindDec32R
		dec := v.Kind == cpu.KindDec64R || v.Kind == cpu.KindDec32R
		if err := e.carry(fs, rip, bail); err != nil {
			return err
		}
		ra, rr := rA, rR
		var sz uint8 = 8
		if w32 {
			ra, rr, sz = rA.W(), rR.W(), 4
		}
		e.load(ra, v.RM)
		kind := cpu.LazyInc
		if dec {
			a.SUBImm(rr, ra, 1)
			kind = cpu.LazyDec
		} else {
			a.ADDImm(rr, ra, 1)
		}
		e.record(kind, sz, 0, ptr(rA), nil, ptr(rR), ptr(rCF))
		e.store(v.RM, rR)
	case cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI, cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI:
		var (
			sz      uint8 = 8
			ra, rr        = rA, rR
			shiftOp uint8
		)
		if v.Kind == cpu.KindShl32RI || v.Kind == cpu.KindShr32RI || v.Kind == cpu.KindSar32RI {
			sz, ra, rr = 4, rA.W(), rR.W()
		}
		e.load(ra, v.RM)
		n := uint(v.Imm)
		switch v.Kind {
		case cpu.KindShl64RI, cpu.KindShl32RI:
			a.LSL(rr, ra, n)
			shiftOp = 4
		case cpu.KindShr64RI, cpu.KindShr32RI:
			a.LSR(rr, ra, n)
			shiftOp = 5
		default:
			a.ASR(rr, ra, n)
			shiftOp = 7
		}
		a.MovImm(rB, v.Imm)
		e.record(cpu.LazyShift, sz, shiftOp, ptr(rA), ptr(rB), ptr(rR), nil)
		e.store(v.RM, rR)
	case cpu.KindShiftR, cpu.KindShiftRCL:
		if v.Sub < 4 {
			e.rotate(v, fs)
		} else {
			e.shift(v)
		}
	case cpu.KindBtRR, cpu.KindBtRI:
		e.bt(v, fs)
	case cpu.KindBitScanR:
		e.bitScan(v, fs)
	default:
		return fmt.Errorf("jit: no translation for %v", v.Kind)
	}
	return nil
}

// translation is the native code of one block and the meaning of its exits.
// Its fields other than in and the links' linked are fixed once the space
// has registered it (space.lookup).
type translation struct {
	sp    *space      // the address space whose arena holds it; nil for Executor.decline and Executor.gone
	epoch uint64      // sp.epoch it was made in (a flush makes it stale)
	b     *cpu.Block  // the block it translates
	entry uintptr     // Call entry; 0: the handle of a declined block (Executor.decline)
	chain uintptr     // chained entry (budget check): the Link target and the Aux of the budget exit
	base  uintptr     // the arena slot
	size  int         // bytes
	exits []exitRec   // every exit (stubs, slow-path exits, the budget exit), sorted by off; pointer-free
	links []stubLink  // the linkable stubs (exitRec.link indexes it)
	in    []*stubLink // linked stubs (of any translation of sp, this one included) that branch to chain
}

// exitRec is one exit of a translation: native code exits with Reason =
// native() and Aux = the translation's base + off. It is packed and
// pointer-free (12 bytes): a translation has one per stub, per memory op and
// for its budget exit, and a space keeps them all (space.exitAt finds the
// record of an Aux).
type exitRec struct {
	off     uint32     // the exit's address - translation.base
	op      uint16     // cpu.BlockExit.Op
	retired uint16     // cpu.BlockExit.Retired
	link    uint16     // index into translation.links; noLink: not a linkable stub
	kind    cpu.OpKind // ExitUntranslated: the kind of the op not translated
	bits    uint8      // exitNative: ExitReasonStub, ExitReasonSlow or ExitReasonBudget; exitReason: the cpu.ExitReason; exitSide; exitInd
}

const (
	noLink = ^uint16(0)

	exitNative      = 3      // bits 0-1: the native exit reason
	exitReasonShift = 2      // bits 2-4: the cpu.ExitReason
	exitReasonMask  = 7      //
	exitSide        = 1 << 5 // a taken jcc
	exitInd         = 1 << 6 // the final stub of a block ending in ret / indirect jmp / call (RIP from a register; it probes the indirect lookup first)
)

// the packed fields hold every value
var (
	_ [exitReasonMask - cpu.ExitBudget]struct{}
	_ [exitNative - max(ExitReasonStub, ExitReasonSlow, ExitReasonBudget)]struct{}
	// the fields of exitRec.bits are disjoint (their sum is their union) and fit the byte
	_ [(exitNative | exitReasonMask<<exitReasonShift | exitSide | exitInd) - (exitNative + exitReasonMask<<exitReasonShift + exitSide + exitInd)]struct{}
	_ [1<<8 - 1 - (exitNative | exitReasonMask<<exitReasonShift | exitSide | exitInd)]struct{}
)

func (r *exitRec) native() uint32 { return uint32(r.bits & exitNative) }
func (r *exitRec) reason() cpu.ExitReason {
	return cpu.ExitReason(r.bits >> exitReasonShift & exitReasonMask)
}
func (r *exitRec) side() bool { return r.bits&exitSide != 0 }
func (r *exitRec) ind() bool  { return r.bits&exitInd != 0 }

// exit is the cpu.BlockExit of r for a call that entered r's own block.
func (r *exitRec) exit() cpu.BlockExit {
	return cpu.BlockExit{Reason: r.reason(), Op: int(r.op), Retired: int(r.retired)}
}

// packExit packs the exit e at offset off of its translation.
func packExit(off uintptr, native uint32, e cpu.BlockExit) (exitRec, error) {
	if off > 1<<32-1 || e.Op < 0 || e.Op > 1<<16-1 || e.Retired < 0 || e.Retired > 1<<16-1 || e.Reason > exitReasonMask || native > exitNative {
		return exitRec{}, fmt.Errorf("jit: exit %+v (native reason %d) at offset %#x does not fit an exit record", e, native, off)
	}
	return exitRec{off: uint32(off), op: uint16(e.Op), retired: uint16(e.Retired), link: noLink,
		bits: uint8(native) | uint8(e.Reason)<<exitReasonShift}, nil
}

// stubLink is a stub whose RIP is the constant target: the executor may link
// it to the translation of the block at target (space.link).
type stubLink struct {
	t      *translation // the stub's translation
	linked *translation // the stub branches to linked.chain (nil: unlinked)
	target uint64       // the guest RIP the stub leaves with
	off    uint32       // the stub's address - t.base
}

func (l *stubLink) addr() uintptr { return l.t.base + uintptr(l.off) }

// isIndirect reports whether k is a block-ending transfer whose target is
// known only at run time (ret, ret n, jmp r/m, call r/m).
func isIndirect(k cpu.OpKind) bool {
	switch k {
	case cpu.KindRet, cpu.KindRetN, cpu.KindJmpIndR, cpu.KindJmpIndM, cpu.KindCallIndR, cpu.KindCallIndM:
		return true
	}
	return false
}

// isJcc reports whether k is a conditional branch (a side exit when taken).
func isJcc(k cpu.OpKind) bool {
	_, fused := fusedBase(k)
	return fused || k == cpu.KindJcc
}

// translator is the scratch state of translate: everything a translation
// needs and nothing outlives (the assembler with its buffer, labels and
// fixups, the plan's ops, the per-op and per-exit slices, the emitter), kept
// between translations so that a translation allocates only its record.
//
// Ownership: a translator belongs to one address space (space.tr; a Probe
// has its own) and is used only by the goroutine that may modify that space
// (the quiescence invariant, space.go): one translation at a time, never
// re-entered. An Executor shared by several goroutines has one translator
// per space, so nothing is shared between them. Nothing retained after
// translate aliases it: the code is copied into the arena (Arena.Write) and
// the translation's exits are copied into a slice of their own.
type translator struct {
	asmScratch
	ops        []cpu.OpView // the plan's ops (planBlock)
	exits      []cpu.BlockExit
	bailStub   []int
	sideStub   []int
	specs      []StubSpec
	sideLabels []a64.Label
	slowOff    []int
	slowLabels []a64.Label
	slow       []bool // the op has a slow-path exit (a memory op)
	links      []stubLink
	recMode    []recMode // dead record stores (deadRecords)
	recPend    []int
	recEff     []uint8
	recs       []defRec
	ancPlan    []anchorPlan // probe reuse (planReuse)
	e          emitter

	// the translation in progress (body, tail)
	l          ExitLayout
	lay        *cpu.CPULayout
	b          *cpu.Block
	p          plan
	broken     Broken
	count      bool
	insns      uint32
	probe      bool
	stubLabels []a64.Label
	bodyErr    error
}

// plan plans b in tr's memory (valid until the next plan).
func (tr *translator) plan(b *cpu.Block) plan {
	p := planBlock(b, tr.ops)
	tr.ops = p.ops
	return p
}

func (tr *translator) setErr(err error) {
	if err != nil && tr.bodyErr == nil {
		tr.bodyErr = err
	}
}

// slowExit is the slow-path exit of memory op i.
func (tr *translator) slowExit(i int) cpu.BlockExit {
	return cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: i, Retired: int(cntBefore(tr.p.ops[i]))}
}

// translate assembles the prefix p of b into ar. p.n must be >= 1. count
// selects the fast-path access counters (cpu.JITExit.Loads/Stores). On an
// error nothing of the block is left in the arena (an error found after the
// code was written frees its slot again) and the scratch state keeps neither
// the block nor the translation alive.
func (tr *translator) translate(ar *Arena, l ExitLayout, lay *cpu.CPULayout, b *cpu.Block, p plan, broken Broken, count bool) (*translation, error) {
	last := p.ops[p.n-1]
	insns := uint32(last.Cnt)
	final := cpu.BlockExit{Reason: cpu.ExitLeft, Op: p.n - 1, Retired: int(last.Cnt)}
	if p.n < len(p.ops) {
		final = cpu.BlockExit{Reason: p.stop, Op: p.n, Retired: int(cntBefore(p.ops[p.n]))}
	}
	exits := append(tr.exits[:0], final)
	// a block ending in ret / indirect jmp / call probes the indirect lookup
	// table before its final stub; that exit retires the whole block, so a
	// hit owes no refund (EmitHead's budget rule)
	probe := isIndirect(last.Kind) && final.Reason == cpu.ExitLeft && final.Retired == int(insns)
	// an INC/DEC where the record is not known statically (before any
	// flag-setting op, after a shift by CL) may need a bail-out stop
	tr.bailStub = resized(tr.bailStub, p.n)
	bailStub := tr.bailStub
	fs := flagsUnknown
	for i := range p.n {
		bailStub[i] = -1
		if mayBail(p.ops[i], fs) {
			bailStub[i] = len(exits)
			exits = append(exits, cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: i, Retired: int(cntBefore(p.ops[i]))})
		}
		fs = nextFlags(p.ops[i], fs)
	}
	// one stub per jcc (fused or not): the taken side exit, left after it
	tr.sideStub = resized(tr.sideStub, p.n)
	sideStub := tr.sideStub
	for i := range p.n {
		sideStub[i] = -1
		if isJcc(p.ops[i].Kind) {
			sideStub[i] = len(exits)
			exits = append(exits, cpu.BlockExit{Reason: cpu.ExitLeft, Op: i, Retired: int(p.ops[i].Cnt)})
		}
	}
	tr.exits = exits
	tr.specs = resized(tr.specs, len(exits))
	specs := tr.specs
	for i, x := range exits {
		specs[i] = StubSpec{Op: uint32(x.Op), Retired: uint32(x.Retired)}
	}
	tr.sideLabels = resized(tr.sideLabels, p.n)
	tr.slowOff = resized(tr.slowOff, p.n)
	// one out-of-line slow-path exit per memory op (emitted after the
	// budget exit): RIP of the stop, refund, ExitReasonSlow with Aux = its own address
	tr.slow = resized(tr.slow, p.n)
	tr.slowLabels = resized(tr.slowLabels, p.n)
	tr.l, tr.lay, tr.b, tr.p, tr.broken, tr.count = l, lay, b, p, broken, count
	tr.insns, tr.probe, tr.stubLabels, tr.bodyErr = insns, probe, nil, nil
	blk, err := tr.assemble(ar, l, insns, specs, tr)
	bodyErr := tr.bodyErr
	tr.b, tr.bodyErr = nil, nil // the scratch state keeps no block alive
	if bodyErr != nil {
		return nil, bodyErr
	}
	if err != nil {
		return nil, err
	}
	slow, slowOff := tr.slow, tr.slowOff
	nslow := 0
	for i := range p.n {
		if slow[i] {
			nslow++
		}
	}
	t := &translation{b: b, entry: blk.Entry, chain: blk.Chain, base: blk.Base, size: blk.Size,
		exits: make([]exitRec, 0, len(blk.Stubs)+nslow+1)}
	links := tr.links[:0]
	// fail gives the slot back: the translation is not returned, so nobody
	// else could ever free it (nothing can have entered or linked the code)
	fail := func(err error) (*translation, error) {
		clear(links[:cap(links)]) // stubLink.t
		if ferr := ar.Free(blk.Base, blk.Size); ferr != nil {
			err = errors.Join(err, fmt.Errorf("jit: free the slot of the failed translation: %w", ferr))
		}
		return nil, err
	}
	if broken == BrokenTranslate {
		return fail(fmt.Errorf("block %#x: %w", b.IP(), errBrokenTranslate))
	}
	for i, s := range blk.Stubs {
		x := exits[i]
		r, err := packExit(s.Addr-blk.Base, ExitReasonStub, x)
		if err != nil {
			return fail(err)
		}
		side := x.Reason == cpu.ExitLeft && x.Op < p.n && sideStub[x.Op] == i
		link, target := false, uint64(0)
		switch {
		case x.Reason == cpu.ExitUntranslated:
			r.kind = p.ops[x.Op].Kind
		case side: // taken jcc: RIP = its target (Tail)
			r.bits |= exitSide
			link, target = true, p.ops[x.Op].Disp
		case i == 0 && x.Reason == cpu.ExitLeft: // the block end
			switch {
			case !endsBlock(last.Kind): // falls through: RIP = last.Next (Body)
				link, target = true, last.Next
			case last.Kind == cpu.KindJmp || last.Kind == cpu.KindCall: // RIP = Disp (emitControl)
				link, target = true, last.Disp
			case probe: // ret, indirect jmp/call: RIP from a register, never linked
				r.bits |= exitInd
			}
		}
		if link {
			if len(links) >= int(noLink) {
				return fail(fmt.Errorf("jit: block %#x: too many linkable stubs", b.IP()))
			}
			r.link = uint16(len(links))
			links = append(links, stubLink{t: t, target: target, off: r.off})
		}
		t.exits = append(t.exits, r)
	}
	tr.links = links
	if len(links) != 0 {
		t.links = slices.Clone(links)
		clear(links) // the scratch state keeps no translation alive
	}
	for i := range p.n {
		if slow[i] {
			r, err := packExit(uintptr(slowOff[i]), ExitReasonSlow, tr.slowExit(i))
			if err != nil {
				return fail(err)
			}
			t.exits = append(t.exits, r)
		}
	}
	r, err := packExit(blk.Chain-blk.Base, ExitReasonBudget, cpu.BlockExit{Reason: cpu.ExitBudget})
	if err != nil {
		return fail(err)
	}
	t.exits = append(t.exits, r)
	slices.SortFunc(t.exits, func(a, b exitRec) int { return cmp.Compare(a.off, b.off) })
	for i := 1; i < len(t.exits); i++ {
		if t.exits[i].off == t.exits[i-1].off {
			return fail(fmt.Errorf("jit: block %#x: two exits at offset %#x", b.IP(), t.exits[i].off))
		}
	}
	return t, nil
}

// body implements blockBody: the ops of the plan (BlockSpec.Body).
func (tr *translator) body(a *a64.Asm, stubs []a64.Label) {
	p, b, lay := &tr.p, tr.b, tr.lay
	last := p.ops[p.n-1]
	tr.deadRecords()
	tr.planReuse()
	tr.e = emitter{a: a, l: lay, pin: pinsOf(tr.l, lay), broken: tr.broken, count: tr.count, tails: tr.e.tails[:0], ways: tr.e.ways[:0], fpTails: tr.e.fpTails[:0],
		recMode: tr.recMode, recs: tr.recs, plan: tr.ancPlan, ancOp: -1, reuses: tr.e.reuses[:0], fixes: tr.e.fixes[:0]}
	e := &tr.e
	tr.stubLabels = stubs
	fs := flagsUnknown
	var sz uint8
	for i := range p.n {
		v := p.ops[i]
		var bail a64.Label
		if tr.bailStub[i] >= 0 {
			bail = stubs[tr.bailStub[i]]
		}
		if memWidth(v) != 0 {
			tr.slowLabels[i] = a.NewLabel()
			tr.slow[i] = true
		}
		if tr.sideStub[i] >= 0 {
			tr.sideLabels[i] = a.NewLabel()
		}
		e.cur = i
		an := e.anc // an anchor stays across a constant add to its base (reuse.go)
		var delta int64
		if an.on {
			delta, an.on = constAdjust(v, an.base)
		}
		tr.setErr(e.emitOp(v, fs, sz, p.resumeRIP(b, i), bail, tr.slowLabels[i], tr.sideLabels[i]))
		tr.setErr(e.err)
		if an.on {
			an.bias -= delta
			e.anc = an
		}
		if tr.recMode[i] != recInline && !tr.recs[i].set {
			tr.setErr(fmt.Errorf("jit: block %#x op %d (%v): deferred record not emitted", b.IP(), i, v.Kind))
		}
		fs, sz = nextFlags(v, fs), flagWidth(v, sz)
	}
	if !endsBlock(last.Kind) { // a transfer has set RIP to its target
		a.MovImm(rT, last.Next)
		a.STR(rT, e.off(lay.RIP))
	}
	if tr.probe { // every effect of the transfer is done: RIP = target = indProbeTarget
		emitIndProbe(a, lay.ExitIndTable, indProbeTarget)
	}
	// falls into stubs[0]
}

// tail implements blockBody: the out-of-line code (BlockSpec.Tail).
func (tr *translator) tail(a *a64.Asm) {
	p, b, lay, l, insns := &tr.p, tr.b, tr.lay, tr.l, tr.insns
	e := &tr.e
	e.anc, e.rf, e.acc = anchor{}, memRefState{}, pendingAccess{} // out-of-line code reuses nothing
	for i := 0; i < len(e.tails); i++ {                           // shared variants of memory ops (sharedVariant)
		tr.setErr(e.emitTail(e.tails[i]))
	}
	for _, t := range e.reuses { // full paths of reused accesses (reuse.go)
		e.emitReuse(t)
	}
	for _, f := range e.fixes {
		e.emitFix(f)
	}
	for _, t := range e.ways { // second-way probes of the lookups (lookup), calls of the paged probe
		e.emitWay(t)
	}
	for i := range e.fpTails {
		e.emitFPTail(&e.fpTails[i])
	}
	for i := range p.n { // taken jcc: RIP = target, then its stub
		if tr.sideStub[i] < 0 {
			continue
		}
		a.Bind(tr.sideLabels[i])
		if m := tr.recMode[i]; m == recSide || m == recHold { // the jcc's own record, not stored inline
			e.flushRec(&tr.recs[i])
		}
		a.MovImm(rT, p.ops[i].Disp)
		a.STR(rT, a64.Off(StateReg, int64(lay.RIP)))
		a.B(tr.stubLabels[tr.sideStub[i]])
	}
	for i := range p.n {
		if !tr.slow[i] {
			continue
		}
		x := tr.slowExit(i)
		a.Bind(tr.slowLabels[i])
		tr.slowOff[i] = a.Offset()
		if j := tr.recPend[i]; j >= 0 { // the record pending before op i is in the hold registers
			e.flushRec(&tr.recs[j])
		}
		a.MovImm(rT, p.resumeRIP(b, i))
		a.STR(rT, a64.Off(StateReg, int64(lay.RIP)))
		tr.setErr(EmitRefund(a, l, insns-uint32(x.Retired)))
		a.ADR(ScratchReg, tr.slowLabels[i]) // after the refund, which clobbers ScratchReg
		tr.setErr(emitExitReg(a, l, ExitReasonSlow, uint32(i), uint32(x.Retired), ScratchReg, tr.wb))
	}
}
