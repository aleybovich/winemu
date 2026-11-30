package jit

// Dead lazy-flag record stores (J3b, docs/jit.md "Dead record stores").
//
// A flag-setting op writes its lazy-flag record into the CPU (emitter.record:
// 5 to 8 instructions, 3 to 6 of them stores). Most records are never read:
// a later op of the same block overwrites them. deadRecords finds, per
// block, the records that an op of the block overwrites before anything in
// native code reads them, and record then keeps such a record out of the hot
// path. The CPU still holds it whenever Go runs: every exit between the
// producer and the overwriting op stores it first, in its out-of-line code.
//
// The span of a producer i is the ops after it up to and including the first
// op j that overwrites the record unconditionally without reading it
// (flagWrite); every op between them neither reads nor writes flags and has
// no way out but a memory slow path (flagNone). Any other op (a reader of
// the record through carry, loadRecord or materialise, a shift by CL or by
// 0, DIV, an SSE op, a block-ending transfer, ...) ends the search: the
// record is stored inline as before. A block's last record is always stored
// inline (it is live after the block: chained transfers and the final exit
// read it from memory).
//
// The ways out of the block inside a span, and what they do:
//
//   - the slow-path exit of a memory op k, i < k <= j (a stop before k, so
//     also before j's own record): flushRec of i's record in k's out-of-line
//     exit (translator.tail), from the hold registers;
//   - the taken exit of i itself when i is a fused cmp/test+jcc (after i's
//     record): flushRec in the jcc's out-of-line code, before its stub — so
//     also before a linked stub's branch into another block;
//   - nothing else: flagNone ops have no bail-out stub and no side exit, the
//     budget exit is taken at the head only, the final stub and the indirect
//     probe come after the block's last op, which is outside every span.
//
// Modes (per producer, recMode):
//
//	recInline  as before
//	recElide   no exit in the span: nothing is emitted for the record
//	recSide    the only exit is the producer's own taken jcc: nothing inline;
//	           the side code stores the record from the registers record was
//	           given (rA, rB, rR: cond leaves them, 32/64-bit forms only)
//	recHold    memory slow paths in the span: the fields are moved into the
//	           hold registers (one MOV each), which no other generated code
//	           uses inside a block body, and the exits store them
//
// Hold registers: X7 (a), X17 (b, or cf of INC/DEC), X5 (r). X7 is unused
// otherwise; X17 is the indirect probe's, emitted after the last op; X5 is
// rBug, used only by a Broken executor, for which nothing is deferred.
//
// The fields a deferred record leaves unwritten in the CPU are those of
// records nothing reads; a flushed or inline record writes every field of
// its kind (cpu.JITLayout: "fields not listed for a kind are never read").

import (
	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const (
	rHoldA, rHoldB, rHoldR = a64.X7, a64.X17, a64.X5
)

// recMode is how a producer's record reaches the CPU.
type recMode uint8

const (
	recInline recMode = iota
	recElide
	recSide
	recHold
)

// defRec is the record of a deferred producer, as its record call gave it:
// what flushRec stores.
type defRec struct {
	set               bool // record was emitted for the op
	kind, sz, shiftOp uint8
	has               uint8 // fields written: bit 0 a, 1 b, 2 r, 3 cf
	a, b, r, cf       a64.Reg
}

// flagEffect classifies an op for deadRecords.
type flagEffect uint8

const (
	flagBarrier flagEffect = iota // may read the record or flags, may leave other than by a slow path, or is not known
	flagNone                      // neither reads nor writes flags; its only exit is a memory slow path
	flagWrite                     // overwrites the pending record or every arithmetic flag, unconditionally, reading neither
)

// flagEffectOf classifies v, with flag state fs before it; producer reports
// whether a flagWrite op writes its flags through exactly one unconditional
// emitter.record call (the others set them eagerly).
func flagEffectOf(v cpu.OpView, fs flagState) (eff flagEffect, producer bool) {
	if v.Ext || materialises(v, fs) || mayBail(v, fs) || readsCF(v) || carryCond(v, fs) {
		return flagBarrier, false
	}
	kind := v.Kind
	if k, fused := fusedBase(kind); fused {
		kind = k
	}
	if _, _, _, ok := aluKind(kind); ok {
		return flagWrite, true
	}
	switch v.Kind {
	case cpu.KindNop, cpu.KindMovRR64, cpu.KindMovRR32, cpu.KindMovRI64, cpu.KindMovRI32, cpu.KindMovRI,
		cpu.KindLea64, cpu.KindLea32, cpu.KindLea64B, cpu.KindMovzxR8, cpu.KindMovxR, cpu.KindMovsxdR,
		cpu.KindCwde, cpu.KindCdq, cpu.KindNotR,
		cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovRM32, cpu.KindMovRM32B,
		cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovzxM16,
		cpu.KindMovMR64, cpu.KindMovMR64B, cpu.KindMovMR32, cpu.KindMovMR32B,
		cpu.KindMovMI64, cpu.KindMovMI32, cpu.KindMovMI, cpu.KindMovRM, cpu.KindMovMR8, cpu.KindMovMR16,
		cpu.KindMovxM, cpu.KindMovsxdM, cpu.KindPop, cpu.KindPush, cpu.KindPushI:
		return flagNone, false
	case cpu.KindAluRM64, cpu.KindAluRM32, cpu.KindAluMR64B, cpu.KindAluMR32B, cpu.KindAluMR, cpu.KindAluMI,
		cpu.KindAluRR, cpu.KindAluRI: // ADC/SBB: readsCF above
		return flagWrite, true
	case cpu.KindTestRR, cpu.KindTestRI, cpu.KindTestMR, cpu.KindTestMI, cpu.KindNegR, cpu.KindTest8RR,
		cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI, cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI:
		return flagWrite, true
	case cpu.KindShiftR: // rotates materialise (above); a zero count writes nothing
		if v.Sub >= 4 && shiftCount(v) != 0 {
			return flagWrite, true
		}
	case cpu.KindImul2R, cpu.KindImul3R, cpu.KindImul2M: // eagerFlags
		return flagWrite, false
	case cpu.KindMulDivR: // MUL/IMUL: eagerFlags; DIV/IDIV: mayBail above
		if v.Sub < 6 {
			return flagWrite, false
		}
	}
	return flagBarrier, false
}

// deadRecords fills tr.recMode (per op of the plan) and tr.recPend (per op:
// the producer whose held record the op's slow-path exit must store, or -1).
func (tr *translator) deadRecords() {
	p := &tr.p
	tr.recMode = resized(tr.recMode, p.n)
	tr.recPend = resized(tr.recPend, p.n)
	tr.recs = resized(tr.recs, p.n)
	tr.recEff = resized(tr.recEff, p.n)
	mode, pend, eff := tr.recMode, tr.recPend, tr.recEff
	fs := flagsUnknown
	for i := range p.n {
		pend[i] = -1
		e, prod := flagEffectOf(p.ops[i], fs)
		eff[i] = uint8(e)
		if prod {
			eff[i] |= 0x80
		}
		fs = nextFlags(p.ops[i], fs)
	}
	if tr.broken != BrokenNone { // the deliberate bugs keep the plain code (rBug)
		return
	}
	// backwards: dead = an op overwrites the record pending after op i
	// before any barrier; exits = a memory slow path lies on the way
	dead, exits := false, false
	for i := p.n - 1; i >= 0; i-- {
		v := p.ops[i]
		mem := memWidth(v) != 0
		switch flagEffect(eff[i] & 0x7f) {
		case flagWrite:
			if eff[i]&0x80 != 0 && dead {
				switch {
				case exits:
					mode[i] = recHold
				case isJcc(v.Kind):
					mode[i] = recSide
				default:
					mode[i] = recElide
				}
			}
			dead, exits = true, mem
		case flagNone:
			exits = exits || mem
		default:
			dead, exits = false, false
		}
	}
	cur := -1
	for i := range p.n {
		if cur >= 0 && memWidth(p.ops[i]) != 0 {
			pend[i] = cur
		}
		if flagEffect(eff[i]&0x7f) != flagNone {
			cur = -1
		}
		if mode[i] == recHold {
			cur = i
		}
	}
}

// deferRecord handles the record call of the current op when its record is
// deferred (recMode): it notes the record for flushRec and, for recHold,
// moves the fields into the hold registers. It reports whether it did
// (false: the record is stored inline).
func (e *emitter) deferRecord(kind, sz, shiftOp uint8, a, b, r, cf *a64.Reg) bool {
	if e.cur >= len(e.recMode) || e.recMode[e.cur] == recInline {
		return false
	}
	d := defRec{set: true, kind: kind, sz: sz, shiftOp: shiftOp}
	hold := e.recMode[e.cur] == recHold
	put := func(p *a64.Reg, bit uint8, h a64.Reg) a64.Reg {
		if p == nil {
			return a64.XZR
		}
		d.has |= bit
		if !hold {
			return p.X()
		}
		e.a.MOV(h, p.X())
		return h
	}
	d.a = put(a, 1, rHoldA)
	d.b = put(b, 2, rHoldB)
	d.r = put(r, 4, rHoldR)
	d.cf = put(cf, 8, rHoldB)
	e.recs[e.cur] = d
	return true
}

// flushRec stores the deferred record d into the CPU, exactly as the record
// call it stands for would have (out-of-line exit code only). It clobbers rT.
func (e *emitter) flushRec(d *defRec) {
	var a, b, r, cf *a64.Reg
	if d.has&1 != 0 {
		a = &d.a
	}
	if d.has&2 != 0 {
		b = &d.b
	}
	if d.has&4 != 0 {
		r = &d.r
	}
	if d.has&8 != 0 {
		cf = &d.cf
	}
	e.storeRecord(d.kind, d.sz, d.shiftOp, a, b, r, cf)
}
