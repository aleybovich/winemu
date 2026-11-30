package jit

// Integer forms of J2e6: native materialisation of the pending lazy-flag
// record (materialise: cpu.flags), and the forms it enables — setcc / cmov /
// jcc of every condition on any record (materialise, then the condition on
// Flags as cpu.cond), bt/bts/btr/btc r, r/imm (bt), bsf/bsr/tzcnt/lzcnt/
// popcnt r, r (bitScan), rol/ror/rcl/rcr r by an immediate or CL (rotate),
// imul r, m (emitMemAt).

import (
	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const arithFlags = cpu.FlagCF | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF

// materialises reports whether op v, with flag state fs before it, leaves
// the flags materialised (record kind LazyNone, Flags complete: flagsNone
// after it): a condition reader whose condition has no native form on the
// record (the B / AE of setcc and cmov still go through carry), and the
// forms whose handlers start with c.flags() — bit tests, bit scans, rotates
// (cpu.shiftL materialises whatever the count is).
func materialises(v cpu.OpView, fs flagState) bool {
	switch v.Kind {
	case cpu.KindJcc:
		return !condNative(fs, v.Sub)
	case cpu.KindSetccR, cpu.KindCmovR, cpu.KindCmovM:
		return !condNative(fs, v.Sub) && !condCarry(v.Sub)
	case cpu.KindBtRR, cpu.KindBtRI, cpu.KindBitScanR:
		return true
	case cpu.KindShiftR, cpu.KindShiftRCL:
		return v.Sub < 4
	}
	return false
}

// materialise emits cpu.flags(): the six arithmetic flags of the pending
// record replace those of Flags (the other bits kept) and the record kind
// becomes LazyNone. fs is the state before: flagsNone emits nothing; a kind
// known statically emits that kind's computation; flagsUnknown dispatches on
// the kind read at run time (LazyNone: nothing; a kind that does not exist:
// only the kind is cleared, as flags() does). The record size is read at run
// time in every case.
//
// With k = 64 - 8*sz (rT = -8*sz: the variable shifts take their count mod
// 64, so a shift by rT is a shift by k, 0 for sz 8) each kind leaves
//
//	rA  the result at the top of the register (r << k): ZF = (rA == 0), SF = bit 63
//	rB  the result (its low byte gives PF; bits above sz are not read)
//	rR  a value whose bit 4 is AF
//	rCF CF, rC OF (0 or 1; INC/DEC: rCF = the record's cf as it is)
//
// computed as the reference helpers do from the same fields:
//
//	ADD   add(a, b): ADDS of a << k and b << k: CF = C, OF = V; AF from a^b^r
//	SUB   sub(a, b): SUBS likewise: CF = !C, OF = V
//	INC   add(a, 1), then CF = lf.cf;  DEC  sub(a, 1), then CF = lf.cf
//	LOGIC logic(r): CF = OF = AF = 0
//	SHIFT shift(op, a, b = n, sz), AF = 0:
//	      SHL/SAL r = a << n; CF = bit 8sz-n of a (bit 63 of (a << k) << (n-1));
//	              OF = sign of r ^ CF
//	      SHR     r = a >> n; CF = bit n-1 of a; OF = sign of a
//	      SAR     r = signExt(a) >> n; CF = bit n-1 of signExt(a); OF = 0
//
// It clobbers rA, rB, rR, rCF, rT and rC only (X0..X4, X12): not the
// registers of a memory lookup nor rV, so cmov r, m materialises after its
// load (a slow-path exit of the op leaves the record pending).
func (e *emitter) materialise(fs flagState) {
	if fs == flagsNone {
		return
	}
	a := e.a
	done, clear, fin := a.NewLabel(), a.NewLabel(), a.NewLabel()
	if fs == flagsUnknown {
		a.LDRB(rC.W(), e.off(e.l.LFKind))
		a.CBZ(rC.W(), done)
	}
	a.LDRB(rT.W(), e.off(e.l.LFSz))
	a.LSL(rT, rT, 3)
	a.NEG(rT, rT)
	switch fs {
	case flagsUnknown:
		logic, hi, sub, dec, shift := a.NewLabel(), a.NewLabel(), a.NewLabel(), a.NewLabel(), a.NewLabel()
		a.CMPImm(rC.W(), uint64(cpu.LazyLogic))
		a.BCond(a64.EQ, logic)
		a.BCond(a64.HI, hi)
		a.CMPImm(rC.W(), uint64(cpu.LazyAdd))
		a.BCond(a64.NE, sub)
		e.matArith(cpu.LazyAdd)
		a.B(fin)
		a.Bind(sub)
		e.matArith(cpu.LazySub)
		a.B(fin)
		a.Bind(hi)
		a.CMPImm(rC.W(), uint64(cpu.LazyDec))
		a.BCond(a64.EQ, dec)
		a.BCond(a64.HI, shift)
		e.matArith(cpu.LazyInc)
		a.B(fin)
		a.Bind(dec)
		e.matArith(cpu.LazyDec)
		a.B(fin)
		a.Bind(shift)
		a.CMPImm(rC.W(), uint64(cpu.LazyShift))
		a.BCond(a64.NE, clear) // no such kind: flags() changes only the kind
		e.matShift()
		a.B(fin)
		a.Bind(logic)
		e.matLogic()
	case flagsAdd:
		e.matArith(cpu.LazyAdd)
	case flagsSub:
		e.matArith(cpu.LazySub)
	case flagsInc:
		e.matArith(cpu.LazyInc)
	case flagsDec:
		e.matArith(cpu.LazyDec)
	case flagsLogic:
		e.matLogic()
	default:
		e.matShift()
	}
	a.Bind(fin)
	a.ANDImm(rR, rR, cpu.FlagAF)
	a.ORR(rR, rR, rCF)
	a.ORRShift(rR, rR, rC, a64.LSL, 11)
	a.EORShift(rT, rB, rB, a64.LSR, 4) // PF: even parity of the low byte
	a.EORShift(rT, rT, rT, a64.LSR, 2)
	a.EORShift(rT, rT, rT, a64.LSR, 1)
	a.MVN(rT, rT)
	a.ANDImm(rT, rT, 1)
	a.ORRShift(rR, rR, rT, a64.LSL, 2)
	a.CMPImm(rA, 0)
	a.CSET(rT, a64.EQ)
	a.ORRShift(rR, rR, rT, a64.LSL, 6)
	a.LSR(rT, rA, 63)
	a.ORRShift(rR, rR, rT, a64.LSL, 7)
	a.LDR(rT, e.off(e.l.Flags))
	a.MovImm(rB, arithFlags)
	a.BIC(rT, rT, rB)
	a.ORR(rT, rT, rR)
	a.STR(rT, e.off(e.l.Flags))
	a.Bind(clear)
	a.STRB(a64.WZR, e.off(e.l.LFKind))
	a.Bind(done)
}

// matArith is materialise's ADD, SUB, INC or DEC record (rT = -8*sz).
func (e *emitter) matArith(kind uint8) {
	a := e.a
	incdec := kind == cpu.LazyInc || kind == cpu.LazyDec
	a.LDR(rA, e.off(e.l.LFA))
	if incdec {
		a.MovImm(rB, 1)
	} else {
		a.LDR(rB, e.off(e.l.LFB))
	}
	a.EOR(rR, rA, rB)
	a.LSLV(rA, rA, rT)
	a.LSLV(rB, rB, rT)
	if kind == cpu.LazyAdd || kind == cpu.LazyInc {
		a.ADDS(rA, rA, rB)
		a.CSET(rCF, a64.HS)
	} else {
		a.SUBS(rA, rA, rB)
		a.CSET(rCF, a64.LO)
	}
	a.CSET(rC, a64.VS)
	if incdec {
		a.LDR(rCF, e.off(e.l.LFCF))
	}
	a.LSRV(rB, rA, rT)
	a.EOR(rR, rR, rB)
}

// matLogic is materialise's LOGIC record.
func (e *emitter) matLogic() {
	a := e.a
	a.LDR(rB, e.off(e.l.LFR))
	a.LSLV(rA, rB, rT)
	a.MovImm(rR, 0)
	a.MovImm(rCF, 0)
	a.MovImm(rC, 0)
}

// matShift is materialise's SHIFT record (op 5 SHR, 7 SAR, else SHL as
// shiftCarry; the count is 1..63).
func (e *emitter) matShift() {
	a := e.a
	shr, sar, fin := a.NewLabel(), a.NewLabel(), a.NewLabel()
	a.LDR(rA, e.off(e.l.LFA))
	a.LDR(rB, e.off(e.l.LFB))
	a.LDRB(rR.W(), e.off(e.l.LFOp))
	a.SUBImm(rCF, rB, 1)
	a.CMPImm(rR.W(), 5)
	a.BCond(a64.EQ, shr)
	a.CMPImm(rR.W(), 7)
	a.BCond(a64.EQ, sar)
	a.LSLV(rA, rA, rT) // SHL / SAL
	a.LSLV(rCF, rA, rCF)
	a.LSR(rCF, rCF, 63)
	a.LSLV(rA, rA, rB)
	a.LSR(rC, rA, 63)
	a.EOR(rC, rC, rCF)
	a.B(fin)
	a.Bind(shr)
	a.LSRV(rCF, rA, rCF)
	a.ANDImm(rCF, rCF, 1)
	a.LSLV(rC, rA, rT)
	a.LSR(rC, rC, 63)
	a.LSRV(rA, rA, rB)
	a.LSLV(rA, rA, rT)
	a.B(fin)
	a.Bind(sar)
	a.LSLV(rA, rA, rT)
	a.ASRV(rA, rA, rT)
	a.LSRV(rCF, rA, rCF)
	a.ANDImm(rCF, rCF, 1)
	a.ASRV(rA, rA, rB)
	a.LSLV(rA, rA, rT)
	a.MovImm(rC, 0)
	a.Bind(fin)
	a.LSRV(rB, rA, rT)
	a.MovImm(rR, 0)
}

// putCFOF replaces CF (and OF when of) of Flags by rCF (and rC), 0 or 1
// each; the flags are materialised. It clobbers rT.
func (e *emitter) putCFOF(of bool) {
	a := e.a
	a.LDR(rT, e.off(e.l.Flags))
	a.BFI(rT, rCF, 0, 1)
	if of {
		a.BFI(rT, rC, 11, 1)
	}
	if e.broken == BrokenFlags {
		a.EORImm(rT, rT, cpu.FlagCF)
	}
	a.STR(rT, e.off(e.l.Flags))
}

// bt emits BT/BTS/BTR/BTC r, r (BtRR) and r, imm (BtRI) of 16, 32 or 64 bits
// as cpu.btReg does: the bit number is the offset modulo the operand width;
// c.flags(), then CF = the bit, the other flags unchanged; BTS/BTR/BTC write
// the new value by setR (BT writes nothing: a 32-bit destination is not
// zero-extended).
func (e *emitter) bt(v cpu.OpView, fs flagState) {
	a := e.a
	sz := v.Size
	e.materialise(fs)
	e.getR(rA, v.RM, 0, sz)
	if v.Kind == cpu.KindBtRI {
		a.MovImm(rB, v.Imm&uint64(8*sz-1))
	} else {
		e.load(rB, v.R)
		a.ANDImm(rB, rB, uint64(8*sz-1))
	}
	a.LSRV(rCF, rA, rB)
	e.putCFOF(false)
	if v.Sub == 0 {
		return
	}
	a.MovImm(rT, 1)
	a.LSLV(rT, rT, rB)
	switch v.Sub {
	case 1:
		a.ORR(rR, rA, rT)
	case 2:
		a.BIC(rR, rA, rT)
	default:
		a.EOR(rR, rA, rT)
	}
	e.setNarrow(v.RM, sz, rR)
}

// bitScan emits BSF, BSR, TZCNT, LZCNT and POPCNT r, r (BitScanR sub 0..4)
// of 16, 32 or 64 bits as cpu.bitScan does on v = the zero-extended source:
//
//	BSF/BSR  c.flags(); v = 0: ZF set, nothing else (the destination is not
//	         written, a 32-bit one not zero-extended); else ZF cleared and
//	         the destination = the index of the lowest / highest set bit
//	TZCNT    c.flags(); r = trailing zeros (the width for 0); LZCNT: leading
//	         zeros in the width; CF = (v == 0), ZF = (r == 0), others kept
//	POPCNT   r = the number of set bits; ZF = (v == 0), the other five
//	         arithmetic flags 0 (so the pending record is only discarded)
func (e *emitter) bitScan(v cpu.OpView, fs flagState) {
	a := e.a
	sz := v.Size
	nb := uint64(8 * sz)
	if v.Sub != 4 {
		e.materialise(fs)
	}
	e.getR(rA, v.RM, 0, sz)
	a.LDR(rT, e.off(e.l.Flags))
	switch v.Sub {
	case 0, 1:
		done := a.NewLabel()
		a.ORRImm(rB, rT, cpu.FlagZF)
		a.ANDImm(rT, rT, ^uint64(cpu.FlagZF))
		a.CMPImm(rA, 0)
		a.CSEL(rT, rB, rT, a64.EQ)
		if e.broken == BrokenFlags {
			a.EORImm(rT, rT, cpu.FlagZF)
		}
		a.STR(rT, e.off(e.l.Flags))
		a.CBZ(rA, done)
		if v.Sub == 0 {
			a.RBIT(rR, rA)
			a.CLZ(rR, rR)
		} else {
			a.CLZ(rR, rA)
			a.EORImm(rR, rR, 63) // 63 - leading zeros
		}
		e.setNarrow(v.R, sz, rR)
		a.Bind(done)
	case 2, 3:
		if v.Sub == 2 {
			a.RBIT(rR, rA)
			a.CLZ(rR, rR)
			a.MovImm(rB, nb)
			a.CMP(rR, rB)
			a.CSEL(rR, rB, rR, a64.HI)
		} else {
			a.CLZ(rR, rA)
			if nb != 64 {
				a.SUBImm(rR, rR, 64-nb)
			}
		}
		a.ANDImm(rT, rT, ^uint64(cpu.FlagCF))
		a.ANDImm(rT, rT, ^uint64(cpu.FlagZF))
		a.CMPImm(rA, 0)
		a.CSET(rB, a64.EQ)
		a.ORR(rT, rT, rB)
		a.CMPImm(rR, 0)
		a.CSET(rB, a64.EQ)
		a.ORRShift(rT, rT, rB, a64.LSL, 6)
		if e.broken == BrokenFlags {
			a.EORImm(rT, rT, cpu.FlagCF)
		}
		a.STR(rT, e.off(e.l.Flags))
		e.setNarrow(v.R, sz, rR)
	default:
		a.LSR(rB, rA, 1)
		a.ANDImm(rB, rB, 0x5555555555555555)
		a.SUB(rR, rA, rB)
		a.ANDImm(rB, rR, 0x3333333333333333)
		a.LSR(rR, rR, 2)
		a.ANDImm(rR, rR, 0x3333333333333333)
		a.ADD(rR, rR, rB)
		a.ADDShift(rR, rR, rR, a64.LSR, 4)
		a.ANDImm(rR, rR, 0x0f0f0f0f0f0f0f0f)
		a.MovImm(rB, 0x0101010101010101)
		a.MUL(rR, rR, rB)
		a.LSR(rR, rR, 56)
		a.MovImm(rB, arithFlags)
		a.BIC(rT, rT, rB)
		a.CMPImm(rA, 0)
		a.CSET(rB, a64.EQ)
		a.ORRShift(rT, rT, rB, a64.LSL, 6)
		if e.broken == BrokenFlags {
			a.EORImm(rT, rT, cpu.FlagCF)
		}
		a.STR(rT, e.off(e.l.Flags))
		a.STRB(a64.WZR, e.off(e.l.LFKind))
		e.setNarrow(v.R, sz, rR)
	}
}

// rotate emits ROL/ROR/RCL/RCR r (sub 0..3) by an immediate (ShiftR) or by
// CL (ShiftRCL) of every size as opShiftR/opShiftRCL with cpu.shiftL and
// cpu.shift do: c.flags() whatever the count; the count is masked to 63
// (64-bit) or 31; a masked count n of 0 changes nothing more (setR of the
// operand: a 32-bit register is zero-extended); otherwise, with a = the
// operand and nb its width:
//
//	ROL  r = a rotated left by n mod nb;  CF = bit 0 of r, OF = msb(r) ^ CF
//	ROR  r = a rotated right by n mod nb; CF = msb(r), OF = msb(r) ^ bit nb-2 of r
//	RCL  k = n mod (nb+1): CF:a rotated left by k as an (nb+1)-bit value;
//	     OF = msb(r) ^ CF
//	RCR  the same to the right; OF = msb(r) ^ bit nb-2 of r
//
// CF and OF are replaced also when n mod nb (ROL/ROR) or k is 0; the other
// flags stay. ROL/ROR rotate a 32/64-bit register holding the operand
// replicated to that width (the result's low nb bits are those of the nb-bit
// rotation by any count). RCL/RCR for k >= 1:
//
//	RCL  r = (a << (k-1)) << 1 | cf << (k-1) | (a >> (nb-k)) >> 1; CF = bit nb-k of a
//	RCR  r = (a >> (k-1)) >> 1 | cf << (nb-k) | (a << 1) << (nb-k); CF = bit k-1 of a
func (e *emitter) rotate(v cpu.OpView, fs flagState) {
	a := e.a
	sz := v.Size
	nb := uint(8 * sz)
	cl := v.Kind == cpu.KindShiftRCL
	e.materialise(fs)
	var n uint64
	if cl {
		e.load(rB, cpu.RCX) // before the destination is written (rol ecx, cl)
		cm := uint64(31)
		if sz == 8 {
			cm = 63
		}
		a.ANDImm(rB, rB, cm)
	} else if n = shiftCount(v); n == 0 {
		if sz == 4 {
			e.load(rA.W(), v.RM)
			e.store(v.RM, rA)
		}
		return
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
	var zero a64.Label
	if cl {
		zero = a.NewLabel()
		if sz == 4 { // count 0: the register is still zero-extended
			e.store(v.RM, rA)
		}
		a.CBZ(rB, zero)
	}
	if v.Sub < 2 {
		if !cl {
			a.MovImm(rB, n)
		}
		rr, rb, rt := rR, rB, rT
		if sz != 8 {
			rr, rb, rt = rR.W(), rB.W(), rT.W()
		}
		switch sz {
		case 1:
			a.ORRShift(rR, rA, rA, a64.LSL, 8)
			a.ORRShift(rR, rR, rR, a64.LSL, 16)
		case 2:
			a.ORRShift(rR, rA, rA, a64.LSL, 16)
		default:
			a.MOV(rR, rA)
		}
		if v.Sub == 0 {
			a.NEG(rt, rb)
			a.RORV(rr, rr, rt)
		} else {
			a.RORV(rr, rr, rb)
		}
		if sz < 4 {
			a.ANDImm(rR, rR, sizeMask(sz))
		}
		if v.Sub == 0 {
			a.ANDImm(rCF, rR, 1)
			a.LSR(rC, rR, nb-1)
			a.EOR(rC, rC, rCF)
		} else {
			a.LSR(rCF, rR, nb-1)
			a.EORShift(rC, rCF, rR, a64.LSR, nb-2)
			a.ANDImm(rC, rC, 1)
		}
	} else {
		a.LDR(rCF, e.off(e.l.Flags))
		a.ANDImm(rCF, rCF, 1)
		a.MOV(rR, rA) // k = 0: the operand, CF unchanged
		skip := a.NewLabel()
		k := n % uint64(nb+1)
		if cl {
			a.MovImm(rT, uint64(nb+1))
			a.UDIV(rC, rB, rT)
			a.MSUB(rB, rC, rT, rB)
			a.CBZ(rB, skip)
		} else if k != 0 {
			a.MovImm(rB, k)
		}
		if cl || k != 0 {
			a.SUBImm(rT, rB, 1) // k-1
			if v.Sub == 2 {
				a.LSLV(rR, rA, rT)
				a.LSL(rR, rR, 1)
				a.LSLV(rC, rCF, rT)
				a.ORR(rR, rR, rC)
				a.MovImm(rT, uint64(nb))
				a.SUB(rT, rT, rB) // nb-k
				a.LSRV(rCF, rA, rT)
				a.ORRShift(rR, rR, rCF, a64.LSR, 1)
				a.ANDImm(rCF, rCF, 1)
			} else {
				a.LSRV(rC, rA, rT)
				a.LSR(rR, rC, 1)
				a.MovImm(rT, uint64(nb))
				a.SUB(rT, rT, rB) // nb-k
				a.LSLV(rCF, rCF, rT)
				a.ORR(rR, rR, rCF)
				a.LSL(rCF, rA, 1)
				a.LSLV(rCF, rCF, rT)
				a.ORR(rR, rR, rCF)
				a.ANDImm(rCF, rC, 1)
			}
			if sz != 8 {
				a.ANDImm(rR, rR, sizeMask(sz))
			}
		}
		a.Bind(skip)
		a.LSR(rC, rR, nb-1)
		if v.Sub == 2 {
			a.EOR(rC, rC, rCF)
		} else {
			a.EORShift(rC, rC, rR, a64.LSR, nb-2)
			a.ANDImm(rC, rC, 1)
		}
	}
	e.putCFOF(true)
	e.setR(v.RM, v.RMSh, sz, rR)
	if cl {
		a.Bind(zero)
	}
}
