package jit

// Control transfers (plan-jit.md J2d1): fused cmp/test+jcc, jcc, setcc and
// cmov on a record written earlier in the same block, and the block-ending
// jmp/call/ret/indirect forms. All of them leave the block through plain
// exits to Go (no linking here).
//
// Conditions are evaluated from the operands of the lazy-flag record, never
// from materialised flags, and give exactly cpu.lcond's truth value for the
// record kind (lcond's own fallbacks to materialisation included, which
// compute the reference's flags from the same record):
//
//	SUB   (CMP a, b at the record size: NZCV of a-b; x86 CF = arm64 !C)
//	      O VS  NO VC  B LO  AE HS  E EQ  NE NE  BE LS  A HI
//	      S MI  NS PL  L LT  GE GE  LE LE  G GT
//	LOGIC (TST r, r at the record size: N, Z of r; C = V = 0 = x86 CF, OF)
//	      O VS  NO VC  B HS  AE LO  E EQ  NE NE  BE EQ  A NE
//	      S MI  NS PL  L LT  GE GE  LE LE  G GT
//	ADD, INC, DEC, SHIFT (TST r, r): E EQ  NE NE  S MI  NS PL; the others are
//	      not native (the op ends the prefix), except B / AE of setcc and
//	      cmov (J2e5, condOf): CF computed at run time by carry, also when
//	      the record is unknown at translation time (block entry)
//	P / NP, every kind: PF = even parity of r's low byte: fold the byte's
//	      bits into bit 0 (EOR with LSR 4, 2, 1), TST #1: P EQ, NP NE
//
// OF of SUB: (a^b)&(a^r) sign bit = signed overflow of a-b = arm64 V; the
// signed conditions use sign-extended operands in lcond, which is what the
// W/X compare of the masked operands computes. A SUB record of size 1 or 2
// is compared as a<<(64-8sz) - b<<(64-8sz) (X form): the unsigned order, the
// equality and the signed order of the sign-extended operands are those of
// the shifted ones, N is the sign bit of r, V the signed overflow of the
// 8/16-bit subtraction (= OF) and C its no-borrow, so the SUB table holds
// as at 4 and 8 bytes.
//
//	NONE  (Flags complete: after imul, adc, sbb) the bit(s) of Flags as
//	      cpu.cond reads them: O OF, B CF, E ZF, BE CF|ZF, S SF, P PF,
//	      L SF^OF, LE ZF|(SF^OF), shifted to bit 0, TST #1: true NE, negated EQ

import (
	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const (
	rC, rV = a64.X12, a64.X13 // setcc/cmov: result and source
)

// fusedBase maps a fused cmp/test+jcc kind to its flag-setting kind.
func fusedBase(k cpu.OpKind) (cpu.OpKind, bool) {
	switch k {
	case cpu.KindCmp64RRJ:
		return cpu.KindCmp64RR, true
	case cpu.KindCmp64RIJ:
		return cpu.KindCmp64RI, true
	case cpu.KindCmp32RRJ:
		return cpu.KindCmp32RR, true
	case cpu.KindCmp32RIJ:
		return cpu.KindCmp32RI, true
	case cpu.KindTest64RRJ:
		return cpu.KindTest64RR, true
	case cpu.KindTest64RIJ:
		return cpu.KindTest64RI, true
	case cpu.KindTest32RRJ:
		return cpu.KindTest32RR, true
	case cpu.KindTest32RIJ:
		return cpu.KindTest32RI, true
	}
	return 0, false
}

// condNative reports whether condition cc on a record of state fs is
// evaluated natively (see the table above).
func condNative(fs flagState, cc uint8) bool {
	switch fs {
	case flagsSub, flagsLogic, flagsNone:
		return true
	case flagsAdd, flagsInc, flagsDec, flagsShift:
		switch cc >> 1 {
		case 2, 4, 5:
			return true
		}
	}
	return false
}

// flagWidth is the record size after op v, given the size before it (0:
// unknown); fs = nextFlags(v, ...) tells whether v wrote a record.
func flagWidth(v cpu.OpView, before uint8) uint8 {
	if sse2Flags(v) { // COMIS/UCOMIS: flagsNone (sse2.go); a size for the contract, never used
		return 8
	}
	switch v.Kind {
	case cpu.KindAluRM64, cpu.KindInc64R, cpu.KindDec64R, cpu.KindShl64RI, cpu.KindShr64RI, cpu.KindSar64RI,
		cpu.KindCmp64RRJ, cpu.KindCmp64RIJ, cpu.KindTest64RRJ, cpu.KindTest64RIJ, cpu.KindAluMR64B:
		return 8
	case cpu.KindAluRM32, cpu.KindInc32R, cpu.KindDec32R, cpu.KindShl32RI, cpu.KindShr32RI, cpu.KindSar32RI,
		cpu.KindCmp32RRJ, cpu.KindCmp32RIJ, cpu.KindTest32RRJ, cpu.KindTest32RIJ, cpu.KindAluMR32B:
		return 4
	case cpu.KindTest8RR:
		return 1
	case cpu.KindAluMR, cpu.KindAluMI, cpu.KindTestMR, cpu.KindTestMI, cpu.KindNegR,
		cpu.KindAluRR, cpu.KindAluRI, cpu.KindTestRR, cpu.KindTestRI, // ADC/SBB: flagsNone, as imul
		cpu.KindImul2R, cpu.KindImul3R, cpu.KindImul2M, // imul: flagsNone, the size is that of its eager flags
		cpu.KindIncDecM, cpu.KindIncDecR:
		return v.Size
	case cpu.KindShiftR: // a record only for a non-zero count (rotates: flagsNone, materialises)
		if v.Sub < 4 {
			return 0
		}
		if shiftCount(v) != 0 {
			return v.Size
		}
	case cpu.KindShiftRCL: // unknown state: the size is not known either
		return 0
	case cpu.KindMulDivR: // MUL/IMUL: flagsNone, the size of the eager flags; DIV/IDIV: no flags
		if v.Sub < 6 {
			return v.Size
		}
	}
	if _, w32, _, ok := aluKind(v.Kind); ok {
		if w32 {
			return 4
		}
		return 8
	}
	return before
}

var (
	subConds   = [16]a64.Cond{a64.VS, a64.VC, a64.LO, a64.HS, a64.EQ, a64.NE, a64.LS, a64.HI, a64.MI, a64.PL, a64.EQ, a64.NE, a64.LT, a64.GE, a64.LE, a64.GT}
	logicConds = [16]a64.Cond{a64.VS, a64.VC, a64.HS, a64.LO, a64.EQ, a64.NE, a64.EQ, a64.NE, a64.MI, a64.PL, a64.EQ, a64.NE, a64.LT, a64.GE, a64.LE, a64.GT}
)

// cond sets NZCV so that the returned arm64 condition holds exactly when
// x86 condition cc holds for the record of state fs and size sz, whose
// operands are in rA, rB (SUB) and its result in rR (all zero-extended,
// masked to sz), or, for flagsNone, Flags in rR; condNative(fs, cc) must
// hold. It clobbers rT (and rA, rB for a SUB record of size 1 or 2). For
// the other records of size 1 or 2 (LOGIC, ADD, SHIFT, INC/DEC) r is
// shifted to the top of a 64-bit register, so N is its sign bit and Z its
// zero test.
func (e *emitter) cond(fs flagState, sz uint8, cc uint8) a64.Cond {
	a := e.a
	cc &= 15
	ra, rb, rr := rA, rB, rR
	if sz == 4 {
		ra, rb, rr = rA.W(), rB.W(), rR.W()
	}
	var c a64.Cond
	switch {
	case fs == flagsNone: // rR = Flags (loadRecord)
		f := uint(0)
		switch cc >> 1 {
		case 0:
			f = 11 // OF
		case 1:
			a.MOV(rT, rR) // CF is bit 0
		case 2:
			f = 6 // ZF
		case 3:
			a.ORRShift(rT, rR, rR, a64.LSR, 6) // CF | ZF
		case 4:
			f = 7 // SF
		case 5:
			f = 2 // PF
		case 6:
			a.EORShift(rT, rR, rR, a64.LSR, 4) // bit 7: SF ^ OF
			a.LSR(rT, rT, 7)
		default:
			a.EORShift(rT, rR, rR, a64.LSR, 4) // bit 7: SF ^ OF
			a.ORRShift(rT, rT, rR, a64.LSL, 1) // | ZF (bit 6 to 7)
			a.LSR(rT, rT, 7)
		}
		if f != 0 {
			a.LSR(rT, rR, f)
		}
		a.TSTImm(rT, 1)
		c = a64.NE
		if cc&1 != 0 {
			c = a64.EQ
		}
	case cc>>1 == 5: // parity of the low byte of r
		a.EORShift(rT, rR, rR, a64.LSR, 4)
		a.EORShift(rT, rT, rT, a64.LSR, 2)
		a.EORShift(rT, rT, rT, a64.LSR, 1)
		a.TSTImm(rT, 1)
		c = a64.EQ
		if cc&1 != 0 {
			c = a64.NE
		}
	case fs == flagsSub && sz < 4: // operands to the top bits (clobbers rA, rB)
		a.LSL(rA, rA, uint(64-8*sz))
		a.LSL(rB, rB, uint(64-8*sz))
		a.CMP(rA, rB)
		c = subConds[cc]
	case fs == flagsSub:
		a.CMP(ra, rb)
		c = subConds[cc]
	case sz < 4:
		a.LSL(rT, rR, uint(64-8*sz))
		a.TST(rT, rT)
		c = logicConds[cc]
	default:
		a.TST(rr, rr)
		c = logicConds[cc] // ADD/INC/DEC/SHIFT: only E, NE, S, NS, equal to LOGIC's
	}
	if e.broken == BrokenCond {
		c ^= 1
	}
	return c
}

// condOf sets NZCV for the condition of the setcc/cmov v and returns the
// arm64 condition that holds exactly when it does: from the record of state
// fs and size sz (loadRecord, cond) or, for B / AE on a record without a
// native condition (carryCond: unknown at translation time, ADD, INC, DEC,
// SHIFT), from the CF that carry left in rCF (emitOp) — what lcond reads
// after materialising such a record.
func (e *emitter) condOf(v cpu.OpView, fs flagState, sz uint8) a64.Cond {
	if materialises(v, fs) { // J2e6: cpu.flags() natively, then the condition on Flags
		e.materialise(fs)
		fs = flagsNone
	}
	if !carryCond(v, fs) {
		e.loadRecord(fs)
		return e.cond(fs, sz, v.Sub)
	}
	e.a.CMPImm(rCF, 0)
	c := a64.NE // B: CF set
	if v.Sub&1 != 0 {
		c = a64.EQ
	}
	if e.broken == BrokenCond {
		c ^= 1
	}
	return c
}

// loadRecord loads the operands of the pending record of state fs (written
// by an earlier op of this block), or Flags for flagsNone, for cond.
func (e *emitter) loadRecord(fs flagState) {
	if fs == flagsNone { // Flags is complete
		e.a.LDR(rR, e.off(e.l.Flags))
		return
	}
	if fs == flagsSub {
		e.a.LDR(rA, e.off(e.l.LFA))
		e.a.LDR(rB, e.off(e.l.LFB))
	}
	e.a.LDR(rR, e.off(e.l.LFR))
}

// endsBlock reports whether kind k is a control transfer that ends its
// block and sets RIP itself.
func endsBlock(k cpu.OpKind) bool {
	switch k {
	case cpu.KindJmp, cpu.KindCall, cpu.KindRet, cpu.KindRetN,
		cpu.KindJmpIndR, cpu.KindJmpIndM, cpu.KindCallIndR, cpu.KindCallIndM:
		return true
	}
	return false
}

// setRIP stores the 64-bit register s into RIP.
func (e *emitter) setRIP(s a64.Reg) { e.a.STR(s, e.off(e.l.RIP)) }

// push emits the store of rB at RSP-8 through the store table, then RSP -=
// 8: the push of a call. Its lookup comes before any change (slow).
func (e *emitter) push(slow a64.Label) {
	if !e.ref(cpu.RSP, ^uint64(7), e.l.StoreTable, 8) {
		e.addReg(rM, cpu.RSP, ^uint64(7))
	}
	e.lookup(e.l.StoreTable, 8, slow, e.l.ExitStores)
	e.storeHost(rB, 8)
	e.bump(cpu.RSP, -8)
}

// emitControl emits the transfers and condition readers; fs/sz describe the
// record before v, side is the taken exit of a jcc.
func (e *emitter) emitControl(v cpu.OpView, fs flagState, sz uint8, side, slow a64.Label) error {
	a := e.a
	switch v.Kind {
	case cpu.KindJcc:
		a.BCond(e.condOf(v, fs, sz), side)
	case cpu.KindSetccR:
		c := e.condOf(v, fs, sz)
		a.CSET(rC, c)
		e.load(rV, v.RM)
		a.BFI(rV, rC, uint(v.RMSh), 8)
		e.store(v.RM, rV)
	case cpu.KindCmovR: // 32-bit: the destination is zero-extended also when the condition is false
		c := e.condOf(v, fs, sz)
		e.load(rV, v.RM)
		e.load(rC, v.R)
		switch v.Size {
		case 4:
			a.CSEL(rC.W(), rV.W(), rC.W(), c)
		case 2: // the low word, the upper 48 bits kept
			a.MOV(rA, rC)
			a.BFI(rA, rV, 0, 16)
			a.CSEL(rC, rA, rC, c)
		default:
			a.CSEL(rC, rV, rC, c)
		}
		e.store(v.R, rC)
	case cpu.KindJmp:
		a.MovImm(rT, v.Disp)
		e.setRIP(rT)
	case cpu.KindJmpIndR:
		e.load(rA, v.RM)
		e.setRIP(rA)
	case cpu.KindCall, cpu.KindCallCont: // push the return address; a call then leaves at its target
		ret := v.Next
		if v.Kind == cpu.KindCallCont {
			ret = v.Imm
		}
		a.MovImm(rB, ret)
		e.push(slow)
		if v.Kind == cpu.KindCall {
			a.MovImm(rT, v.Disp)
			e.setRIP(rT)
		}
	case cpu.KindCallIndR: // target read before the push (call rsp: the old RSP)
		e.load(rA, v.RM)
		a.MovImm(rB, v.Next)
		e.push(slow)
		e.setRIP(rA)
	case cpu.KindRet, cpu.KindRetN: // RIP = [RSP]; RSP += 8 (+ imm)
		if !e.ref(cpu.RSP, 0, e.l.LoadTable, 8) {
			e.load(rM, cpu.RSP)
		}
		e.lookup(e.l.LoadTable, 8, slow, e.l.ExitLoads)
		e.loadHost(rA, 8)
		n := uint64(8)
		if v.Kind == cpu.KindRetN {
			n += v.Imm
		}
		e.bump(cpu.RSP, int64(n))
		e.setRIP(rA)
	case cpu.KindJmpIndM, cpu.KindCallIndM:
		// the target load, then (call) the push: both lookups come before
		// any change, so a miss in either leaves no effect
		if err := e.ea(v); err != nil {
			return err
		}
		e.lookup(e.l.LoadTable, 8, slow, e.l.ExitLoads)
		e.loadHost(rA, 8)
		if v.Kind == cpu.KindCallIndM {
			a.MovImm(rB, v.Next)
			e.push(slow)
		}
		e.setRIP(rA)
	default:
		return errNoControl
	}
	return nil
}
