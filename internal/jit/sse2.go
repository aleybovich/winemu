package jit

// The next SSE/SSE2 kinds (plan-jit.md J8b, cpu/block_ops_sse2.go): the
// forms below are emitted exactly as their Go handlers execute; every other
// form of these kinds is not translated (sse2Supported: the block ends
// before it and the Go handler runs).
//
// Exactness of the floating-point forms (cpu/fpx.go). They are translated
// only for the default control bits of MXCSR (round to nearest, DAZ and FTZ
// off, all exceptions masked: fpMode, space.setFP); FPCR is the one the Go
// runtime runs with (never written: plan-jit.md §3.1), i.e. round to
// nearest too, so FADD/FSUB/FMUL/FDIV/SCVTF/FCVTZS give x86's result bit for
// bit wherever it is not a NaN. The status flags:
//
//   - IE, ZE, OE and PE are the host's: FPSR is cleared when the native code
//     is entered and read when it returns (CallFP), and its cumulative bits
//     IOC, DZC, OFC and IXC are ORed into MXCSR (ExecBlock, mxcsrOf). For
//     the operations that run natively ARM raises each of them exactly when
//     x86 raises the corresponding flag.
//   - Whatever x86 treats differently bails out (ExitUntranslated at the op,
//     nothing changed; the reference executes it) BEFORE the host's
//     floating-point instruction, decided on the operands' bits alone, so
//     that FPSR never holds a flag of an instruction that was not retired:
//     a denormal operand (DE has no host counterpart: IDC needs FPCR.FZ),
//     an infinity or a NaN (NaN
//     results and their x86 payload rules, invalid operations, IE of COMIS),
//     a zero divisor (ZE, 0/0), and a MUL or DIV whose exponents allow a
//     tiny result (UE: ARM detects tininess before rounding, x86 after, so
//     UFC is not used; ADD and SUB are exact when tiny). With normal or zero
//     operands left, no NaN result exists.
//   - CVTTSS2SI/CVTTSD2SI: a NaN, an infinity and every value whose
//     exponent reaches the destination's width bail out the same way (x86:
//     the integer indefinite and IE; the negative limit itself bails out
//     needlessly); the r32 form converts to W.
//
// COMIS/UCOMIS (the reference's compare; a float32 compares like its
// float64 value): FCMP gives NZCV 0110 equal, 1000 less, 0010 greater, 0011
// unordered, so CF = LT (less or unordered), PF = VS, ZF = EQ | VS; AF, SF
// and OF are cleared, the other bits of Flags kept, and the lazy record's
// kind is set to LazyNone (flagsNone after the op, as the multiplications
// do).
//
// Memory forms: the EA and one inline lookup of the whole read in the
// private load table (sz bytes, as the handler reads), every miss going to
// the op's slow-path exit before any change; no shared-memory variant.
// Host registers: V0, V1; X0..X4 for scalar parts.

import (
	"fmt"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

// prefix classes of cpu's SSE decoder (OpView.Imm, Sub of Shuf)
const (
	pfNone = iota
	pf66
	pfF3
	pfF2
)

// isSSE2 reports whether k is one of the kinds of block_ops_sse2.go.
func isSSE2(k cpu.OpKind) bool {
	switch k {
	case cpu.KindSseArith, cpu.KindSseComis, cpu.KindSseCvtIF, cpu.KindSseCvtFI, cpu.KindSseCvt,
		cpu.KindSseInt, cpu.KindSsePmovmskb, cpu.KindSseShuf, cpu.KindSseShiftI, cpu.KindSseLogicM:
		return true
	}
	return false
}

// fpMode reports whether the native code of v is that of the default
// floating-point mode only (round to nearest, no DAZ/FTZ, no status flags:
// cpu/fpx.go). A space with a thread in the exact mode does not translate
// these kinds (space.setFP, space.plan): their Go handlers run the exact
// path. CVTDQ2PD (KindSseCvt) is exact and raises nothing in every mode.
func fpMode(v cpu.OpView) bool {
	switch v.Kind {
	case cpu.KindSseArith, cpu.KindSseComis, cpu.KindSseCvtIF, cpu.KindSseCvtFI:
		return true
	}
	return false
}

// sse2MemWidth is memWidth for the kinds of this file: the bytes read.
func sse2MemWidth(v cpu.OpView) int {
	if isSSE2(v.Kind) && v.Mem {
		return int(v.Size)
	}
	return 0
}

// sse2MayBail reports whether v may leave through its bail-out stub.
func sse2MayBail(v cpu.OpView) bool {
	return v.Kind == cpu.KindSseArith || v.Kind == cpu.KindSseCvtFI || v.Kind == cpu.KindSseComis
}

// FPSR's cumulative exception bits and the MXCSR flags they stand for
// (see the top of this file).
const (
	fpsrIOC   = 1 << 0
	fpsrDZC   = 1 << 1
	fpsrOFC   = 1 << 2
	fpsrIXC   = 1 << 4
	fpsrFlags = fpsrIOC | fpsrDZC | fpsrOFC | fpsrIXC
)

// mxcsrOf maps the FPSR bits of fpsrFlags to IE, ZE, OE and PE.
func mxcsrOf(fpsr uintptr) uint32 {
	return uint32(fpsr&fpsrIOC | (fpsr&(fpsrDZC|fpsrOFC|fpsrIXC))<<1)
}

// sse2Flags reports whether v writes every arithmetic flag eagerly.
func sse2Flags(v cpu.OpView) bool { return v.Kind == cpu.KindSseComis }

// sseIntNative maps the 66 0F opcodes of KindSseInt that are translated.
func sseIntNative(opc uint8) bool {
	switch opc {
	case 0x60, 0x61, 0x62, 0x6C, 0x68, 0x69, 0x6A, 0x6D, // PUNPCKL*, PUNPCKH*
		0x74, 0x75, 0x76, 0x64, 0x65, 0x66, // PCMPEQ*, PCMPGT*
		0xFC, 0xFD, 0xFE, 0xD4, 0xF8, 0xF9, 0xFA, 0xFB: // PADD*, PSUB*
		return true
	}
	return false
}

// sse2Supported is supported for the kinds of this file.
func sse2Supported(v cpu.OpView) bool {
	if v.R > 15 || !v.Mem && v.RM > 15 {
		return false
	}
	if v.Mem && (v.Scale > 3 || v.Seg > cpu.SegGS) {
		return false
	}
	scalar := v.Imm == pfF3 && v.Size == 4 || v.Imm == pfF2 && v.Size == 8
	switch v.Kind {
	case cpu.KindSseArith: // ADD/MUL/SUB/DIV SS, SD
		return scalar && (v.Sub == 0x58 || v.Sub == 0x59 || v.Sub == 0x5C || v.Sub == 0x5E)
	case cpu.KindSseComis:
		return v.Size == 4 || v.Size == 8
	case cpu.KindSseCvtIF:
		return (v.Imm == pfF3 || v.Imm == pfF2) && (v.Size == 4 || v.Size == 8)
	case cpu.KindSseCvtFI: // the truncating forms
		return scalar && v.Sub&^2 == 0
	case cpu.KindSseCvt: // CVTDQ2PD xmm, xmm/m64
		return v.Sub == 0xE6 && v.Imm == pfF3 && v.Size == 8
	case cpu.KindSseInt:
		return v.Size == 16 && sseIntNative(v.Sub)
	case cpu.KindSsePmovmskb:
		return !v.Mem
	case cpu.KindSseShuf: // PSHUFD
		return v.Sub == pf66 && v.Size == 16
	case cpu.KindSseLogicM:
		return v.Mem && v.Size == 16 && v.Sub <= 3
	}
	return false
}

// sseSrc loads the xmm/m operand of v into the view vw of V1: the register,
// or the memory operand after its lookup (slow: the op's slow-path exit).
func (e *emitter) sseSrc(v cpu.OpView, vw a64.VReg, slow a64.Label) error {
	if !v.Mem {
		e.a.VLDR(vw, e.xmm(v.RM, 0))
		return nil
	}
	if err := e.ea(v); err != nil {
		return err
	}
	e.lookup(e.l.LoadTable, int(v.Size), slow, e.l.ExitLoads)
	e.a.VLDR(vw, host())
	return nil
}

// fpBits describes the scalar format of n bytes for the operand tests: the
// general register view, the exponent field's position and width, its
// all-ones value and the exponent bias.
func fpBits(n uint8) (w bool, sh, ew uint, emax, bias uint64) {
	if n == 4 {
		return true, 23, 8, 0xFF, 127
	}
	return false, 52, 11, 0x7FF, 1023
}

// gw is r, or its W view for the 4-byte format.
func gw(r a64.Reg, w bool) a64.Reg {
	if w {
		return r.W()
	}
	return r
}

// fpTail is out-of-line code of a floating-point op, entered at lab: with
// n != 0 it goes back to the op when one of the first n operands whose bits
// are in u is a zero, else on to out; with n == 0 it stores rip, the stop of
// the bail-out stub out.
type fpTail struct {
	lab, back, out a64.Label
	u              [2]a64.Reg
	n              int
	rip            uint64
}

func (e *emitter) emitFPTail(t *fpTail) {
	a := e.a
	a.Bind(t.lab)
	if t.n == 0 {
		a.MovImm(rT, t.rip)
		a.STR(rT, e.off(e.l.RIP))
	}
	for _, u := range t.u[:t.n] {
		s := gw(rT, u.Is32())
		a.LSL(s, u, 1) // without the sign
		a.CBZ(s, t.back)
	}
	a.B(t.out)
}

// fpBail returns the label to bail out of the op at rip with: out of line,
// RIP is set and the stub bail entered.
func (e *emitter) fpBail(rip uint64, bail a64.Label) a64.Label {
	lab := e.a.NewLabel()
	e.fpTails = append(e.fpTails, fpTail{lab: lab, out: bail, rip: rip})
	return lab
}

// fpUnlessZero branches to bail when c holds, unless one of the operands in
// us is a zero (tested out of line).
func (e *emitter) fpUnlessZero(c a64.Cond, bail a64.Label, us ...a64.Reg) {
	t := fpTail{lab: e.a.NewLabel(), back: e.a.NewLabel(), out: bail, n: len(us)}
	copy(t.u[:], us)
	e.a.BCond(c, t.lab)
	e.a.Bind(t.back)
	e.fpTails = append(e.fpTails, t)
}

// fpOperand loads the bits of the scalar x (n bytes) into g and its exponent
// field minus one into t, and bails out when x is a denormal, an infinity or
// a NaN (the field is 0 or all ones); a zero passes when zero is set, with
// t = -1.
func (e *emitter) fpOperand(g, t a64.Reg, x a64.VReg, n uint8, zero bool, bail a64.Label) {
	a := e.a
	w, sh, ew, emax, _ := fpBits(n)
	g, t = gw(g, w), gw(t, w)
	a.FMOVToGP(g, x)
	a.UBFX(t, g, sh, ew)
	a.SUBImm(t, t, 1)
	a.CMPImm(t, emax-1)
	if zero {
		e.fpUnlessZero(a64.HS, bail, g)
	} else {
		a.BCond(a64.HS, bail)
	}
}

// emitSSE2 emits v (a kind of this file, register or memory form); rip is
// its address, bail its bail-out stub, slow its slow-path exit.
func (e *emitter) emitSSE2(v cpu.OpView, rip uint64, bail, slow a64.Label) error {
	a := e.a
	fv := func(r a64.VReg, n uint8) a64.VReg { // the scalar view of n bytes
		if n == 4 {
			return r.S()
		}
		return r.D()
	}
	switch v.Kind {
	case cpu.KindSseArith:
		x, y := fv(vA, v.Size), fv(vB, v.Size)
		if err := e.sseSrc(v, y, slow); err != nil {
			return err
		}
		a.VLDR(x, e.xmm(v.R, 0))
		bail = e.fpBail(rip, bail)
		e.fpOperand(rA, rR, x, v.Size, true, bail)
		e.fpOperand(rB, rCF, y, v.Size, v.Sub != 0x5E, bail) // a zero divisor: ZE or 0/0
		w, _, _, _, bias := fpBits(v.Size)
		ux, uy, ex, ey, t := gw(rA, w), gw(rB, w), gw(rR, w), gw(rCF, w), gw(rT, w)
		switch v.Sub {
		case 0x58:
			a.FADD(x, x, y)
		case 0x5C:
			a.FSUB(x, x, y)
		case 0x59: // tiny only if ex + ey < bias + 1 (biased exponents; the registers hold them less one); a zero operand gives a zero
			a.ADD(t, ex, ey)
			a.CMPImm(t, bias)
			e.fpUnlessZero(a64.LO, bail, ux, uy)
			a.FMUL(x, x, y)
		case 0x5E: // tiny only if ex + bias < ey + 2; a zero dividend gives a zero
			a.ADDImm(t, ex, bias-2)
			a.CMP(t, ey)
			e.fpUnlessZero(a64.LO, bail, ux)
			a.FDIV(x, x, y)
		default:
			return fmt.Errorf("jit: SSE arithmetic op %#x", v.Sub)
		}
		a.VSTR(x, e.xmm(v.R, 0)) // the low 4 or 8 bytes; the rest stays
	case cpu.KindSseComis:
		x, y := fv(vA, v.Size), fv(vB, v.Size)
		if err := e.sseSrc(v, y, slow); err != nil {
			return err
		}
		a.VLDR(x, e.xmm(v.R, 0))
		bail = e.fpBail(rip, bail)
		e.fpOperand(rA, rR, x, v.Size, true, bail) // DE; a NaN: IE for COMIS and for an SNaN
		e.fpOperand(rB, rR, y, v.Size, true, bail)
		a.FCMP(x, y)
		a.CSET(rA, a64.LT) // CF: less or unordered
		a.CSET(rB, a64.VS) // PF: unordered
		a.CSET(rR, a64.EQ) // ZF: equal or unordered
		a.ORR(rR, rR, rB)
		a.LDR(rT, e.off(e.l.Flags))
		a.MovImm(rCF, cpu.FlagCF|cpu.FlagPF|cpu.FlagAF|cpu.FlagZF|cpu.FlagSF|cpu.FlagOF)
		a.BIC(rT, rT, rCF)
		a.ORR(rT, rT, rA) // FlagCF is bit 0
		a.ORRShift(rT, rT, rB, a64.LSL, 2)
		a.ORRShift(rT, rT, rR, a64.LSL, 6)
		if e.broken == BrokenFlags {
			a.EORImm(rT, rT, cpu.FlagCF)
		}
		a.STR(rT, e.off(e.l.Flags))
		a.STRB(a64.WZR, e.off(e.l.LFKind))
	case cpu.KindSseCvtIF:
		n := int(v.Size)
		g := rA
		if n == 4 {
			g = rA.W()
		}
		if v.Mem {
			if err := e.ea(v); err != nil {
				return err
			}
			e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
			e.loadHost(rA, n)
		} else {
			e.load(g, v.RM)
		}
		x := vA.D()
		if v.Imm == pfF3 {
			x = vA.S()
		}
		a.SCVTF(x, g)
		a.VSTR(x, e.xmm(v.R, 0))
	case cpu.KindSseCvtFI:
		y := fv(vB, v.Size)
		if err := e.sseSrc(v, y, slow); err != nil {
			return err
		}
		// in range: the exponent is below the width (also no NaN, no infinity)
		w, sh, ew, _, bias := fpBits(v.Size)
		u, t := gw(rA, w), gw(rR, w)
		lim := bias + 31
		if v.Sub&2 != 0 {
			lim = bias + 63
		}
		a.FMOVToGP(u, y)
		a.UBFX(t, u, sh, ew)
		a.CMPImm(t, lim)
		a.BCond(a64.HS, e.fpBail(rip, bail))
		if v.Sub&2 != 0 {
			a.FCVTZS(rA, y)
		} else { // the upper half is zeroed
			a.FCVTZS(rA.W(), y)
		}
		e.store(v.R, rA)
	case cpu.KindSseCvt: // CVTDQ2PD: the two low doublewords, signed (an m64 operand: 8 bytes are looked up and loaded)
		if err := e.sseSrc(v, vB.D(), slow); err != nil {
			return err
		}
		a.UMOV(rA.W(), vB.S(), 0)
		a.UMOV(rB.W(), vB.S(), 1)
		a.SCVTF(vA.D(), rA.W())
		a.SCVTF(vB.D(), rB.W())
		a.VSTR(vA.D(), e.xmm(v.R, 0))
		a.VSTR(vB.D(), e.xmm(v.R, 8))
	case cpu.KindSseInt:
		if err := e.sseSrc(v, vB, slow); err != nil {
			return err
		}
		a.VLDR(vA, e.xmm(v.R, 0))
		switch v.Sub {
		case 0x60, 0x61, 0x62:
			a.ZIP1(a64.Arr(v.Sub-0x60), vA, vA, vB)
		case 0x6C:
			a.ZIP1(a64.Arr2D, vA, vA, vB)
		case 0x68, 0x69, 0x6A:
			a.ZIP2(a64.Arr(v.Sub-0x68), vA, vA, vB)
		case 0x6D:
			a.ZIP2(a64.Arr2D, vA, vA, vB)
		case 0x74, 0x75, 0x76:
			a.CMEQ(a64.Arr(v.Sub-0x74), vA, vA, vB)
		case 0x64, 0x65, 0x66:
			a.CMGT(a64.Arr(v.Sub-0x64), vA, vA, vB)
		case 0xFC, 0xFD, 0xFE:
			a.VADD(a64.Arr(v.Sub-0xFC), vA, vA, vB)
		case 0xD4:
			a.VADD(a64.Arr2D, vA, vA, vB)
		case 0xF8, 0xF9, 0xFA, 0xFB:
			a.VSUB(a64.Arr(v.Sub-0xF8), vA, vA, vB)
		default:
			return fmt.Errorf("jit: SSE integer op %#x", v.Sub)
		}
		a.VSTR(vA, e.xmm(v.R, 0))
	case cpu.KindSsePmovmskb:
		// the sign bits of 8 bytes, gathered into the top byte by a
		// multiplication without carries: bit 8k+7 times 2^(49-7k) = 2^(56+k)
		a.LDR(rA, e.xmm(v.RM, 0))
		a.LDR(rB, e.xmm(v.RM, 8))
		a.MovImm(rT, 0x8080808080808080)
		a.AND(rA, rA, rT)
		a.AND(rB, rB, rT)
		a.MovImm(rT, 0x0002040810204081)
		a.MUL(rA, rA, rT)
		a.MUL(rB, rB, rT)
		a.LSR(rA, rA, 56)
		a.LSR(rB, rB, 56)
		a.ORRShift(rA, rA, rB, a64.LSL, 8)
		e.store(v.R, rA)
	case cpu.KindSseShuf: // PSHUFD
		if err := e.sseSrc(v, vB, slow); err != nil {
			return err
		}
		sel := func(i uint) uint { return uint(v.Imm>>(2*i)) & 3 }
		a.UMOV(rA.W(), vB.S(), sel(0))
		a.UMOV(rB.W(), vB.S(), sel(1))
		a.ORRShift(rA, rA, rB, a64.LSL, 32)
		a.UMOV(rR.W(), vB.S(), sel(2))
		a.UMOV(rB.W(), vB.S(), sel(3))
		a.ORRShift(rR, rR, rB, a64.LSL, 32)
		a.STR(rA, e.xmm(v.R, 0))
		a.STR(rR, e.xmm(v.R, 8))
	case cpu.KindSseLogicM:
		if err := e.sseSrc(v, vB, slow); err != nil {
			return err
		}
		a.VLDR(vA, e.xmm(v.R, 0))
		switch v.Sub {
		case 0:
			a.VAND(vA, vA, vB)
		case 1: // ^dst & src
			a.VBIC(vA, vB, vA)
		case 2:
			a.VORR(vA, vA, vB)
		default:
			a.VEOR(vA, vA, vB)
		}
		a.VSTR(vA, e.xmm(v.R, 0))
	default:
		return fmt.Errorf("jit: %v is not translated", v.Kind)
	}
	return nil
}
