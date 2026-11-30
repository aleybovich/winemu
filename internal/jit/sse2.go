package jit

// The next SSE/SSE2 kinds (plan-jit.md J8b, cpu/block_ops_sse2.go): the
// forms below are emitted exactly as their Go handlers execute; every other
// form of these kinds is not translated (sse2Supported: the block ends
// before it and the Go handler runs).
//
// Exactness of the floating-point forms. The reference computes with the
// host's own arithmetic (Go's a+b, float64(int64(x)), ... on this very
// thread), i.e. with the FADD/FSUB/FMUL/FDIV/SCVTF instructions under the
// FPCR the Go runtime runs with; generated code runs under the same FPCR
// (never written: plan-jit.md §3.1) and uses the same instructions, so
// every result that is not a NaN is identical bit for bit (rounding,
// denormals, signed zeros, infinities). The reference never reads or
// writes MXCSR for these forms. What differs between x86 and ARM is not
// emitted:
//
//   - a NaN result (a NaN operand, or an invalid operation): x86's choice
//     of the operand and its default NaN are made by the reference in Go
//     (nanResult*). The native code tests the result (FCMP r, r) before it
//     stores anything and leaves through the op's bail-out stub
//     (ExitUntranslated at the op, nothing changed) when it is a NaN;
//   - CVTTSS2SI/CVTTSD2SI of a NaN or of a value outside the destination
//     range (x86: the integer indefinite; ARM: 0, saturation): the source
//     is tested (FCMP s, s) and the 64-bit FCVTZS result must sign-extend
//     from 32 bits (r32) or differ from both saturation values (r64), else
//     the op bails out. (-2^63 itself bails out needlessly.)
//
// COMIS/UCOMIS (the reference's fcomi on float64 operands; a float32
// compares like its float64 value): FCMP gives NZCV 0110 equal, 1000 less,
// 0010 greater, 0011 unordered, so CF = LT (less or unordered), PF = VS,
// ZF = EQ | VS; AF, SF and OF are cleared, the other bits of Flags kept,
// and the lazy record's kind is set to LazyNone (flagsNone after the op,
// as the multiplications do).
//
// FPSR's cumulative exception bits are set by the FP instructions, as Go's
// own floating-point code sets them; nothing reads them.
//
// Memory forms: the EA and one inline lookup of the whole read in the
// private load table (sz bytes, as the handler reads), every miss going to
// the op's slow-path exit before any change; no shared-memory variant.
// Host registers: V0, V1; X0..X4 for scalar parts.

import (
	"fmt"
	"math"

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

// sse2MemWidth is memWidth for the kinds of this file: the bytes read.
func sse2MemWidth(v cpu.OpView) int {
	if isSSE2(v.Kind) && v.Mem {
		return int(v.Size)
	}
	return 0
}

// sse2MayBail reports whether v may leave through its bail-out stub.
func sse2MayBail(v cpu.OpView) bool {
	return v.Kind == cpu.KindSseArith || v.Kind == cpu.KindSseCvtFI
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

// bailIf branches to bail (a stop before the op at rip) when c holds.
func (e *emitter) bailIf(c a64.Cond, rip uint64, bail a64.Label) {
	e.a.MovImm(rT, rip)
	e.a.STR(rT, e.off(e.l.RIP))
	e.a.BCond(c, bail)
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
		switch v.Sub {
		case 0x58:
			a.FADD(x, x, y)
		case 0x59:
			a.FMUL(x, x, y)
		case 0x5C:
			a.FSUB(x, x, y)
		case 0x5E:
			a.FDIV(x, x, y)
		default:
			return fmt.Errorf("jit: SSE arithmetic op %#x", v.Sub)
		}
		a.FCMP(x, x)
		e.bailIf(a64.VS, rip, bail) // a NaN result: the reference's rules, in Go
		a.VSTR(x, e.xmm(v.R, 0))    // the low 4 or 8 bytes; the rest stays
	case cpu.KindSseComis:
		x, y := fv(vA, v.Size), fv(vB, v.Size)
		if err := e.sseSrc(v, y, slow); err != nil {
			return err
		}
		a.VLDR(x, e.xmm(v.R, 0))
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
		a.FCMP(y, y)
		e.bailIf(a64.VS, rip, bail) // NaN
		a.FCVTZS(rA, y)
		if v.Sub&2 != 0 { // r64: neither saturation value
			a.EORShift(rB, rA, rA, a64.ASR, 63)
			a.MovImm(rR, math.MaxInt64)
			a.CMP(rB, rR)
			a.BCond(a64.EQ, bail)
		} else { // r32: the value fits in 32 bits; the upper half is zeroed
			a.SBFX(rB, rA, 0, 32)
			a.CMP(rB, rA)
			a.BCond(a64.NE, bail)
			a.MOV(rA.W(), rA.W())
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
