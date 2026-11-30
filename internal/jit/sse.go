package jit

// SSE/SSE2 moves and bitwise logic (plan-jit.md J8a): the cpu.KindSse*
// kinds (cpu/block_ops_sse.go), emitted exactly as their handlers execute.
//
// Guest XMM state stays in the CPU struct (cpu.JITLayout.X, 16 bytes per
// register, little-endian); every op loads what it reads and stores what it
// writes. Legacy SSE has no state above bit 127 and these ops touch neither
// MXCSR nor the flags (nextFlags, flagWidth: unchanged state). Host
// registers: V0, V1 (the Call contract lets generated code clobber V0..V31;
// FPCR and FPSR are not touched: only loads, stores, moves and bitwise
// logic are emitted), X0 for scalar parts.
//
// Memory forms (SseLoad, SseStore; 4, 8 or 16 bytes): the EA, then one
// inline lookup of the whole access in the private load or store table
// (lookup: a tag miss or an access straddling the chunk end goes to the
// op's slow-path exit before any change); the access itself follows the
// lookup, the XMM register write of a load comes last. There is no
// shared-memory variant: an access to a shared-section chunk misses the
// private tables and is done by the Go handler. Like the Go engine, the
// aligned moves (MOVAPS, MOVDQA) do not fault on an unaligned address.

import (
	"fmt"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

const vA, vB = a64.V0, a64.V1

// isSSE reports whether k is one of the kinds of this file.
func isSSE(k cpu.OpKind) bool {
	switch k {
	case cpu.KindSseMovRR, cpu.KindSseMovLowRR, cpu.KindSseMovqRR, cpu.KindSseMovGX, cpu.KindSseMovXG,
		cpu.KindSseLogicRR, cpu.KindSseLoad, cpu.KindSseStore:
		return true
	}
	return false
}

// sseSupported is supported for the kinds of this file.
func sseSupported(v cpu.OpView) bool {
	if v.R > 15 || !v.Mem && v.RM > 15 {
		return false
	}
	switch v.Kind {
	case cpu.KindSseMovRR, cpu.KindSseMovqRR:
		return true
	case cpu.KindSseMovLowRR, cpu.KindSseMovGX, cpu.KindSseMovXG:
		return v.Size == 4 || v.Size == 8
	case cpu.KindSseLogicRR:
		return v.Sub <= 3
	case cpu.KindSseLoad, cpu.KindSseStore:
		return (v.Size == 4 || v.Size == 8 || v.Size == 16) && v.Scale <= 3 && v.Seg <= cpu.SegGS
	}
	return sse2Supported(v)
}

// xmm is the address of byte d of guest register XMM r.
func (e *emitter) xmm(r uint8, d uintptr) a64.Addr { return e.off(e.l.X + 16*uintptr(r&15) + d) }

// setXLow writes XMM r = the 64-bit host register s, zero-extended.
func (e *emitter) setXLow(r uint8, s a64.Reg) {
	e.a.STR(s.X(), e.xmm(r, 0))
	e.a.STR(a64.XZR, e.xmm(r, 8))
}

// emitSSE emits the register form v.
func (e *emitter) emitSSE(v cpu.OpView) error {
	a := e.a
	switch v.Kind {
	case cpu.KindSseMovRR:
		if v.R != v.RM {
			a.VLDR(vA, e.xmm(v.RM, 0))
			a.VSTR(vA, e.xmm(v.R, 0))
		}
	case cpu.KindSseMovLowRR: // the low 4 or 8 bytes; the rest stays
		ra := rA
		if v.Size == 4 {
			ra = rA.W()
		}
		if v.R != v.RM {
			a.LDR(ra, e.xmm(v.RM, 0))
			a.STR(ra, e.xmm(v.R, 0))
		}
	case cpu.KindSseMovqRR:
		a.LDR(rA, e.xmm(v.RM, 0))
		e.setXLow(v.R, rA)
	case cpu.KindSseMovGX:
		if v.Size == 4 {
			e.load(rA.W(), v.RM)
		} else {
			e.load(rA, v.RM)
		}
		e.setXLow(v.R, rA)
	case cpu.KindSseMovXG:
		if v.Size == 4 {
			a.LDR(rA.W(), e.xmm(v.R, 0))
		} else {
			a.LDR(rA, e.xmm(v.R, 0))
		}
		e.store(v.RM, rA)
	case cpu.KindSseLogicRR:
		if v.Sub == 3 && v.R == v.RM { // the zeroing idiom
			a.STR(a64.XZR, e.xmm(v.R, 0))
			a.STR(a64.XZR, e.xmm(v.R, 8))
			return nil
		}
		a.VLDR(vA, e.xmm(v.R, 0))
		a.VLDR(vB, e.xmm(v.RM, 0))
		switch v.Sub {
		case 0:
			a.VAND(vA, vA, vB)
		case 1: // ^dst & src
			a.VBIC(vA, vB, vA)
		case 2:
			a.VORR(vA, vA, vB)
		case 3:
			a.VEOR(vA, vA, vB)
		default:
			return fmt.Errorf("jit: SSE logic sub-op %d", v.Sub)
		}
		a.VSTR(vA, e.xmm(v.R, 0))
	default:
		return fmt.Errorf("jit: %v is not an SSE register form", v.Kind)
	}
	return nil
}

// emitSSEMem emits the memory form v of n bytes; slow is its slow-path exit.
func (e *emitter) emitSSEMem(v cpu.OpView, n int, slow a64.Label) error {
	a := e.a
	if n != 4 && n != 8 && n != 16 {
		return fmt.Errorf("jit: %v of %d bytes", v.Kind, n)
	}
	if err := e.ea(v); err != nil {
		return err
	}
	switch v.Kind {
	case cpu.KindSseLoad: // zero-extended to 128 bits
		e.lookup(e.l.LoadTable, n, slow, e.l.ExitLoads)
		if n == 16 {
			a.VLDR(vA, host())
			a.VSTR(vA, e.xmm(v.R, 0))
		} else {
			e.loadHost(rA, n)
			e.setXLow(v.R, rA)
		}
	case cpu.KindSseStore:
		e.lookup(e.l.StoreTable, n, slow, e.l.ExitStores)
		switch n {
		case 16:
			a.VLDR(vA, e.xmm(v.R, 0))
			a.VSTR(vA, host())
		case 8:
			a.LDR(rA, e.xmm(v.R, 0))
			e.storeHost(rA, n)
		default:
			a.LDR(rA.W(), e.xmm(v.R, 0))
			e.storeHost(rA, n)
		}
	default:
		return fmt.Errorf("jit: %v is not an SSE memory form", v.Kind)
	}
	return nil
}
