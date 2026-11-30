package a64

type addrKind uint8

const (
	addrNone addrKind = iota // zero Addr: invalid
	addrOff
	addrPre
	addrPost
	addrIdx
)

// Addr is a load/store address operand; build it with Off, PreIndex,
// PostIndex or Index. The zero value is invalid.
type Addr struct {
	kind   addrKind
	base   Reg
	index  Reg
	ext    Extend
	scaled bool
	off    int64
}

// Off is [base, #off]. LDR/STR use the scaled unsigned 12-bit form when off
// is a non-negative multiple of the access size that fits, else the unscaled
// signed 9-bit form (LDUR/STUR). LDP/STP use a scaled signed 7-bit offset.
func Off(base Reg, off int64) Addr { return Addr{kind: addrOff, base: base, off: off} }

// PreIndex is [base, #off]!: base += off, then access.
func PreIndex(base Reg, off int64) Addr { return Addr{kind: addrPre, base: base, off: off} }

// PostIndex is [base], #off: access, then base += off.
func PostIndex(base Reg, off int64) Addr { return Addr{kind: addrPost, base: base, off: off} }

// Index is [base, index, ext #amount]. ext is UXTX (encoded and printed as
// LSL) or SXTX with an X index, or UXTW or SXTW with a W index. scaled shifts
// the index by log2 of the access size (for byte accesses it selects the
// explicit "#0" form).
func Index(base, index Reg, ext Extend, scaled bool) Addr {
	return Addr{kind: addrIdx, base: base, index: index, ext: ext, scaled: scaled}
}

// ldst encodes a single-register load/store. size is log2 of the access size,
// opc the 2-bit opc field (00 store, 01 load, 10 signed to X, 11 signed to W).
func (a *Asm) ldst(op string, size, opc uint32, rt Reg, m Addr) {
	if a.gp(op, rt) {
		a.ldstAddr(op, size<<30|opc<<22|rt.num(), size, true, m)
	}
}

// ldstAddr adds the address m to w (size, V, opc and Rt fields) and emits it.
// scale is log2 of the access size; gpRt enables the check that writeback
// does not target the transfer register.
func (a *Asm) ldstAddr(op string, w, scale uint32, gpRt bool, m Addr) {
	if !a.gpsp(op, m.base) || !a.is64(op, m.base) {
		return
	}
	rtn, rn := w&31, m.base.num()
	w |= rn << 5
	switch m.kind {
	case addrOff:
		if m.off >= 0 && m.off&(1<<scale-1) == 0 && m.off>>scale < 1<<12 {
			a.emit(w | 0x39000000 | uint32(m.off>>scale)<<10)
			return
		}
		if m.off >= -256 && m.off <= 255 {
			a.emit(w | 0x38000000 | (uint32(m.off)&0x1ff)<<12)
			return
		}
		a.fail(op, "offset %d not encodable for a %d-byte access", m.off, 1<<scale)
	case addrPre, addrPost:
		if m.off < -256 || m.off > 255 {
			a.fail(op, "writeback offset %d out of range -256..255", m.off)
			return
		}
		if gpRt && !m.base.isSP() && rtn == rn {
			a.fail(op, "writeback base %v is also the transfer register", m.base)
			return
		}
		mode := uint32(1) << 10 // post
		if m.kind == addrPre {
			mode = 3 << 10
		}
		a.emit(w | 0x38000000 | (uint32(m.off)&0x1ff)<<12 | mode)
	case addrIdx:
		if !a.gp(op, m.index) {
			return
		}
		switch m.ext {
		case UXTX, SXTX:
			if !a.is64(op, m.index) {
				return
			}
		case UXTW, SXTW:
			if !a.is32(op, m.index) {
				return
			}
		default:
			a.fail(op, "extend %v not allowed in an address", m.ext)
			return
		}
		var s uint32
		if m.scaled {
			s = 1 << 12
		}
		a.emit(w | 0x38200800 | m.index.num()<<16 | uint32(m.ext)<<13 | s)
	default:
		a.fail(op, "invalid address operand")
	}
}

// LDRB rt (W) = zero-extended byte at m.
func (a *Asm) LDRB(rt Reg, m Addr) {
	if a.is32("LDRB", rt) {
		a.ldst("LDRB", 0, 1, rt, m)
	}
}

// LDRH rt (W) = zero-extended halfword at m.
func (a *Asm) LDRH(rt Reg, m Addr) {
	if a.is32("LDRH", rt) {
		a.ldst("LDRH", 1, 1, rt, m)
	}
}

// LDR loads 32 bits (W rt, zero-extended) or 64 bits (X rt).
func (a *Asm) LDR(rt Reg, m Addr) { a.ldst("LDR", wordSize(rt), 1, rt, m) }

// LDRSB rt (W or X) = sign-extended byte.
func (a *Asm) LDRSB(rt Reg, m Addr) { a.ldst("LDRSB", 0, signedOpc(rt), rt, m) }

// LDRSH rt (W or X) = sign-extended halfword.
func (a *Asm) LDRSH(rt Reg, m Addr) { a.ldst("LDRSH", 1, signedOpc(rt), rt, m) }

// LDRSW rt (X) = sign-extended word.
func (a *Asm) LDRSW(rt Reg, m Addr) {
	if a.is64("LDRSW", rt) {
		a.ldst("LDRSW", 2, 2, rt, m)
	}
}

// STRB stores the low byte of rt (W).
func (a *Asm) STRB(rt Reg, m Addr) {
	if a.is32("STRB", rt) {
		a.ldst("STRB", 0, 0, rt, m)
	}
}

// STRH stores the low halfword of rt (W).
func (a *Asm) STRH(rt Reg, m Addr) {
	if a.is32("STRH", rt) {
		a.ldst("STRH", 1, 0, rt, m)
	}
}

// STR stores 32 bits (W rt) or 64 bits (X rt).
func (a *Asm) STR(rt Reg, m Addr) { a.ldst("STR", wordSize(rt), 0, rt, m) }

// wordSize is log2 of the access size of an LDR/STR of rt.
func wordSize(rt Reg) uint32 {
	if rt.Is32() {
		return 2
	}
	return 3
}

func signedOpc(rt Reg) uint32 {
	if rt.Is32() {
		return 3
	}
	return 2
}

func (a *Asm) pair(op string, load uint32, rt1, rt2 Reg, m Addr) {
	if !a.gp(op, rt1, rt2) || !a.same(op, rt1, rt2) {
		return
	}
	scale := uint(2)
	opc := uint32(0)
	if !rt1.Is32() {
		scale, opc = 3, 2
	}
	if load != 0 && rt1 == rt2 {
		a.fail(op, "both destinations are %v", rt1)
		return
	}
	a.pairAddr(op, opc<<30|load<<22|rt2.num()<<10|rt1.num(), scale, true, m)
}

// pairAddr adds the address m to w (opc, V, L, Rt2 and Rt fields) and emits
// it. scale is log2 of the size of one register; gpRt enables the check that
// writeback does not target a transfer register.
func (a *Asm) pairAddr(op string, w uint32, scale uint, gpRt bool, m Addr) {
	if !a.gpsp(op, m.base) || !a.is64(op, m.base) {
		return
	}
	var mode uint32
	switch m.kind {
	case addrOff:
		mode = 2
	case addrPre:
		mode = 3
	case addrPost:
		mode = 1
	default:
		a.fail(op, "address must be Off, PreIndex or PostIndex")
		return
	}
	if m.off&(1<<scale-1) != 0 || m.off>>scale < -64 || m.off>>scale > 63 {
		a.fail(op, "offset %d not a multiple of %d in range %d..%d", m.off, 1<<scale, -64<<scale, 63<<scale)
		return
	}
	if gpRt && mode != 2 && !m.base.isSP() && (w&31 == m.base.num() || w>>10&31 == m.base.num()) {
		a.fail(op, "writeback base %v is also a transfer register", m.base)
		return
	}
	a.emit(w | 0x28000000 | mode<<23 | (uint32(m.off>>scale)&0x7f)<<15 | m.base.num()<<5)
}

// LDP loads rt1, rt2 (both W or both X) from consecutive locations at m.
func (a *Asm) LDP(rt1, rt2 Reg, m Addr) { a.pair("LDP", 1, rt1, rt2, m) }

// STP stores rt1, rt2 (both W or both X) to consecutive locations at m.
func (a *Asm) STP(rt1, rt2 Reg, m Addr) { a.pair("STP", 0, rt1, rt2, m) }

// acquire/release: [rn] only.
func (a *Asm) acqrel(op string, base uint32, rt, rn Reg, wOnly bool) {
	if !a.gp(op, rt) || !a.gpsp(op, rn) || !a.is64(op, rn) {
		return
	}
	if wOnly && !a.is32(op, rt) {
		return
	}
	size := uint32(0)
	if !wOnly {
		size = 2 << 30
		if !rt.Is32() {
			size = 3 << 30
		}
	}
	a.emit(base | size | rn.num()<<5 | rt.num())
}

// LDARB rt (W) = byte at [rn], load-acquire.
func (a *Asm) LDARB(rt, rn Reg) { a.acqrel("LDARB", 0x08DFFC00, rt, rn, true) }

// LDARH rt (W) = halfword at [rn], load-acquire.
func (a *Asm) LDARH(rt, rn Reg) { a.acqrel("LDARH", 0x48DFFC00, rt, rn, true) }

// LDAR rt (W or X) = word/doubleword at [rn], load-acquire.
func (a *Asm) LDAR(rt, rn Reg) { a.acqrel("LDAR", 0x08DFFC00, rt, rn, false) }

// STLRB stores the low byte of rt (W) to [rn], store-release.
func (a *Asm) STLRB(rt, rn Reg) { a.acqrel("STLRB", 0x089FFC00, rt, rn, true) }

// STLRH stores the low halfword of rt (W) to [rn], store-release.
func (a *Asm) STLRH(rt, rn Reg) { a.acqrel("STLRH", 0x489FFC00, rt, rn, true) }

// STLR stores rt (W or X) to [rn], store-release.
func (a *Asm) STLR(rt, rn Reg) { a.acqrel("STLR", 0x089FFC00, rt, rn, false) }
