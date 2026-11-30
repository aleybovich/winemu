package cpu

// Block ops of the next SSE/SSE2 instructions (plan-jit.md J8b): scalar and
// packed floating-point arithmetic, COMIS/UCOMIS, the conversions, the
// integer operations of sseInt, PMOVMSKB, PSHUFD/PSHUFLW/PSHUFHW, the
// immediate shifts and the memory forms of the bitwise logic, exactly as
// (*CPU).sse executes them (sse.go): every handler calls the reference's own
// helpers (farith, farith32, fcomi, cvtI32, cvtI64, rcRound, sseInt, vshl,
// vshr, ...) on the operands the reference reads, in its order (the source
// operand is read, and may fault, before anything is written).
//
// What the reference does, and so these handlers: arithmetic is the host's
// IEEE arithmetic in round-to-nearest with x86 NaN results (nanResult*);
// MXCSR is never written (no exception flags) and only its rounding control
// is read, by the conversions to integer that round (CVTSD2SI, CVTSS2SI,
// CVTPS2DQ, CVTPD2DQ: rcRound); DAZ/FTZ are ignored; COMIS and UCOMIS set
// ZF/PF/CF and clear OF/SF/AF (fcomi), which replaces any pending lazy
// flag record; a memory operand is read with the width the reference reads,
// which is the width of the x86 operand (m64 for CVTPS2PD and CVTDQ2PD, whose
// source is the low half of an XMM register: nothing beyond those 8 bytes is
// touched, so the operand may end at the last byte of a mapped page).
//
// Fields: r is the XMM register of ModRM.reg (the general register for
// CvtFI and Pmovmskb), rm the source XMM register (general register for
// CvtIF; the shifted register for ShiftI); sz the bytes read from memory;
// pf (the mandatory prefix class) is in imm, except for Shuf (sub) whose
// imm is the immediate byte.

import "math"

// sseIntOps is the set of 66 0F opcodes executed by sseInt without reading
// the reference's decode state (not PMOVMSKB, MASKMOVDQU, 0F E6).
var sseIntOps = func() (m [256]bool) {
	for _, o := range []uint8{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D,
		0x74, 0x75, 0x76, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD8, 0xD9, 0xDA, 0xDC, 0xDD, 0xDE,
		0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE8, 0xE9, 0xEA, 0xEC, 0xED, 0xEE,
		0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE} {
		m[o] = true
	}
	return
}()

// decodeSSE2 decodes the 0F-map opcode opc with prefix class pf when it is
// one of the forms of this file; anything else stays a fallback.
func (d *decoder) decodeSSE2(o *op, opc uint8, pf int) bool {
	o.imm = uint64(pf)
	scalar := func() uint8 { // the memory width of a PS/PD/SS/SD operand
		switch pf {
		case pF3:
			return 4
		case pF2:
			return 8
		}
		return 16
	}
	switch opc {
	case 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F:
		d.modrm(o, 0)
		o.sz, o.sub, o.fn = scalar(), opc, opSseArith
	case 0x2E, 0x2F: // UCOMISS/COMISS, UCOMISD/COMISD
		if pf != pNone && pf != p66 {
			return false
		}
		d.modrm(o, 0)
		o.sz = 4
		if pf == p66 {
			o.sz = 8
		}
		o.fn = opSseComis
	case 0x2A: // CVTSI2SS/SD
		if pf != pF3 && pf != pF2 {
			return false
		}
		d.modrm(o, 0)
		o.sz = 4
		if d.rex&8 != 0 {
			o.sz = 8
		}
		o.fn = opSseCvtIF
	case 0x2C, 0x2D: // CVTTSS2SI/CVTTSD2SI, CVTSS2SI/CVTSD2SI
		if pf != pF3 && pf != pF2 {
			return false
		}
		d.modrm(o, 0)
		o.sz, o.sub = scalar(), opc&1
		if d.rex&8 != 0 {
			o.sub |= 2
		}
		o.fn = opSseCvtFI
	case 0x5A: // CVTPS2PD, CVTPD2PS, CVTSS2SD, CVTSD2SS
		d.modrm(o, 0)
		o.sz = scalar()
		if pf == pNone {
			o.sz = 8
		}
		o.sub, o.fn = opc, opSseCvt
	case 0x5B: // CVTDQ2PS, CVTPS2DQ, CVTTPS2DQ
		if pf == pF2 {
			return false
		}
		d.modrm(o, 0)
		o.sz, o.sub, o.fn = 16, opc, opSseCvt
	case 0xE6: // CVTTPD2DQ, CVTPD2DQ, CVTDQ2PD
		if pf == pNone {
			return false
		}
		d.modrm(o, 0)
		o.sz, o.sub, o.fn = 16, opc, opSseCvt
		if pf == pF3 { // CVTDQ2PD xmm, xmm/m64: two doublewords
			o.sz = 8
		}
	case 0xD7: // PMOVMSKB r32, xmm
		if pf != p66 {
			return false
		}
		d.modrm(o, 0)
		if o.mem {
			return false
		}
		o.fn = opSsePmovmskb
	case 0x70: // PSHUFD, PSHUFHW, PSHUFLW
		if pf == pNone {
			return false
		}
		d.modrm(o, 1)
		o.sz, o.sub, o.imm, o.fn = 16, uint8(pf), uint64(d.u8()), opSseShuf
	case 0x71, 0x72, 0x73: // PSRLx/PSRAx/PSLLx xmm, imm8; PSRLDQ/PSLLDQ
		if pf != p66 {
			return false
		}
		d.modrm(o, 1)
		if o.mem {
			return false
		}
		switch o.r & 7 {
		case 2, 6:
		case 4:
			if opc == 0x73 {
				return false
			}
		case 3, 7:
			if opc != 0x73 {
				return false
			}
		default:
			return false
		}
		o.r &= 7
		o.sub, o.imm, o.fn = opc, uint64(d.u8()), opSseShiftI
	default:
		if pf != p66 || !sseIntOps[opc] {
			return false
		}
		d.modrm(o, 0)
		o.sz, o.sub, o.fn = 16, opc, opSseInt
	}
	return true
}

// sseSrc is the xmm/m operand of o, n bytes of memory (as c.src).
func (c *CPU) sseSrc(o *op, n uint8) (v Vec) {
	if !o.mem {
		return c.X[o.rm&15]
	}
	c.IP0 = o.ip
	c.sseRead(c.opEA(o), &v, n)
	return v
}

// ADD/MUL/SUB/MIN/DIV/MAX PS, PD, SS, SD (sub: the opcode 58..5F).
func opSseArith(c *CPU, o *op) bool {
	s := c.sseSrc(o, o.sz)
	d := &c.X[o.r&15]
	switch o.imm {
	case pNone:
		for i := 0; i < 4; i++ {
			d.SetF32(i, farith32(o.sub, d.F32(i), s.F32(i)))
		}
	case p66:
		for i := 0; i < 2; i++ {
			d.SetF64(i, farith(o.sub, d.F64(i), s.F64(i)))
		}
	case pF3:
		d.SetF32(0, farith32(o.sub, d.F32(0), s.F32(0)))
	default:
		d.SetF64(0, farith(o.sub, d.F64(0), s.F64(0)))
	}
	return false
}

// UCOMISS/COMISS (sz 4), UCOMISD/COMISD (sz 8): the flags, eagerly.
func opSseComis(c *CPU, o *op) bool {
	s := c.sseSrc(o, o.sz)
	d := &c.X[o.r&15]
	var a, b float64
	if o.sz == 8 {
		a, b = d.F64(0), s.F64(0)
	} else {
		a, b = float64(d.F32(0)), float64(s.F32(0))
	}
	c.lf.kind = lfNone // fcomi writes every arithmetic flag
	c.fcomi(a, b)
	return false
}

// CVTSI2SS (imm pF3) / CVTSI2SD (pF2) xmm, r/m32 or r/m64 (sz).
func opSseCvtIF(c *CPU, o *op) bool {
	var iv uint64
	if o.mem {
		c.IP0 = o.ip
		iv = c.rdMem(c.opEA(o), o.sz)
	} else {
		iv = c.R[o.rm]
	}
	d := &c.X[o.r&15]
	switch {
	case o.imm == pF3 && o.sz == 8:
		d.SetF32(0, float32(int64(iv)))
	case o.imm == pF3:
		d.SetF32(0, float32(int32(iv)))
	case o.sz == 8:
		d.SetF64(0, float64(int64(iv)))
	default:
		d.SetF64(0, float64(int32(iv)))
	}
	return false
}

// CVTTSS2SI/CVTTSD2SI (sub bit 0 clear: truncation), CVTSS2SI/CVTSD2SI
// (MXCSR rounding control) r32 or r64 (sub bit 1), xmm/m32 or xmm/m64.
func opSseCvtFI(c *CPU, o *op) bool {
	s := c.sseSrc(o, o.sz)
	var v float64
	if o.imm == pF3 {
		v = float64(s.F32(0))
	} else {
		v = s.F64(0)
	}
	if o.sub&1 == 0 {
		v = math.Trunc(v)
	} else {
		v = c.rcRound(v)
	}
	if o.sub&2 != 0 {
		c.R[o.r] = cvtI64(v)
	} else {
		c.R[o.r] = uint64(cvtI32(v))
	}
	return false
}

// The conversions of 0F 5A, 5B and E6 (sub: the opcode).
func opSseCvt(c *CPU, o *op) bool {
	s := c.sseSrc(o, o.sz)
	d := &c.X[o.r&15]
	switch o.sub {
	case 0x5A:
		switch o.imm {
		case pNone: // CVTPS2PD
			a, b := s.F32(0), s.F32(1)
			d.SetF64(0, float64(a))
			d.SetF64(1, float64(b))
		case p66: // CVTPD2PS
			a, b := s.F64(0), s.F64(1)
			d.SetF32(0, float32(a))
			d.SetF32(1, float32(b))
			d.SetQ(1, 0)
		case pF3:
			d.SetF64(0, float64(s.F32(0)))
		default:
			d.SetF32(0, float32(s.F64(0)))
		}
	case 0x5B:
		for i := 0; i < 4; i++ {
			switch o.imm {
			case pNone:
				d.SetF32(i, float32(int32(s.D(i))))
			case p66:
				d.SetD(i, cvtI32(c.rcRound(float64(s.F32(i)))))
			default:
				d.SetD(i, cvtI32(math.Trunc(float64(s.F32(i)))))
			}
		}
	default: // 0xE6
		var r Vec
		switch o.imm {
		case p66: // CVTTPD2DQ
			r.SetD(0, cvtI32(math.Trunc(s.F64(0))))
			r.SetD(1, cvtI32(math.Trunc(s.F64(1))))
		case pF2: // CVTPD2DQ
			r.SetD(0, cvtI32(c.rcRound(s.F64(0))))
			r.SetD(1, cvtI32(c.rcRound(s.F64(1))))
		default: // CVTDQ2PD
			r.SetF64(0, float64(int32(s.D(0))))
			r.SetF64(1, float64(int32(s.D(1))))
		}
		*d = r
	}
	return false
}

// The 66 0F integer operations of sseIntOps (sub: the opcode).
func opSseInt(c *CPU, o *op) bool {
	s := c.sseSrc(o, 16)
	d := &c.X[o.r&15]
	a := *d
	switch o.sub { // the hot ones without sseInt's closures
	case 0x60: // PUNPCKLBW
		var r Vec
		for i := 0; i < 8; i++ {
			r[2*i], r[2*i+1] = a[i], s[i]
		}
		*d = r
	case 0x74: // PCMPEQB
		var r Vec
		for i := range r {
			if a[i] == s[i] {
				r[i] = 0xFF
			}
		}
		*d = r
	default:
		*d = c.sseInt(o.sub, &a, &s)
	}
	return false
}

// PMOVMSKB r32, xmm.
func opSsePmovmskb(c *CPU, o *op) bool {
	s := &c.X[o.rm&15]
	var m uint64
	for i := 0; i < 16; i++ {
		m |= uint64(s[i]>>7) << i
	}
	c.R[o.r] = m
	return false
}

// PSHUFD (sub p66), PSHUFHW (pF3), PSHUFLW (pF2) xmm, xmm/m128, imm8.
func opSseShuf(c *CPU, o *op) bool {
	s := c.sseSrc(o, 16)
	imm := uint8(o.imm)
	var r Vec
	switch o.sub {
	case p66:
		for i := 0; i < 4; i++ {
			r.SetD(i, s.D(int(imm>>(2*i))&3))
		}
	case pF3:
		r.SetQ(0, s.Q(0))
		for i := 0; i < 4; i++ {
			r.SetW(4+i, s.W(4+int(imm>>(2*i))&3))
		}
	default:
		r.SetQ(1, s.Q(1))
		for i := 0; i < 4; i++ {
			r.SetW(i, s.W(int(imm>>(2*i))&3))
		}
	}
	c.X[o.r&15] = r
	return false
}

// 66 0F 71/72/73 /2 /4 /6 (and 73 /3 /7) xmm, imm8: sub the opcode, r the
// ModRM.reg field (0..7), rm the register shifted.
func opSseShiftI(c *CPU, o *op) bool {
	n := o.imm
	x := &c.X[o.rm&15]
	w := 16 << (o.sub - 0x71)
	switch o.r {
	case 2:
		*x = vshr(x, w, n, false)
	case 4:
		*x = vshr(x, w, n, true)
	case 6:
		*x = vshl(x, w, n)
	case 3:
		*x = byteShiftR(x, int(n))
	default:
		*x = byteShiftL(x, int(n))
	}
	return false
}

// ANDPS/ANDNPS/ORPS/XORPS (and PD), PAND/PANDN/POR/PXOR xmm, m128: sub as
// opSseLogicRR.
func opSseLogicM(c *CPU, o *op) bool {
	s := c.sseSrc(o, 16)
	d := &c.X[o.r&15]
	a0, a1, s0, s1 := d.Q(0), d.Q(1), s.Q(0), s.Q(1)
	switch o.sub {
	case 0:
		a0, a1 = a0&s0, a1&s1
	case 1:
		a0, a1 = ^a0&s0, ^a1&s1
	case 2:
		a0, a1 = a0|s0, a1|s1
	default:
		a0, a1 = a0^s0, a1^s1
	}
	d.SetQ(0, a0)
	d.SetQ(1, a1)
	return false
}
