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
// The floating-point instructions: the reference computes them exactly
// under MXCSR (fpx.go: rounding control, DAZ, FTZ, the status flags,
// unmasked exceptions). The handlers here use the host's IEEE arithmetic
// only where that and PE are the reference's whole effect — default control
// bits and an operation that raises no other flag (CPU.FPExact, plain64,
// fastResult64); PE they set themselves — and run the instruction on the
// reference otherwise
// (opFallback, as the locked ops do: not ext). COMIS and UCOMIS set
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

// arith64 is the host's op on the float64 bits a and b; false: not x86's
// whole effect but for PE (fpx.go).
func arith64(op uint8, a, b uint64) (uint64, bool) {
	if !plain64(a) || !plain64(b) {
		return 0, false
	}
	r := math.Float64bits(farith(op, math.Float64frombits(a), math.Float64frombits(b)))
	return r, fastResult64(op, a, b, r)
}

// arith32 is arith64 for float32 bits.
func arith32(op uint8, a, b uint32) (uint32, bool) {
	if !plain32(a) || !plain32(b) {
		return 0, false
	}
	r := math.Float32bits(farith32(op, math.Float32frombits(a), math.Float32frombits(b)))
	return r, fastResult32(op, a, b, r)
}

// inexact64 reports whether r, arith64's result of op on a and b, is
// inexact (PE), from the residual of the operation; ok false: the residual
// could be tiny itself (the reference decides).
func inexact64(op uint8, a, b, r uint64) (inexact, ok bool) {
	x, y, v := math.Float64frombits(a), math.Float64frombits(b), math.Float64frombits(r)
	switch op {
	case 0x58:
		return inexactSum(x, y, v), true
	case 0x5C:
		return inexactSum(x, -y, v), true
	case 0x59:
		return math.FMA(x, y, -v) != 0, r<<1 == 0 || r>>52&0x7FF >= resExp64 // a zero product is a zero operand's
	case 0x5E:
		return math.FMA(v, y, -x) != 0, a<<1 == 0 || a>>52&0x7FF >= resExp64
	}
	return false, true // MIN, MAX
}

// inexact32 is inexact64 for float32 bits; their products are exact in
// float64.
func inexact32(op uint8, a, b, r uint32) bool {
	x, y, v := math.Float32frombits(a), math.Float32frombits(b), math.Float32frombits(r)
	switch op {
	case 0x58:
		return inexactSum32(x, y, v)
	case 0x5C:
		return inexactSum32(x, -y, v)
	case 0x59:
		return float64(v) != float64(x)*float64(y)
	case 0x5E:
		return float64(v)*float64(y) != float64(x)
	}
	return false
}

// ADD/MUL/SUB/MIN/DIV/MAX PS, PD, SS, SD (sub: the opcode 58..5F): the
// host's arithmetic where it is x86's whole effect, else the reference.
// While PE is clear the handler finds out whether to set it.
func opSseArith(c *CPU, o *op) bool {
	if c.FPExact() {
		return opFallback(c, o)
	}
	s := c.sseSrc(o, o.sz)
	d := &c.X[o.r&15]
	pe := c.MXCSR&mxPE == 0
	switch o.imm {
	case pF2:
		a, b := d.Q(0), s.Q(0)
		r, ok := arith64(o.sub, a, b)
		if ok && pe {
			pe, ok = inexact64(o.sub, a, b, r)
		}
		if !ok {
			return opFallback(c, o)
		}
		d.SetQ(0, r)
	case pF3:
		a, b := d.D(0), s.D(0)
		r, ok := arith32(o.sub, a, b)
		if !ok {
			return opFallback(c, o)
		}
		pe = pe && inexact32(o.sub, a, b, r)
		d.SetD(0, r)
	case p66:
		var r [2]uint64
		ix := false
		for i := range r {
			a, b := d.Q(i), s.Q(i)
			v, ok := arith64(o.sub, a, b)
			if ok && pe {
				var i0 bool
				i0, ok = inexact64(o.sub, a, b, v)
				ix = ix || i0
			}
			if !ok {
				return opFallback(c, o)
			}
			r[i] = v
		}
		d.SetQ(0, r[0])
		d.SetQ(1, r[1])
		pe = ix
	default:
		var r [4]uint32
		ix := false
		for i := range r {
			a, b := d.D(i), s.D(i)
			v, ok := arith32(o.sub, a, b)
			if !ok {
				return opFallback(c, o)
			}
			ix = ix || pe && inexact32(o.sub, a, b, v)
			r[i] = v
		}
		for i, v := range r {
			d.SetD(i, v)
		}
		pe = ix
	}
	if pe {
		c.MXCSR |= mxPE
	}
	return false
}

// UCOMISS/COMISS (sz 4), UCOMISD/COMISD (sz 8): the flags, eagerly. A
// denormal, infinite or NaN operand goes to the reference (DE, IE).
func opSseComis(c *CPU, o *op) bool {
	if c.FPExact() {
		return opFallback(c, o)
	}
	s := c.sseSrc(o, o.sz)
	d := &c.X[o.r&15]
	var a, b float64
	if o.sz == 8 {
		if !plain64(d.Q(0)) || !plain64(s.Q(0)) {
			return opFallback(c, o)
		}
		a, b = d.F64(0), s.F64(0)
	} else {
		if !plain32(d.D(0)) || !plain32(s.D(0)) {
			return opFallback(c, o)
		}
		a, b = float64(d.F32(0)), float64(s.F32(0))
	}
	c.lf.kind = lfNone // fcomi writes every arithmetic flag
	c.fcomi(a, b)
	return false
}

// inexactInt reports whether f, the conversion of v, is not v (PE). 2^63
// is tested apart: the conversion back would not be defined.
func inexactInt(v int64, f float64) bool { return f == 1<<63 || int64(f) != v }

// CVTSI2SS (imm pF3) / CVTSI2SD (pF2) xmm, r/m32 or r/m64 (sz): PE at most.
func opSseCvtIF(c *CPU, o *op) bool {
	if c.FPExact() {
		return opFallback(c, o)
	}
	var iv uint64
	if o.mem {
		c.IP0 = o.ip
		iv = c.rdMem(c.opEA(o), o.sz)
	} else {
		iv = c.R[o.rm]
	}
	v := int64(iv)
	if o.sz != 8 {
		v = int64(int32(iv))
	}
	d := &c.X[o.r&15]
	var f float64
	if o.imm == pF3 {
		f32 := float32(v)
		d.SetF32(0, f32)
		f = float64(f32)
	} else {
		f = float64(v)
		d.SetF64(0, f)
	}
	if c.MXCSR&mxPE == 0 && inexactInt(v, f) {
		c.MXCSR |= mxPE
	}
	return false
}

// CVTTSS2SI/CVTTSD2SI (sub bit 0 clear: truncation), CVTSS2SI/CVTSD2SI
// (round to nearest here) r32 or r64 (sub bit 1), xmm/m32 or xmm/m64: PE at
// most, unless the result is the integer indefinite (IE: the reference).
func opSseCvtFI(c *CPU, o *op) bool {
	if c.FPExact() {
		return opFallback(c, o)
	}
	s := c.sseSrc(o, o.sz)
	var v float64
	if o.imm == pF3 {
		v = float64(s.F32(0))
	} else {
		v = s.F64(0)
	}
	n := math.Trunc(v)
	if o.sub&1 != 0 {
		n = math.RoundToEven(v)
	}
	r := uint64(cvtI32(n))
	if o.sub&2 != 0 {
		r = cvtI64(n)
	}
	if r == 1<<31 || r == 1<<63 {
		return opFallback(c, o)
	}
	c.R[o.r] = r
	if n != v {
		c.MXCSR |= mxPE
	}
	return false
}

// The conversions of 0F 5A, 5B and E6 (sub: the opcode): CVTDQ2PD is exact
// and CVTDQ2PS raises PE at most; the others are left to the reference.
func opSseCvt(c *CPU, o *op) bool {
	switch {
	case o.sub == 0xE6 && o.imm == pF3: // CVTDQ2PD
		s := c.sseSrc(o, o.sz)
		var r Vec
		r.SetF64(0, float64(int32(s.D(0))))
		r.SetF64(1, float64(int32(s.D(1))))
		c.X[o.r&15] = r
		return false
	case o.sub == 0x5B && o.imm == pNone && !c.FPExact(): // CVTDQ2PS
		s := c.sseSrc(o, o.sz)
		d := &c.X[o.r&15]
		for i := 0; i < 4; i++ {
			v := int32(s.D(i))
			f := float32(v)
			d.SetF32(i, f)
			if inexactInt(int64(v), float64(f)) {
				c.MXCSR |= mxPE
			}
		}
		return false
	}
	return opFallback(c, o)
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
