package cpu

// MMX: the instructions of MMX, SSE, SSE2 and SSSE3 that operate on the MMX
// registers. MMn is the significand of the physical x87 register n (FPU.MM);
// every instruction that accesses an MMX register sets TOP to 0 and all tags
// to valid, EMMS empties them. There are no MMX handlers in the block engine
// and the JIT: these are fallback ops.
//
// A fault leaves everything as it was: the state changes (setMM, mmxState)
// come after the last memory access of an instruction.

import "math"

// mmxValid is, like ssePfxValid, the set of mandatory prefixes with which an
// opcode of the 0F map is an instruction on MMX registers.
var mmxValid = func() (v [256]uint8) {
	for _, r := range [][2]int{{0x60, 0x6B}, {0x6E, 0x77}, {0x7E, 0x7F}, {0xC4, 0xC5}, {0xD1, 0xD5},
		{0xD7, 0xE5}, {0xE7, 0xEF}, {0xF1, 0xFE}} {
		for op := r[0]; op <= r[1]; op++ {
			v[op] = mNone
		}
	}
	v[0x2A] = mNone | m66                   // CVTPI2PS, CVTPI2PD
	v[0x2C], v[0x2D] = mNone|m66, mNone|m66 // CVT(T)PS2PI, CVT(T)PD2PI
	v[0xD6] = mF3 | mF2                     // MOVQ2DQ, MOVDQ2Q
	return
}()

// MM returns MMX register i.
func (c *CPU) MM(i int) uint64 {
	b := c.FPU.reg80(i & 7)
	return le.Uint64(b[:])
}

// SetMM writes MMX register i as an MMX instruction does.
func (c *CPU) SetMM(i int, v uint64) {
	f := &c.FPU
	f.Regs[i&7] = math.Float64frombits(v)
	f.MM |= 1 << (i & 7)
	c.mmxState()
}

// mmxState is the transition from x87 to MMX.
func (c *CPU) mmxState() {
	c.FPU.Top = 0
	c.FPU.Valid = [8]bool{true, true, true, true, true, true, true, true}
}

// mmxSrc reads the mm/m64 operand.
func (c *CPU) mmxSrc() uint64 {
	if c.isMem {
		return c.rdMem(c.ea, 8)
	}
	return c.MM(int(c.rm))
}

func (c *CPU) mmxRegOnly() {
	if c.isMem {
		c.ud()
	}
}

func (c *CPU) mmx(op uint8, pf int) {
	switch op {
	case 0x77: // EMMS has no ModRM byte
		c.FPU.Top = 0
		c.FPU.Valid = [8]bool{}
		return
	case 0x70, 0x71, 0x72, 0x73, 0xC4, 0xC5:
		c.decodeModRM(1)
	default:
		c.decodeModRM(0)
	}
	reg, rm := int(c.reg&7), int(c.rm&7)
	switch op {
	case 0x2A, 0x2C, 0x2D:
		c.mmxCvt(op, pf)
	case 0x6E: // MOVD/MOVQ mm, r/m
		sz := uint8(4)
		if c.rex&8 != 0 {
			sz = 8
		}
		c.SetMM(reg, c.rdRM(sz))
	case 0x7E: // MOVD/MOVQ r/m, mm
		sz := uint8(4)
		if c.rex&8 != 0 {
			sz = 8
		}
		c.wrRM(sz, c.MM(reg)&sizeMask[sz])
		c.mmxState()
	case 0x6F:
		c.SetMM(reg, c.mmxSrc())
	case 0x7F, 0xE7: // MOVQ mm/m64, mm; MOVNTQ: memory only
		if c.isMem {
			c.wrMem(c.ea, 8, c.MM(reg))
			c.mmxState()
		} else if op == 0xE7 {
			c.ud()
		} else {
			c.SetMM(rm, c.MM(reg))
		}
	case 0x70: // PSHUFW
		s, imm := c.mmxSrc(), c.f8()
		var r uint64
		for i := range 4 {
			r |= s >> (imm >> (2 * i) & 3 * 16) & 0xFFFF << (16 * i)
		}
		c.SetMM(reg, r)
	case 0x71, 0x72, 0x73: // shift by immediate (dest is rm)
		c.mmxRegOnly()
		n := uint64(c.f8())
		x := mmVec(c.MM(rm))
		w := 16 << (op - 0x71)
		switch r := c.reg & 7; {
		case r == 2:
			x = vshr(&x, w, n, false)
		case r == 4 && w != 64:
			x = vshr(&x, w, n, true)
		case r == 6:
			x = vshl(&x, w, n)
		default:
			c.ud()
		}
		c.SetMM(rm, x.Q(0))
	case 0xC4: // PINSRW
		v := c.rdRM(2)
		sh := c.f8() & 3 * 16
		c.SetMM(reg, c.MM(reg)&^(0xFFFF<<sh)|v<<sh)
	case 0xC5: // PEXTRW r32, mm
		c.mmxRegOnly()
		c.R[c.reg] = c.MM(rm) >> (c.f8() & 3 * 16) & 0xFFFF
		c.mmxState()
	case 0xD6:
		c.mmxRegOnly()
		if pf == pF3 { // MOVQ2DQ xmm, mm
			c.X[c.reg] = mmVec(c.MM(rm))
			c.mmxState()
		} else { // MOVDQ2Q mm, xmm
			c.SetMM(reg, c.X[c.rm].Q(0))
		}
	case 0xD7: // PMOVMSKB r32, mm
		c.mmxRegOnly()
		s := mmVec(c.MM(rm))
		var m uint64
		for i := range 8 {
			m |= uint64(s[i]>>7) << i
		}
		c.R[c.reg] = m
		c.mmxState()
	case 0xF7: // MASKMOVQ
		c.mmxRegOnly()
		a, s, di := mmVec(c.MM(reg)), mmVec(c.MM(rm)), c.R[RDI]
		for i := range 8 {
			if s[i]&0x80 != 0 {
				ea := di + uint64(i)
				if c.ad32 {
					ea &= 0xFFFFFFFF
				}
				c.wrMem(ea+c.segB, 1, uint64(a[i]))
			}
		}
		c.mmxState()
	case 0x60, 0x61, 0x62: // PUNPCKL mm, mm/m32
		var s Vec
		if c.isMem {
			s.SetD(0, uint32(c.rdMem(c.ea, 4)))
		} else {
			s = mmVec(c.MM(rm))
		}
		a := mmVec(c.MM(reg))
		r := c.sseInt(op, &a, &s)
		c.SetMM(reg, r.Q(0))
	case 0x68, 0x69, 0x6A: // PUNPCKH: the upper half of the 128-bit PUNPCKL
		a, s := mmVec(c.MM(reg)), mmVec(c.mmxSrc())
		r := c.sseInt(op-8, &a, &s)
		c.SetMM(reg, r.Q(1))
	case 0x63, 0x67, 0x6B: // PACK: of the two operands side by side
		var a Vec
		a.SetQ(0, c.MM(reg))
		a.SetQ(1, c.mmxSrc())
		r := c.sseInt(op, &a, &a)
		c.SetMM(reg, r.Q(0))
	default: // the lower half of the 128-bit instruction
		a, s := mmVec(c.MM(reg)), mmVec(c.mmxSrc())
		var r Vec
		switch op {
		case 0xDB:
			r.SetQ(0, a.Q(0)&s.Q(0))
		case 0xDF:
			r.SetQ(0, ^a.Q(0)&s.Q(0))
		case 0xEB:
			r.SetQ(0, a.Q(0)|s.Q(0))
		case 0xEF:
			r.SetQ(0, a.Q(0)^s.Q(0))
		default:
			r = c.sseInt(op, &a, &s)
		}
		c.SetMM(reg, r.Q(0))
	}
}

// mmVec is the MMX value v as the lower half of a vector.
func mmVec(v uint64) (r Vec) {
	r.SetQ(0, v)
	return
}

// mmxCvt executes CVTPI2PS/PD (2A), CVTTPS2PI/CVTTPD2PI (2C) and
// CVTPS2PI/CVTPD2PI (2D).
func (c *CPU) mmxCvt(op uint8, pf int) {
	mx := c.MXCSR
	e := elemsOf(pf)
	var fl uint32
	if op == 0x2A {
		s := mmVec(c.mmxSrc())
		r := c.X[c.reg]
		for i := range 2 {
			v, f := e.f.fromInt(int64(int32(s.D(i))), mx)
			fl |= f
			e.set(&r, i, v)
		}
		c.fpDone(fl)
		c.X[c.reg] = r
		if pf == pNone || !c.isMem { // CVTPI2PD xmm, m64 accesses no MMX register
			c.mmxState()
		}
		return
	}
	rc := mx >> 13 & 3
	if op == 0x2C {
		rc = 3
	}
	s := c.src(e.w / e.n * 2)
	var r Vec
	for i := range 2 {
		v, f := e.f.toInt(e.get(&s, i), mx, rc, false)
		fl |= f
		r.SetD(i, uint32(v))
	}
	c.fpDone(fl)
	c.SetMM(int(c.reg), r.Q(0))
}

// mmx38Valid reports whether 0F 38 op without a prefix is an (SSSE3)
// instruction on MMX registers.
func mmx38Valid(op uint8) bool { return op <= 0x0B || op >= 0x1C && op <= 0x1E }

func (c *CPU) mmx38(op uint8) {
	c.decodeModRM(0)
	reg := int(c.reg & 7)
	sq := c.mmxSrc()
	a, s := mmVec(c.MM(reg)), mmVec(sq)
	var r Vec
	switch op {
	case 0x00: // PSHUFB
		for i := range 8 {
			if s[i]&0x80 == 0 {
				r[i] = a[s[i]&7]
			}
		}
	case 0x01, 0x02, 0x03, 0x05, 0x06, 0x07: // PHADD/PHSUB: neighbours of the operands side by side
		a.SetQ(1, sq)
		if op == 0x02 || op == 0x06 {
			for i := range 2 {
				x, y := a.D(2*i), a.D(2*i+1)
				if op == 0x06 {
					y = -y
				}
				r.SetD(i, x+y)
			}
			break
		}
		for i := range 4 {
			x, y := int32(int16(a.W(2*i))), int32(int16(a.W(2*i+1)))
			if op >= 0x05 {
				y = -y
			}
			if op&3 == 3 { // saturated
				r.SetW(i, satSW(x+y))
			} else {
				r.SetW(i, uint16(x+y))
			}
		}
	case 0x04: // PMADDUBSW
		for i := range 4 {
			r.SetW(i, satSW(int32(a[2*i])*int32(int8(s[2*i]))+int32(a[2*i+1])*int32(int8(s[2*i+1]))))
		}
	case 0x08, 0x1C: // PSIGNB, PABSB: |s| is s with the sign of s
		if op == 0x1C {
			a = s
		}
		r = mapB(&a, &s, func(x, y uint8) uint8 { return x * uint8(sign(int32(int8(y)))) })
	case 0x09, 0x1D:
		if op == 0x1D {
			a = s
		}
		r = mapW(&a, &s, func(x, y uint16) uint16 { return x * uint16(sign(int32(int16(y)))) })
	case 0x0A, 0x1E:
		if op == 0x1E {
			a = s
		}
		r = mapD(&a, &s, func(x, y uint32) uint32 { return x * uint32(sign(int32(y))) })
	case 0x0B: // PMULHRSW
		r = mapW(&a, &s, func(x, y uint16) uint16 {
			return uint16((((int32(int16(x)) * int32(int16(y))) >> 14) + 1) >> 1)
		})
	}
	c.SetMM(reg, r.Q(0))
}

func sign(v int32) int32 {
	switch {
	case v > 0:
		return 1
	case v < 0:
		return -1
	}
	return 0
}

// mmxPalignr is PALIGNR mm, mm/m64, imm8 (0F 3A 0F).
func (c *CPU) mmxPalignr() {
	c.decodeModRM(1)
	var v Vec
	v.SetQ(0, c.mmxSrc())
	v.SetQ(1, c.MM(int(c.reg)))
	r := byteShiftR(&v, int(c.f8()))
	c.SetMM(int(c.reg), r.Q(0))
}
