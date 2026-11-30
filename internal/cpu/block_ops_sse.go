package cpu

// Block ops of the SSE/SSE2 moves and bitwise logic (plan-jit.md J8a): the
// forms below of 0F 10/11/28/29/6E/6F/7E/7F/D6 and 0F 54..57/DB/DF/EB/EF,
// exactly as (*CPU).sse executes them (sse.go). Like the reference they
// never fault on alignment (MOVAPS/MOVDQA behave as the unaligned moves),
// never touch MXCSR or the flags, and legacy SSE has no state above bit 127.
//
// Fields: r is the XMM register of ModRM.reg, or the destination of a
// register form (the decoder swaps the store-direction forms); rm the source
// XMM register (general register for MovGX/MovXG); sz the bytes moved.

import "winemu/internal/mem"

// decodeSSE decodes the 0F-map opcode opc when it is one of the forms
// above; anything else stays a fallback.
func (d *decoder) decodeSSE(o *op, opc uint8) bool {
	pf := pNone
	switch {
	case d.rep == 0xF3:
		pf = pF3
	case d.rep == 0xF2:
		pf = pF2
	case d.p66:
		pf = p66
	}
	// full: a 16-byte move between r and r/m; dirStore: r/m is the destination
	full := func(dirStore bool) {
		o.sz = 16
		switch {
		case o.mem && dirStore:
			o.fn = opSseStore
		case o.mem:
			o.fn = opSseLoad
		default:
			if dirStore {
				o.r, o.rm = o.rm, o.r
			}
			o.fn = opSseMovRR
		}
	}
	gsz := uint8(4) // MOVD, or MOVQ with REX.W
	if d.rex&8 != 0 {
		gsz = 8
	}
	switch opc {
	case 0x10, 0x11: // MOVUPS/MOVUPD, MOVSS, MOVSD
		d.modrm(o, 0)
		if pf == pNone || pf == p66 {
			full(opc == 0x11)
			return true
		}
		o.sz = 4
		if pf == pF2 {
			o.sz = 8
		}
		switch {
		case o.mem && opc == 0x10: // the load zeroes the rest of the register
			o.fn = opSseLoad
		case o.mem:
			o.fn = opSseStore
		default: // register form: the rest of the destination is kept
			if opc == 0x11 {
				o.r, o.rm = o.rm, o.r
			}
			o.fn = opSseMovLowRR
		}
	case 0x28, 0x29: // MOVAPS/MOVAPD
		if pf != pNone && pf != p66 {
			return false
		}
		d.modrm(o, 0)
		full(opc == 0x29)
	case 0x6F, 0x7F: // MOVDQA, MOVDQU
		if pf != p66 && pf != pF3 {
			return false
		}
		d.modrm(o, 0)
		full(opc == 0x7F)
	case 0x6E: // MOVD/MOVQ xmm, r/m
		if pf != p66 {
			return false
		}
		d.modrm(o, 0)
		o.sz = gsz
		if o.mem {
			o.fn, o.sub = opSseLoad, 1
		} else {
			o.fn = opSseMovGX
		}
	case 0x7E:
		switch pf {
		case p66: // MOVD/MOVQ r/m, xmm
			d.modrm(o, 0)
			o.sz = gsz
			if o.mem {
				o.fn, o.sub = opSseStore, 1
			} else {
				o.fn = opSseMovXG
			}
		case pF3: // MOVQ xmm, xmm/m64
			d.modrm(o, 0)
			o.sz = 8
			if o.mem {
				o.fn = opSseLoad
			} else {
				o.fn = opSseMovqRR
			}
		default:
			return false
		}
	case 0xD6: // MOVQ xmm/m64, xmm
		if pf != p66 {
			return false
		}
		d.modrm(o, 0)
		o.sz = 8
		if o.mem {
			o.fn, o.sub = opSseStore, 1
		} else {
			o.r, o.rm = o.rm, o.r
			o.fn = opSseMovqRR
		}
	case 0x54, 0x55, 0x56, 0x57, 0xDB, 0xDF, 0xEB, 0xEF: // AND, ANDN, OR, XOR (PS/PD, P*)
		if opc < 0x58 && pf != pNone && pf != p66 || opc >= 0x58 && pf != p66 {
			return false
		}
		d.modrm(o, 0)
		o.sz = 16
		switch opc {
		case 0x54, 0xDB:
			o.sub = 0
		case 0x55, 0xDF:
			o.sub = 1
		case 0x56, 0xEB:
			o.sub = 2
		default:
			o.sub = 3
		}
		o.fn = opSseLogicRR
		if o.mem {
			o.fn = opSseLogicM
		}
	default:
		return d.decodeSSE2(o, opc, pf)
	}
	return true
}

// sseRead reads n bytes (4, 8 or 16) at a into the low bytes of v, as
// c.src does (Memory.Read); a cached private chunk is read directly, and a
// miss fills the load table as the scalar accessors do.
func (c *CPU) sseRead(a uint64, v *Vec, n uint8) {
	switch n {
	case 16:
		if a&(mem.ChunkSize-1) <= mem.ChunkSize-16 {
			if lo, ok := c.mc.Hit64(a); ok {
				if hi, ok := c.mc.Hit64(a + 8); ok {
					v.SetQ(0, lo)
					v.SetQ(1, hi)
					return
				}
			}
		}
	case 8:
		if x, ok := c.mc.Hit64(a); ok {
			v.SetQ(0, x)
			return
		}
	case 4:
		if x, ok := c.mc.Hit32(a); ok {
			v.SetD(0, x)
			return
		}
	}
	c.Mem.Read(a, v[:n])
	c.mc.FillLoad(c.Mem, a)
}

// sseWrite writes the low n bytes (4, 8 or 16) of v at a, as c.storeX does
// (Memory.Write); a chunk of the store table (never watched code, never
// journaled) is written directly, and a miss fills the table.
func (c *CPU) sseWrite(a uint64, v *Vec, n uint8) {
	switch n {
	case 16:
		// both halves lie in one chunk: the second hit follows from the first
		if a&(mem.ChunkSize-1) <= mem.ChunkSize-16 && c.mc.Put64(a, v.Q(0)) {
			if !c.mc.Put64(a+8, v.Q(1)) {
				c.mc.W64(c.Mem, a+8, v.Q(1))
			}
			return
		}
	case 8:
		if c.mc.Put64(a, v.Q(0)) {
			return
		}
	case 4:
		if c.mc.Put32(a, v.D(0)) {
			return
		}
	}
	c.Mem.Write(a, v[:n])
	c.mc.FillStore(c.Mem, a)
}

// MOVUPS/MOVAPS/MOVDQA/MOVDQU xmm, xmm (either direction).
func opSseMovRR(c *CPU, o *op) bool {
	c.X[o.r&15] = c.X[o.rm&15]
	return false
}

// MOVSS/MOVSD xmm, xmm: the low sz bytes; the rest of the destination stays.
func opSseMovLowRR(c *CPU, o *op) bool {
	s := c.X[o.rm&15]
	copy(c.X[o.r&15][:o.sz], s[:o.sz])
	return false
}

// MOVQ xmm, xmm (F3 0F 7E, 66 0F D6): the low quadword, zero-extended.
func opSseMovqRR(c *CPU, o *op) bool {
	var v Vec
	v.SetQ(0, c.X[o.rm&15].Q(0))
	c.X[o.r&15] = v
	return false
}

// MOVD/MOVQ xmm, r32/r64: zero-extended to 128 bits.
func opSseMovGX(c *CPU, o *op) bool {
	var v Vec
	if o.sz == 8 {
		v.SetQ(0, c.R[o.rm])
	} else {
		v.SetD(0, uint32(c.R[o.rm]))
	}
	c.X[o.r&15] = v
	return false
}

// MOVD/MOVQ r32/r64, xmm (MOVD zero-extends into the 64-bit register).
func opSseMovXG(c *CPU, o *op) bool {
	if o.sz == 8 {
		c.R[o.rm] = c.X[o.r&15].Q(0)
	} else {
		c.R[o.rm] = uint64(c.X[o.r&15].D(0))
	}
	return false
}

// ANDPS/ANDNPS/ORPS/XORPS (and PD), PAND/PANDN/POR/PXOR xmm, xmm: sub 0 AND,
// 1 ANDN (^dst & src), 2 OR, 3 XOR.
func opSseLogicRR(c *CPU, o *op) bool {
	d, s := &c.X[o.r&15], c.X[o.rm&15]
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

// xmm = the sz bytes at the EA, zero-extended to 128 bits: the 16-byte
// moves, MOVSS/MOVSD/MOVQ xmm, m (sub 0: Memory.Read, as c.src) and
// MOVD/MOVQ xmm, m32/m64 (sub 1: the scalar accessor, as rdRM).
func opSseLoad(c *CPU, o *op) bool {
	c.IP0 = o.ip
	a := c.opEA(o)
	var v Vec
	if o.sub == 1 {
		v.SetQ(0, c.rdMem(a, o.sz))
	} else {
		c.sseRead(a, &v, o.sz)
	}
	c.X[o.r&15] = v
	return false
}

// The sz bytes at the EA = the low bytes of xmm: the 16-byte moves,
// MOVSS/MOVSD m, xmm (sub 0: Memory.Write, as c.storeX) and MOVD/MOVQ
// m32/m64, xmm, MOVQ m64, xmm (sub 1: the scalar accessor, as wrRM / W64).
func opSseStore(c *CPU, o *op) bool {
	c.IP0 = o.ip
	a := c.opEA(o)
	d := &c.X[o.r&15]
	if o.sub == 1 {
		if o.sz == 8 {
			c.wrMem(a, 8, d.Q(0))
		} else {
			c.wrMem(a, 4, uint64(d.D(0)))
		}
	} else {
		c.sseWrite(a, d, o.sz)
	}
	return c.stored(o)
}
