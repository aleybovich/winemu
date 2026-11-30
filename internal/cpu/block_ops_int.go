package cpu

// Integer handlers for the measured fallback mix (plan J2e2): group 3
// MUL/IMUL/DIV/IDIV, bit tests, bit scans/counts, BSWAP, XCHG, MOVBE, CRC32,
// CMPXCHG, XADD and LOCK-prefixed read-modify-write forms. Each mirrors its
// exec1/exec0F/sse38 path (exec.go group3, exec0f.go, sse.go sse38) in the
// same order of side effects.

import (
	"hash/crc32"
	"math/bits"
)

// --- group 3: MUL, IMUL, DIV, IDIV (o.sub = ModRM.reg 4..7)

// mulDiv is the /4../7 arm of CPU.group3 with the operand already read.
func (c *CPU) mulDiv(sub uint8, v uint64, s uint8) {
	switch sub {
	case 4: // MUL
		switch s {
		case 1:
			r := (c.R[RAX] & 0xFF) * v
			c.setR(RAX, 0, 2, r)
			ovf := r>>8 != 0
			c.setFlags(ovf, ovf, false, r, 1)
		case 8:
			hi, lo := bits.Mul64(c.R[RAX], v)
			c.R[RAX], c.R[RDX] = lo, hi
			c.setFlags(hi != 0, hi != 0, false, lo, 8)
		default:
			r := c.getR(RAX, 0, s) * v
			lo, hi := r&sizeMask[s], r>>(8*s)
			c.setR(RAX, 0, s, lo)
			c.setR(RDX, 0, s, hi)
			c.setFlags(hi != 0, hi != 0, false, lo, s)
		}
	case 5: // IMUL one operand
		v := int64(signExt(v, s))
		switch s {
		case 1:
			r := int64(int8(c.R[RAX])) * v
			c.setR(RAX, 0, 2, uint64(r))
			ovf := r != int64(int8(r))
			c.setFlags(ovf, ovf, false, uint64(r), 1)
		case 8:
			a := int64(c.R[RAX])
			hi, lo := bits.Mul64(uint64(a), uint64(v))
			if a < 0 {
				hi -= uint64(v)
			}
			if v < 0 {
				hi -= uint64(a)
			}
			c.R[RAX], c.R[RDX] = lo, hi
			ovf := hi != uint64(int64(lo)>>63)
			c.setFlags(ovf, ovf, false, lo, 8)
		default:
			a := int64(signExt(c.getR(RAX, 0, s), s))
			r := a * v
			lo := uint64(r) & sizeMask[s]
			hi := uint64(r>>(8*s)) & sizeMask[s]
			c.setR(RAX, 0, s, lo)
			c.setR(RDX, 0, s, hi)
			ovf := int64(signExt(lo, s)) != r
			c.setFlags(ovf, ovf, false, lo, s)
		}
	case 6: // DIV
		d := v
		if d == 0 {
			c.fault(ExcIntDivZero, "")
		}
		switch s {
		case 1:
			n := c.R[RAX] & 0xFFFF
			q := n / d
			if q > 0xFF {
				c.fault(ExcIntOverflow, "")
			}
			c.setR(RAX, 0, 2, (n%d)<<8|q)
		case 8:
			if c.R[RDX] >= d {
				c.fault(ExcIntOverflow, "")
			}
			q, r := bits.Div64(c.R[RDX], c.R[RAX], d)
			c.R[RAX], c.R[RDX] = q, r
		default:
			n := c.getR(RDX, 0, s)<<(8*s) | c.getR(RAX, 0, s)
			q := n / d
			if q > sizeMask[s] {
				c.fault(ExcIntOverflow, "")
			}
			c.setR(RAX, 0, s, q)
			c.setR(RDX, 0, s, n%d)
		}
	default: // IDIV
		d := int64(signExt(v, s))
		if d == 0 {
			c.fault(ExcIntDivZero, "")
		}
		switch s {
		case 1:
			n := int64(int16(c.R[RAX]))
			q, r := n/d, n%d
			if q != int64(int8(q)) {
				c.fault(ExcIntOverflow, "")
			}
			c.setR(RAX, 0, 2, uint64(r&0xFF)<<8|uint64(q&0xFF))
		case 8:
			q, r, ok := idiv128(c.R[RDX], c.R[RAX], d)
			if !ok {
				c.fault(ExcIntOverflow, "")
			}
			c.R[RAX], c.R[RDX] = uint64(q), uint64(r)
		default:
			n := int64(c.getR(RDX, 0, s)<<(8*s) | c.getR(RAX, 0, s))
			if s == 2 {
				n = int64(int32(n))
			}
			if d == -1 && n == -n && n != 0 {
				c.fault(ExcIntOverflow, "")
			}
			q, r := n/d, n%d
			if q != int64(signExt(uint64(q), s)) {
				c.fault(ExcIntOverflow, "")
			}
			c.setR(RAX, 0, s, uint64(q))
			c.setR(RDX, 0, s, uint64(r))
		}
	}
}

// MUL/IMUL set every arithmetic flag (setFlags); DIV/IDIV leave them alone,
// so pending lazy flags stay pending (a divide fault materialises them like
// any other fault).
func opMulDivR(c *CPU, o *op) bool {
	c.IP0 = o.ip // DIV/IDIV fault
	if o.sub < 6 {
		c.lf.kind = lfNone
	}
	c.mulDiv(o.sub, c.getR(o.rm, o.rmSh, o.sz), o.sz)
	return false
}

func opMulDivM(c *CPU, o *op) bool {
	c.IP0 = o.ip
	if o.sub < 6 {
		c.flags() // not discarded: the load may fault with the old flags visible
	}
	c.mulDiv(o.sub, c.rdMem(c.opEA(o), o.sz), o.sz)
	return false
}

// --- bit tests (CPU.bitOp; o.sub 0 BT, 1 BTS, 2 BTR, 3 BTC)

// bitTest sets CF from bit of v (other flags unchanged, so pending lazy
// flags are materialised first) and returns the new value.
func (c *CPU) bitTest(sub uint8, v, bit uint64) uint64 {
	c.flags()
	c.Flags = c.Flags&^FlagCF | (v>>bit)&1
	switch sub {
	case 1:
		return v | 1<<bit
	case 2:
		return v &^ (1 << bit)
	case 3:
		return v ^ 1<<bit
	}
	return v
}

func (c *CPU) btReg(o *op, off uint64) bool {
	bit := off & (uint64(o.sz)*8 - 1)
	nv := c.bitTest(o.sub, c.getR(o.rm, 0, o.sz), bit)
	if o.sub != 0 {
		c.setR(o.rm, 0, o.sz, nv)
	}
	return false
}

func (c *CPU) btMem(o *op, addr, bit uint64) bool {
	nv := c.bitTest(o.sub, c.rdMem(addr, o.sz), bit)
	if o.sub == 0 {
		return false
	}
	c.wrMem(addr, o.sz, nv)
	return c.stored(o)
}

func opBtRR(c *CPU, o *op) bool { return c.btReg(o, c.getR(o.r, 0, o.sz)) }

func opBtRI(c *CPU, o *op) bool { return c.btReg(o, o.imm) }

func opBtMR(c *CPU, o *op) bool {
	c.IP0 = o.ip
	sz := o.sz
	so := int64(signExt(c.getR(o.r, 0, sz), sz))
	addr := c.opEA(o) + uint64((so>>3)&^int64(sz-1))
	return c.btMem(o, addr, uint64(so)&(uint64(sz)*8-1))
}

func opBtMI(c *CPU, o *op) bool {
	c.IP0 = o.ip
	return c.btMem(o, c.opEA(o), o.imm&(uint64(o.sz)*8-1))
}

// --- bit scans and counts (exec0F 0xB8, 0xBC, 0xBD; o.sub 0 BSF, 1 BSR,
// 2 TZCNT, 3 LZCNT, 4 POPCNT)

func (c *CPU) bitScan(o *op, v uint64) {
	c.flags() // BSF/BSR/TZCNT/LZCNT change only some flags
	sz := o.sz
	nb := uint64(sz) * 8
	switch o.sub {
	case 4:
		r := uint64(bits.OnesCount64(v))
		c.Flags &^= arithFlags
		if v == 0 {
			c.Flags |= FlagZF
		}
		c.setR(o.r, 0, sz, r)
	case 2, 3:
		var r uint64
		if o.sub == 2 {
			r = uint64(bits.TrailingZeros64(v))
			if r > nb {
				r = nb
			}
		} else {
			r = uint64(bits.LeadingZeros64(v)) - (64 - nb)
		}
		c.Flags &^= FlagCF | FlagZF
		if v == 0 {
			c.Flags |= FlagCF
		}
		if r == 0 {
			c.Flags |= FlagZF
		}
		c.setR(o.r, 0, sz, r)
	default:
		if v == 0 {
			c.Flags |= FlagZF
			return
		}
		c.Flags &^= FlagZF
		if o.sub == 0 {
			c.setR(o.r, 0, sz, uint64(bits.TrailingZeros64(v)))
		} else {
			c.setR(o.r, 0, sz, uint64(63-bits.LeadingZeros64(v)))
		}
	}
}

func opBitScanR(c *CPU, o *op) bool {
	c.bitScan(o, c.getR(o.rm, 0, o.sz))
	return false
}

func opBitScanM(c *CPU, o *op) bool {
	c.IP0 = o.ip
	c.bitScan(o, c.rdMem(c.opEA(o), o.sz))
	return false
}

// --- BSWAP, XCHG, MOVBE, CRC32

func opBswap(c *CPU, o *op) bool {
	r := o.r & 15
	switch o.sz {
	case 8:
		c.R[r] = bits.ReverseBytes64(c.R[r])
	case 4:
		c.R[r] = uint64(bits.ReverseBytes32(uint32(c.R[r])))
	default:
		c.setR(r, 0, 2, 0) // undefined; zero (as exec0F)
	}
	return false
}

func opXchgRR(c *CPU, o *op) bool {
	a := c.getR(o.rm, o.rmSh, o.sz)
	c.setR(o.rm, o.rmSh, o.sz, c.getR(o.r, o.rSh, o.sz))
	c.setR(o.r, o.rSh, o.sz, a)
	return false
}

func opMovbeRM(c *CPU, o *op) bool {
	c.IP0 = o.ip
	c.setR(o.r, 0, o.sz, bswap(c.rdMem(c.opEA(o), o.sz), o.sz))
	return false
}

func opMovbeMR(c *CPU, o *op) bool {
	c.IP0 = o.ip
	c.wrMem(c.opEA(o), o.sz, bswap(c.getR(o.r, 0, o.sz), o.sz))
	return c.stored(o)
}

// crc32 is sse38's CRC32 with the source (o.sz bytes) already read.
func (c *CPU) crc32(o *op, v uint64) {
	var buf [8]byte
	le.PutUint64(buf[:], v)
	acc := uint32(c.R[o.r&15])
	c.R[o.r&15] = uint64(^crc32.Update(^acc, castagnoli, buf[:o.sz]))
}

func opCrc32R(c *CPU, o *op) bool {
	c.crc32(o, c.getR(o.rm, o.rmSh, o.sz))
	return false
}

func opCrc32M(c *CPU, o *op) bool {
	c.IP0 = o.ip
	c.crc32(o, c.rdMem(c.opEA(o), o.sz))
	return false
}

// --- CMPXCHG, XADD (flags as the reference's sub/add, recorded lazily)

func opCmpxchgRR(c *CPU, o *op) bool {
	d := c.getR(o.rm, o.rmSh, o.sz)
	a := c.getR(RAX, 0, o.sz)
	c.aluL(7, a, d, o.sz)
	if a == d {
		c.setR(o.rm, o.rmSh, o.sz, c.getR(o.r, o.rSh, o.sz))
	} else {
		c.setR(RAX, 0, o.sz, d)
	}
	return false
}

func opCmpxchgM(c *CPU, o *op) bool {
	c.IP0 = o.ip
	ea := c.opEA(o)
	d := c.rdMem(ea, o.sz)
	a := c.getR(RAX, 0, o.sz)
	c.aluL(7, a, d, o.sz)
	if a == d {
		c.wrMem(ea, o.sz, c.getR(o.r, o.rSh, o.sz))
	} else {
		c.wrMem(ea, o.sz, d) // locked cycle writes back
		c.setR(RAX, 0, o.sz, d)
	}
	return c.stored(o)
}

func opXaddRR(c *CPU, o *op) bool {
	d := c.getR(o.rm, o.rmSh, o.sz)
	r := c.aluL(0, d, c.getR(o.r, o.rSh, o.sz), o.sz)
	c.setR(o.r, o.rSh, o.sz, d)
	c.setR(o.rm, o.rmSh, o.sz, r)
	return false
}

func opXaddM(c *CPU, o *op) bool {
	c.IP0 = o.ip
	ea := c.opEA(o)
	d := c.rdMem(ea, o.sz)
	r := c.aluL(0, d, c.getR(o.r, o.rSh, o.sz), o.sz)
	c.setR(o.r, o.rSh, o.sz, d)
	c.wrMem(ea, o.sz, r)
	return c.stored(o)
}

// --- locked forms. LOCK has no effect in step (a slice that is not in
// shared mode); in shared mode stepShared runs LOCK-prefixed instructions
// and XCHG r,m through execLocked. Blocks are shared by all slices, so the
// choice is made here: in shared mode the op is exactly opFallback (the
// reference runs the instruction and the block is left). Such an op is not
// ext: its only effects are on the CPU and on memory, so the checker may run
// it on both engines like any other memory op.

func lockedOr(c *CPU, o *op, plain opFn) bool {
	if c.sharedSlice {
		return opFallback(c, o)
	}
	return plain(c, o)
}

func opXchgRM(c *CPU, o *op) bool {
	if c.sharedSlice {
		return opFallback(c, o)
	}
	c.IP0 = o.ip
	ea := c.opEA(o)
	a := c.rdMem(ea, o.sz)
	c.wrMem(ea, o.sz, c.getR(o.r, o.rSh, o.sz))
	c.setR(o.r, o.rSh, o.sz, a)
	return c.stored(o)
}

func opLockAluMR(c *CPU, o *op) bool    { return lockedOr(c, o, opAluMR) }
func opLockAluMI(c *CPU, o *op) bool    { return lockedOr(c, o, opAluMI) }
func opLockNotM(c *CPU, o *op) bool     { return lockedOr(c, o, opNotM) }
func opLockNegM(c *CPU, o *op) bool     { return lockedOr(c, o, opNegM) }
func opLockIncDecM(c *CPU, o *op) bool  { return lockedOr(c, o, opIncDecM) }
func opLockBtMR(c *CPU, o *op) bool     { return lockedOr(c, o, opBtMR) }
func opLockBtMI(c *CPU, o *op) bool     { return lockedOr(c, o, opBtMI) }
func opLockCmpxchgM(c *CPU, o *op) bool { return lockedOr(c, o, opCmpxchgM) }
func opLockXaddM(c *CPU, o *op) bool    { return lockedOr(c, o, opXaddM) }
