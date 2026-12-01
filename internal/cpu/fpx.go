package cpu

// MXCSR and the exact path of the SSE floating-point instructions.
//
// x86 semantics are implemented here in integer arithmetic (sseExact,
// sse3AExact): the four rounding modes, DAZ, FTZ, tininess after rounding,
// the six sticky status flags with x86's rules, and unmasked exceptions,
// which fault before anything is written (fpDone). The interpreter executes
// every SSE floating-point instruction this way, so the reference is exact
// in every MXCSR state.
//
// The host's own arithmetic gives the same result when the control bits are
// the default (round to nearest, DAZ and FTZ off, all exceptions masked),
// and the only flag such an operation can raise is PE when it involves no
// denormal operand, no NaN and neither overflow, underflow nor a division
// by zero. The block handlers of block_ops_sse2.go use it under exactly
// these conditions (FPExact, plain*, fastResult*), find out themselves
// whether the result is inexact while PE is clear (the residual of the
// operation: inexactSum, math.FMA), and are fallback ops otherwise. A
// BlockExecutor may run its own code for these kinds only while FPExact is
// false, must leave an operation with a denormal operand, a NaN result or
// an underflowing result to the handler, and must record IE, ZE, OE and PE
// itself (the JIT reads them from the host's FPSR, jit/sse2.go).

import (
	"cmp"
	"math"
	"math/bits"
)

// MXCSR bits.
const (
	mxIE      = 1 << 0 // invalid operation
	mxDE      = 1 << 1 // denormal operand
	mxZE      = 1 << 2 // divide by zero
	mxOE      = 1 << 3 // overflow
	mxUE      = 1 << 4 // underflow
	mxPE      = 1 << 5 // precision (inexact)
	mxFlags   = 0x3F
	mxDAZ     = 1 << 6
	mxMaskSh  = 7 // the mask of flag f is f << mxMaskSh
	mxFTZ     = 1 << 15
	mxControl = 0xFFC0
	mxDefault = 0x1F80
	mxMask    = 0xFFFF // MXCSR_MASK: the bits that are not reserved
)

// FPExact reports whether the control bits of MXCSR are not the default:
// the host's arithmetic is then not x86's (see the top of this file).
func (c *CPU) FPExact() bool { return c.MXCSR&mxControl != mxDefault }

// fpDone ends the computation of an instruction in the exact path (or of a
// step of one), before its destination is written: fl are the flags of all
// its elements. Masked,
// they accumulate in MXCSR; an unmasked one faults (#XM: the STATUS_FLOAT_*
// code of the highest-priority unmasked flag, parameters 0 and MXCSR). A
// fault before the computation (IE, DE, ZE) leaves the later flags unset.
func (c *CPU) fpDone(fl uint32) {
	if fl == 0 {
		return
	}
	un := fl &^ (c.MXCSR >> mxMaskSh) & mxFlags
	if un == 0 {
		c.MXCSR |= fl
		return
	}
	if pre := fl & (mxIE | mxDE | mxZE); pre&un != 0 {
		fl, un = pre, pre&un
	}
	c.MXCSR |= fl
	code := uint32(ExcFltInexact)
	switch {
	case un&mxIE != 0:
		code = ExcFltInvalid
	case un&mxZE != 0:
		code = ExcFltDivZero
	case un&mxDE != 0:
		code = ExcFltDenormal
	case un&mxOE != 0:
		code = ExcFltOverflow
	case un&mxUE != 0:
		code = ExcFltUnderflow
	}
	c.RIP = c.IP0
	panic(&Exception{Code: code, Addr: c.IP0, Params: []uint64{0, uint64(c.MXCSR)}, Msg: "SIMD floating-point exception"})
}

// RaiseFP raises the exceptions fl (MXCSR flag bits) as a floating-point
// instruction at IP0 does: for API code.
func (c *CPU) RaiseFP(fl uint32) { c.fpDone(fl) }

// loadMXCSR loads MXCSR; a reserved bit (not in FXSAVE's MXCSR_MASK) is a
// general protection fault. A flag that is set in v raises nothing.
func (c *CPU) loadMXCSR(v uint32) {
	if v&^mxMask != 0 {
		c.RIP = c.IP0
		panic(&Exception{Code: ExcAccessViolation, Addr: c.IP0, Params: []uint64{0, ^uint64(0)}, Msg: "reserved bits in MXCSR"})
	}
	c.MXCSR = v
}

// fpFmt is a binary interchange format; values travel as their bits in a
// uint64.
type fpFmt struct {
	mb    uint // fraction bits
	emask int  // the all-ones exponent field
	bias  int
}

var (
	fmt32 = &fpFmt{mb: 23, emask: 0xFF, bias: 127}
	fmt64 = &fpFmt{mb: 52, emask: 0x7FF, bias: 1023}
)

func (f *fpFmt) signBit() uint64 { return uint64(f.emask+1) << f.mb }
func (f *fpFmt) sign(neg bool) uint64 {
	if neg {
		return f.signBit()
	}
	return 0
}
func (f *fpFmt) zero(neg bool) uint64      { return f.sign(neg) }
func (f *fpFmt) inf(neg bool) uint64       { return f.sign(neg) | uint64(f.emask)<<f.mb }
func (f *fpFmt) maxFinite(neg bool) uint64 { return f.inf(neg) - 1 }
func (f *fpFmt) quiet(v uint64) uint64     { return v | 1<<(f.mb-1) }

// defNaN is the QNaN floating-point indefinite.
func (f *fpFmt) defNaN() uint64 { return f.quiet(f.inf(true)) }

// classes of an unpacked operand
const (
	fpZero = iota
	fpFinite
	fpInf
	fpQNaN
	fpSNaN
)

// fpNum is an unpacked operand: for fpFinite the value is
// (-1)^neg * sig * 2^(exp-63) with bit 63 of sig set.
type fpNum struct {
	cls uint8
	neg bool
	den bool // a denormal operand (not one DAZ made a zero)
	exp int
	sig uint64
}

func (n *fpNum) nan() bool { return n.cls >= fpQNaN }

// unpack classifies v; with DAZ a denormal is a zero of its sign.
func (f *fpFmt) unpack(v uint64, mx uint32) (n fpNum) {
	n.neg = v&f.signBit() != 0
	e := int(v>>f.mb) & f.emask
	m := v & (1<<f.mb - 1)
	switch {
	case e == f.emask:
		switch {
		case m == 0:
			n.cls = fpInf
		case m>>(f.mb-1) != 0:
			n.cls = fpQNaN
		default:
			n.cls = fpSNaN
		}
	case e != 0:
		n.cls, n.sig, n.exp = fpFinite, (m|1<<f.mb)<<(63-f.mb), e-f.bias
	case m != 0 && mx&mxDAZ == 0:
		lz := bits.LeadingZeros64(m)
		n.cls, n.den, n.sig, n.exp = fpFinite, true, m<<lz, 64-f.bias-int(f.mb)-lz
	}
	return
}

// nan2 is the result of a two-operand operation with a NaN operand: the
// first operand if it is a NaN, else the second, quieted; IE for an SNaN.
func (f *fpFmt) nan2(a, b uint64, x, y *fpNum) (uint64, uint32) {
	var fl uint32
	if x.cls == fpSNaN || y.cls == fpSNaN {
		fl = mxIE
	}
	if x.nan() {
		return f.quiet(a), fl
	}
	return f.quiet(b), fl
}

func denFlag(x, y *fpNum) uint32 {
	if x.den || y.den {
		return mxDE
	}
	return 0
}

// jam is v >> d with the bits shifted out ORed into bit 0.
func jam(v uint64, d uint) uint64 {
	switch {
	case d == 0:
		return v
	case d >= 64:
		if v != 0 {
			return 1
		}
		return 0
	}
	r := v >> d
	if v<<(64-d) != 0 {
		r |= 1
	}
	return r
}

// round packs (-1)^neg * sig * 2^(exp-63) (bit 63 of sig set; bit 0 also
// stands for any lower non-zero bits) under the rounding control, FTZ and
// the OE/UE masks of mx. Tininess is detected after rounding (the value
// rounded as if the exponent range were unbounded is below the smallest
// normal); masked, UE is set only together with PE.
func (f *fpFmt) round(neg bool, exp int, sig uint64, mx uint32) (uint64, uint32) {
	rc := mx >> 13 & 3
	rnd := func(sh uint) (uint64, bool) { // sig >> sh, rounded; inexact
		var kept, rem, half uint64
		switch {
		case sh > 64:
			rem, half = 1, 2
		case sh == 64:
			rem, half = sig, 1<<63
		default:
			kept, rem, half = sig>>sh, sig&(1<<sh-1), 1<<(sh-1)
		}
		if rem == 0 {
			return kept, false
		}
		switch rc {
		case 0:
			if rem > half || rem == half && kept&1 != 0 {
				kept++
			}
		case 1:
			if neg {
				kept++
			}
		case 2:
			if !neg {
				kept++
			}
		}
		return kept, true
	}
	sh := 63 - f.mb
	kept, inexact := rnd(sh)
	exp0 := exp
	if kept>>(f.mb+1) != 0 {
		kept >>= 1
		exp++
	}
	var fl uint32
	if inexact {
		fl = mxPE
	}
	if emin := 1 - f.bias; exp < emin {
		switch {
		case mx&(mxUE<<mxMaskSh) == 0: // unmasked: the instruction faults
			return 0, fl | mxUE
		case mx&mxFTZ != 0:
			return f.zero(neg), mxUE | mxPE
		}
		k, ix := rnd(sh + uint(emin-exp0))
		if !ix {
			return f.sign(neg) | k, 0
		}
		return f.sign(neg) | k, mxUE | mxPE
	}
	if exp > f.bias {
		if mx&(mxOE<<mxMaskSh) != 0 {
			fl = mxPE
		}
		if rc == 0 || rc == 1 && neg || rc == 2 && !neg {
			return f.inf(neg), fl | mxOE
		}
		return f.maxFinite(neg), fl | mxOE
	}
	return f.sign(neg) | uint64(exp+f.bias)<<f.mb | kept&(1<<f.mb-1), fl
}

// add is a + b, or a - b with sub.
func (f *fpFmt) add(a, b uint64, mx uint32, sub bool) (uint64, uint32) {
	x, y := f.unpack(a, mx), f.unpack(b, mx)
	if x.nan() || y.nan() {
		return f.nan2(a, b, &x, &y)
	}
	y.neg = y.neg != sub
	fl := denFlag(&x, &y)
	switch {
	case x.cls == fpInf:
		if y.cls == fpInf && x.neg != y.neg {
			return f.defNaN(), mxIE
		}
		return f.inf(x.neg), fl
	case y.cls == fpInf:
		return f.inf(y.neg), fl
	case x.cls == fpZero && y.cls == fpZero:
		if x.neg == y.neg {
			return f.zero(x.neg), 0
		}
		return f.zero(mx>>13&3 == 1), 0
	case x.cls == fpZero:
		x = y
		fallthrough
	case y.cls == fpZero:
		r, rf := f.round(x.neg, x.exp, x.sig, mx)
		return r, fl | rf
	}
	if x.exp < y.exp || x.exp == y.exp && x.sig < y.sig {
		x, y = y, x
	}
	// two bits of headroom; the low bits of a sig are zero in both formats
	sa, sb := x.sig>>2, jam(y.sig>>2, uint(x.exp-y.exp))
	s := sa + sb
	if x.neg != y.neg {
		if s = sa - sb; s == 0 {
			return f.zero(mx>>13&3 == 1), fl
		}
	}
	lz := bits.LeadingZeros64(s)
	r, rf := f.round(x.neg, x.exp+2-lz, s<<lz, mx)
	return r, fl | rf
}

func (f *fpFmt) mul(a, b uint64, mx uint32) (uint64, uint32) {
	x, y := f.unpack(a, mx), f.unpack(b, mx)
	if x.nan() || y.nan() {
		return f.nan2(a, b, &x, &y)
	}
	neg := x.neg != y.neg
	fl := denFlag(&x, &y)
	switch {
	case x.cls == fpInf || y.cls == fpInf:
		if x.cls == fpZero || y.cls == fpZero {
			return f.defNaN(), mxIE
		}
		return f.inf(neg), fl
	case x.cls == fpZero || y.cls == fpZero:
		return f.zero(neg), fl
	}
	hi, lo := bits.Mul64(x.sig, y.sig)
	if lo != 0 {
		hi |= 1
	}
	exp := x.exp + y.exp + 1
	if hi>>63 == 0 {
		hi <<= 1
		exp--
	}
	r, rf := f.round(neg, exp, hi, mx)
	return r, fl | rf
}

func (f *fpFmt) div(a, b uint64, mx uint32) (uint64, uint32) {
	x, y := f.unpack(a, mx), f.unpack(b, mx)
	if x.nan() || y.nan() {
		return f.nan2(a, b, &x, &y)
	}
	neg := x.neg != y.neg
	fl := denFlag(&x, &y)
	switch {
	case x.cls == fpInf:
		if y.cls == fpInf {
			return f.defNaN(), mxIE
		}
		return f.inf(neg), fl
	case y.cls == fpInf:
		return f.zero(neg), fl
	case y.cls == fpZero:
		if x.cls == fpZero {
			return f.defNaN(), mxIE
		}
		return f.inf(neg), mxZE
	case x.cls == fpZero:
		return f.zero(neg), fl
	}
	var q, rem uint64
	exp := x.exp - y.exp
	if x.sig < y.sig {
		q, rem = bits.Div64(x.sig, 0, y.sig)
		exp--
	} else {
		q, rem = bits.Div64(x.sig>>1, x.sig<<63, y.sig)
	}
	if rem != 0 {
		q |= 1
	}
	r, rf := f.round(neg, exp, q, mx)
	return r, fl | rf
}

// isqrt128 is the integer square root of hi:lo and whether it is exact.
func isqrt128(hi, lo uint64) (r uint64, exact bool) {
	var remHi, remLo uint64
	for range 64 {
		remHi = remHi<<2 | remLo>>62
		remLo = remLo<<2 | hi>>62
		hi = hi<<2 | lo>>62
		lo <<= 2
		tHi, tLo := r>>62, r<<2|1 // 4r + 1
		r <<= 1
		if remHi > tHi || remHi == tHi && remLo >= tLo {
			var bw uint64
			remLo, bw = bits.Sub64(remLo, tLo, 0)
			remHi, _ = bits.Sub64(remHi, tHi, bw)
			r |= 1
		}
	}
	return r, remHi|remLo == 0
}

func (f *fpFmt) sqrt(a uint64, mx uint32) (uint64, uint32) {
	x := f.unpack(a, mx)
	switch {
	case x.cls == fpSNaN:
		return f.quiet(a), mxIE
	case x.cls == fpQNaN:
		return a, 0
	case x.cls == fpZero:
		return f.zero(x.neg), 0
	case x.neg:
		return f.defNaN(), mxIE
	case x.cls == fpInf:
		return a, 0
	}
	hi, lo := x.sig, uint64(0) // sig * 2^64 for an odd exponent, sig * 2^63 for an even one
	if x.exp&1 == 0 {
		hi, lo = x.sig>>1, x.sig<<63
	}
	s, exact := isqrt128(hi, lo)
	if !exact {
		s |= 1
	}
	r, rf := f.round(false, x.exp>>1, s, mx)
	return r, denFlag(&x, &x) | rf
}

// compare results
const (
	fpLess  = -1
	fpEqual = 0
	fpMore  = 1
	fpUnord = 2
)

// cmp compares a with b. IE: an SNaN operand, or any NaN when signaling;
// DE: a denormal operand when neither is a NaN.
func (f *fpFmt) cmp(a, b uint64, mx uint32, signaling bool) (int, uint32) {
	x, y := f.unpack(a, mx), f.unpack(b, mx)
	if x.nan() || y.nan() {
		if signaling || x.cls == fpSNaN || y.cls == fpSNaN {
			return fpUnord, mxIE
		}
		return fpUnord, 0
	}
	sgn := func(n *fpNum) int {
		switch {
		case n.cls == fpZero:
			return 0
		case n.neg:
			return -1
		}
		return 1
	}
	fl := denFlag(&x, &y)
	sx, sy := sgn(&x), sgn(&y)
	if sx != sy || sx == 0 {
		return cmp.Compare(sx, sy), fl
	}
	if x.cls == fpInf {
		x.exp = math.MaxInt
	}
	if y.cls == fpInf {
		y.exp = math.MaxInt
	}
	r := cmp.Compare(x.exp, y.exp)
	if r == 0 {
		r = cmp.Compare(x.sig, y.sig)
	}
	return r * sx, fl
}

// minmax is MIN (MAX with max): the second operand unless the first is
// strictly less (greater); a NaN operand is an invalid operation. The
// operand is forwarded as it is, but for a denormal under DAZ (a zero).
func (f *fpFmt) minmax(a, b uint64, mx uint32, max bool) (uint64, uint32) {
	r, fl := f.cmp(a, b, mx, true)
	if r == fpLess && !max || r == fpMore && max {
		b = a
	}
	if x := f.unpack(b, mx); x.cls == fpZero {
		return f.zero(x.neg), fl
	}
	return b, fl
}

// predicate evaluates the CMPPS/CMPPD/CMPSS/CMPSD predicate pred (0..7).
func (f *fpFmt) predicate(pred uint8, a, b uint64, mx uint32) (bool, uint32) {
	pred &= 7
	r, fl := f.cmp(a, b, mx, pred == 1 || pred == 2 || pred == 5 || pred == 6)
	switch pred {
	case 0:
		return r == fpEqual, fl
	case 1:
		return r == fpLess, fl
	case 2:
		return r == fpLess || r == fpEqual, fl
	case 3:
		return r == fpUnord, fl
	case 4:
		return r != fpEqual, fl
	case 5:
		return r != fpLess, fl
	case 6:
		return r == fpMore || r == fpUnord, fl
	}
	return r != fpUnord, fl
}

// fromInt converts the signed integer v (PE when it rounds).
func (f *fpFmt) fromInt(v int64, mx uint32) (uint64, uint32) {
	if v == 0 {
		return 0, 0
	}
	m := uint64(v)
	if v < 0 {
		m = -m
	}
	lz := bits.LeadingZeros64(m)
	return f.round(v < 0, 63-lz, m<<lz, mx)
}

// toInt converts a to a signed integer of 32 or 64 (w64) bits with rounding
// mode rc; a NaN, an infinity and a rounded value out of range give the
// integer indefinite and IE. No DE.
func (f *fpFmt) toInt(a uint64, mx, rc uint32, w64 bool) (uint64, uint32) {
	lim, indef := uint64(1)<<31, uint64(1)<<31
	if w64 {
		lim, indef = 1<<63, 1<<63
	}
	x := f.unpack(a, mx)
	switch {
	case x.cls == fpZero:
		return 0, 0
	case x.cls != fpFinite || x.exp > 63:
		return indef, mxIE
	}
	var i, rem uint64 // rem: the fraction, as a multiple of 2^-64
	switch sh := uint(63 - x.exp); {
	case sh == 0:
		i = x.sig
	case sh > 64:
		rem = 1
	case sh == 64:
		rem = x.sig
	default:
		i, rem = x.sig>>sh, x.sig<<(64-sh)
	}
	var fl uint32
	if rem != 0 {
		fl = mxPE
		switch rc {
		case 0:
			if rem > 1<<63 || rem == 1<<63 && i&1 != 0 {
				i++
			}
		case 1:
			if x.neg {
				i++
			}
		case 2:
			if !x.neg {
				i++
			}
		}
	}
	if i > lim || i == lim && !x.neg {
		return indef, mxIE
	}
	if x.neg {
		i = -i
	}
	if !w64 {
		i = uint64(uint32(i))
	}
	return i, fl
}

// rint rounds a to an integral value with rounding mode rc (ROUNDxx): IE
// for an SNaN, PE when the value changes unless quiet. No DE.
func (f *fpFmt) rint(a uint64, mx, rc uint32, quiet bool) (uint64, uint32) {
	x := f.unpack(a, mx)
	switch {
	case x.cls == fpSNaN:
		return f.quiet(a), mxIE
	case x.cls == fpZero:
		return f.zero(x.neg), 0
	case x.cls != fpFinite || x.exp >= int(f.mb):
		return a, 0
	}
	pe := uint32(mxPE)
	if quiet {
		pe = 0
	}
	up := rc == 1 && x.neg || rc == 2 && !x.neg
	if x.exp < 0 {
		if up || rc == 0 && x.exp == -1 && x.sig > 1<<63 {
			return f.sign(x.neg) | uint64(f.bias)<<f.mb, pe
		}
		return f.zero(x.neg), pe
	}
	sh := uint(63 - x.exp)
	kept, rem, half := x.sig>>sh, x.sig&(1<<sh-1), uint64(1)<<(sh-1)
	if rem == 0 {
		return a, 0
	}
	if up || rc == 0 && (rem > half || rem == half && kept&1 != 0) {
		kept++
	}
	lz := bits.LeadingZeros64(kept)
	r, _ := f.round(x.neg, 63-lz, kept<<lz, mx)
	return r, pe
}

// cvt64to32 is CVTSD2SS / CVTPD2PS of one element.
func cvt64to32(a uint64, mx uint32) (uint64, uint32) {
	x := fmt64.unpack(a, mx)
	switch x.cls {
	case fpQNaN, fpSNaN:
		var fl uint32
		if x.cls == fpSNaN {
			fl = mxIE
		}
		return fmt32.quiet(fmt32.inf(x.neg) | a>>29&(1<<23-1)), fl
	case fpInf:
		return fmt32.inf(x.neg), 0
	case fpZero:
		return fmt32.zero(x.neg), 0
	}
	r, rf := fmt32.round(x.neg, x.exp, x.sig, mx)
	return r, denFlag(&x, &x) | rf
}

// cvt32to64 is CVTSS2SD / CVTPS2PD of one element.
func cvt32to64(a uint64, mx uint32) (uint64, uint32) {
	x := fmt32.unpack(a, mx)
	switch x.cls {
	case fpQNaN, fpSNaN:
		var fl uint32
		if x.cls == fpSNaN {
			fl = mxIE
		}
		return fmt64.quiet(fmt64.inf(x.neg) | (a&(1<<23-1))<<29), fl
	case fpInf:
		return fmt64.inf(x.neg), 0
	case fpZero:
		return fmt64.zero(x.neg), 0
	}
	r, _ := fmt64.round(x.neg, x.exp, x.sig, mx)
	return r, denFlag(&x, &x)
}

// fpElems describes the operands of a PS/PD/SS/SD form: the format, the
// number of elements and the bytes read from memory.
type fpElems struct {
	f    *fpFmt
	n, w int
}

func (e fpElems) get(v *Vec, i int) uint64 {
	if e.f == fmt64 {
		return v.Q(i)
	}
	return uint64(v.D(i))
}

func (e fpElems) set(v *Vec, i int, x uint64) {
	if e.f == fmt64 {
		v.SetQ(i, x)
	} else {
		v.SetD(i, uint32(x))
	}
}

func elemsOf(pf int) fpElems {
	switch pf {
	case pNone:
		return fpElems{fmt32, 4, 16}
	case p66:
		return fpElems{fmt64, 2, 16}
	case pF3:
		return fpElems{fmt32, 1, 4}
	}
	return fpElems{fmt64, 1, 8}
}

// sseExact executes the floating-point instruction op of the 0F map with
// prefix class pf (valid for op, ModRM decoded); false:
// op is not one (nothing done). As in sse, the source operand is read (and
// may fault) first, then the flags are set (fpDone: an unmasked exception
// faults), then the destination is written.
func (c *CPU) sseExact(op uint8, pf int) bool {
	mx := c.MXCSR
	rc := mx >> 13 & 3
	d := &c.X[c.reg&15]
	e := elemsOf(pf)
	r := *d
	var fl uint32
	acc := func(v uint64, f uint32) uint64 {
		fl |= f
		return v
	}
	switch op {
	case 0x51, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F:
		s := c.src(e.w)
		for i := range e.n {
			x, y := e.get(d, i), e.get(&s, i)
			var v uint64
			switch op {
			case 0x51:
				v = acc(e.f.sqrt(y, mx))
			case 0x58:
				v = acc(e.f.add(x, y, mx, false))
			case 0x59:
				v = acc(e.f.mul(x, y, mx))
			case 0x5C:
				v = acc(e.f.add(x, y, mx, true))
			case 0x5E:
				v = acc(e.f.div(x, y, mx))
			default:
				v = acc(e.f.minmax(x, y, mx, op == 0x5F))
			}
			e.set(&r, i, v)
		}
	case 0x7C, 0x7D, 0xD0: // HADD, HSUB, ADDSUB: 66 is PD, F2 is PS
		e = elemsOf(pNone)
		if pf == p66 {
			e = elemsOf(p66)
		}
		s := c.src(16)
		h := e.n / 2
		for i := range e.n {
			var v uint64
			if op == 0xD0 {
				v = acc(e.f.add(e.get(d, i), e.get(&s, i), mx, i&1 == 0))
			} else {
				o := d
				if i >= h {
					o = &s
				}
				v = acc(e.f.add(e.get(o, 2*(i%h)), e.get(o, 2*(i%h)+1), mx, op == 0x7D))
			}
			e.set(&r, i, v)
		}
	case 0xC2:
		s := c.src(e.w)
		pred := c.f8()
		for i := range e.n {
			t, f := e.f.predicate(pred, e.get(d, i), e.get(&s, i), mx)
			fl |= f
			e.set(&r, i, bmask(t))
		}
	case 0x2E, 0x2F: // UCOMIS, COMIS: no prefix is SS, 66 is SD
		e = elemsOf(pF3)
		if pf == p66 {
			e = elemsOf(pF2)
		}
		s := c.src(e.w)
		res, f := e.f.cmp(e.get(d, 0), e.get(&s, 0), mx, op == 0x2F)
		c.fpDone(f)
		c.Flags &^= arithFlags
		switch res {
		case fpUnord:
			c.Flags |= FlagZF | FlagPF | FlagCF
		case fpLess:
			c.Flags |= FlagCF
		case fpEqual:
			c.Flags |= FlagZF
		}
		return true
	case 0x2A: // CVTSI2SS/SD
		var iv int64
		if c.rex&8 != 0 {
			iv = int64(c.rdRM(8))
		} else {
			iv = int64(int32(c.rdRM(4)))
		}
		e.set(&r, 0, acc(e.f.fromInt(iv, mx)))
	case 0x2C, 0x2D: // CVTTSx2SI, CVTSx2SI
		s := c.src(e.w)
		if op == 0x2C {
			rc = 3
		}
		v, f := e.f.toInt(e.get(&s, 0), mx, rc, c.rex&8 != 0)
		c.fpDone(f)
		c.R[c.reg] = v
		return true
	case 0x5A:
		switch pf {
		case pNone, pF3: // CVTPS2PD (m64), CVTSS2SD
			n := e.n / 2
			if pf == pF3 {
				n = 1
			}
			s := c.src(4 * n)
			for i := range n {
				r.SetQ(i, acc(cvt32to64(uint64(s.D(i)), mx)))
			}
		default: // CVTPD2PS, CVTSD2SS
			s := c.src(e.w)
			for i := range e.n {
				r.SetD(i, uint32(acc(cvt64to32(s.Q(i), mx))))
			}
			if pf == p66 {
				r.SetQ(1, 0)
			}
		}
	case 0x5B:
		s := c.src(16)
		for i := range 4 {
			switch pf {
			case pNone: // CVTDQ2PS
				r.SetD(i, uint32(acc(fmt32.fromInt(int64(int32(s.D(i))), mx))))
			case p66: // CVTPS2DQ
				r.SetD(i, uint32(acc(fmt32.toInt(uint64(s.D(i)), mx, rc, false))))
			default: // CVTTPS2DQ
				r.SetD(i, uint32(acc(fmt32.toInt(uint64(s.D(i)), mx, 3, false))))
			}
		}
	case 0xE6:
		if pf != p66 && pf != pF2 { // CVTDQ2PD is exact and raises nothing
			return false
		}
		s := c.src(16)
		if pf == p66 { // CVTTPD2DQ
			rc = 3
		}
		r = Vec{}
		for i := range 2 {
			r.SetD(i, uint32(acc(fmt64.toInt(s.Q(i), mx, rc, false))))
		}
	default:
		return false
	}
	c.fpDone(fl)
	*d = r
	return true
}

// sse3AExact executes ROUNDPS/PD/SS/SD (0F 3A 08..0B) and DPPS/DPPD (40,
// 41) on a and s with the immediate imm.
func (c *CPU) sse3AExact(op, imm uint8, a, s *Vec) Vec {
	mx := c.MXCSR
	r := *a
	var fl uint32
	acc := func(v uint64, f uint32) uint64 {
		fl |= f
		return v
	}
	switch op {
	case 0x08, 0x09, 0x0A, 0x0B:
		e := elemsOf([]int{pNone, p66, pF3, pF2}[op-0x08])
		rc := uint32(imm & 3)
		if imm&4 != 0 {
			rc = mx >> 13 & 3
		}
		for i := range e.n {
			e.set(&r, i, acc(e.f.rint(e.get(s, i), mx, rc, imm&8 != 0)))
		}
	default:
		// products of the selected elements (+0 for the others), summed
		// pairwise; each step's exceptions are determined before the next
		e := elemsOf(pNone)
		if op == 0x41 {
			e = elemsOf(p66)
		}
		var t [4]uint64
		for i := range e.n {
			if imm&(0x10<<i) != 0 {
				t[i] = acc(e.f.mul(e.get(a, i), e.get(s, i), mx))
			}
		}
		c.fpDone(fl)
		fl = 0
		sum := acc(e.f.add(t[0], t[1], mx, false))
		if e.n == 4 {
			hi := acc(e.f.add(t[2], t[3], mx, false))
			c.fpDone(fl)
			fl = 0
			sum = acc(e.f.add(sum, hi, mx, false))
		}
		r = Vec{}
		for i := range e.n {
			if imm&(1<<i) != 0 {
				e.set(&r, i, sum)
			}
		}
	}
	c.fpDone(fl)
	return r
}

// Guards of the handlers that compute with the host's arithmetic (default
// control bits: !FPExact): together they say that x86 raises no flag but PE
// for the operation, so that the host's result and PE are its whole effect.

// plain64 reports whether the float64 bits v are a normal number or a zero:
// an operand that raises nothing by itself (no DE, no NaN, no infinity).
func plain64(v uint64) bool { return v>>52&0x7FF-1 < 0x7FE || v<<1 == 0 }

// plain32 is plain64 for float32 bits.
func plain32(v uint32) bool { return v>>23&0xFF-1 < 0xFE || v<<1 == 0 }

// fastResult64 reports whether the host's result r of ADD (0x58), MUL, SUB,
// MIN, DIV, MAX (0x5F) on the plain operands a and b raises nothing but PE:
// it is normal (for MUL and DIV above the lowest binade: the smallest
// normal may be a tiny value rounded up, which is an underflow); or it is a
// zero or (ADD, SUB: exact when tiny; MIN, MAX: an operand) a denormal, and
// for MUL and DIV the zero of a zero operand, not an underflow. Infinite
// (overflow, zero divisor) and NaN (0/0) results are not.
func fastResult64(op uint8, a, b, r uint64) bool {
	e := r >> 52 & 0x7FF
	switch {
	case e-1 < 0x7FE:
		return e != 1 || op != 0x59 && op != 0x5E
	case e != 0:
		return false
	case op == 0x59:
		return r<<1 == 0 && (a<<1 == 0 || b<<1 == 0)
	case op == 0x5E:
		return r<<1 == 0 && a<<1 == 0
	}
	return true
}

// fastResult32 is fastResult64 for float32 bits.
func fastResult32(op uint8, a, b, r uint32) bool {
	e := r >> 23 & 0xFF
	switch {
	case e-1 < 0xFE:
		return e != 1 || op != 0x59 && op != 0x5E
	case e != 0:
		return false
	case op == 0x59:
		return r<<1 == 0 && (a<<1 == 0 || b<<1 == 0)
	case op == 0x5E:
		return r<<1 == 0 && a<<1 == 0
	}
	return true
}

// inexactSum reports whether v, the rounded sum of x and y (finite), is
// not their exact sum: the error term of the two-sum algorithm.
func inexactSum(x, y, v float64) bool {
	t := v - x
	return (x-(v-t))+(y-t) != 0
}

func inexactSum32(x, y, v float32) bool {
	t := v - x
	return (x-(v-t))+(y-t) != 0
}

// resExp64 is the smallest biased exponent of a product, or of a dividend,
// for which the residual of the operation (math.FMA) is certainly not
// itself tiny: it is a multiple of 2^(e-105).
const resExp64 = 110
