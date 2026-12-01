package cpu_test

// Tests of the exact floating-point mode (cpu/fpx.go) against an oracle
// that shares nothing with it: the expected result of every operation is
// computed here with math/big (the exact rational value, rounded by big's
// own rounding modes or by integer division) and the expected status flags
// from the definitions of the SDM (denormal operand, invalid, divide by
// zero, tininess after rounding, underflow only with inexact, FTZ, DAZ).
// Every case runs as guest code under every engine.

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

const (
	fIE = 1 << iota
	fDE
	fZE
	fOE
	fUE
	fPE
)

// oracle is one MXCSR mode and one format (bits 32 or 64).
type oracle struct {
	bits     int
	rc       int // 0 nearest, 1 down, 2 up, 3 zero
	daz, ftz bool
}

func (o oracle) prec() uint { return map[int]uint{32: 24, 64: 53}[o.bits] }
func (o oracle) emin() int  { return map[int]int{32: -126, 64: -1022}[o.bits] }
func (o oracle) emax() int  { return map[int]int{32: 127, 64: 1023}[o.bits] }
func (o oracle) mode() big.RoundingMode {
	return [4]big.RoundingMode{big.ToNearestEven, big.ToNegativeInf, big.ToPositiveInf, big.ToZero}[o.rc]
}
func (o oracle) mxcsr() uint32 {
	v := uint32(0x1F80 | o.rc<<13)
	if o.daz {
		v |= 0x40
	}
	if o.ftz {
		v |= 0x8000
	}
	return v
}

// operand classification from the bit pattern
func (o oracle) fields(v uint64) (neg bool, e int, m uint64) {
	if o.bits == 32 {
		return v>>31&1 != 0, int(v >> 23 & 0xFF), v & (1<<23 - 1)
	}
	return v>>63 != 0, int(v >> 52 & 0x7FF), v & (1<<52 - 1)
}
func (o oracle) expMax() int { return map[int]int{32: 0xFF, 64: 0x7FF}[o.bits] }
func (o oracle) isNaN(v uint64) bool {
	_, e, m := o.fields(v)
	return e == o.expMax() && m != 0
}
func (o oracle) isSNaN(v uint64) bool {
	_, _, m := o.fields(v)
	return o.isNaN(v) && m>>(o.prec()-2) == 0
}
func (o oracle) isDen(v uint64) bool {
	_, e, m := o.fields(v)
	return e == 0 && m != 0
}
func (o oracle) quiet(v uint64) uint64 { return v | 1<<(o.prec()-2) }
func (o oracle) signBit() uint64       { return 1 << (o.bits - 1) }
func (o oracle) zero(neg bool) uint64 {
	if neg {
		return o.signBit()
	}
	return 0
}
func (o oracle) inf(neg bool) uint64 {
	return o.zero(neg) | uint64(o.expMax())<<(o.prec()-1)
}
func (o oracle) defNaN() uint64 { return o.quiet(o.inf(true)) }

// val is the value of the operand v (not a NaN) after DAZ, and whether it
// counts as a denormal operand.
func (o oracle) val(v uint64) (f float64, den bool) {
	if o.bits == 32 {
		f = float64(math.Float32frombits(uint32(v)))
	} else {
		f = math.Float64frombits(v)
	}
	if o.isDen(v) {
		if o.daz {
			return math.Copysign(0, f), false
		}
		return f, true
	}
	return f, false
}

func rat(f float64) *big.Rat { return new(big.Rat).SetFloat64(f) }

// roundInt rounds the rational s to an integer in mode m; exact reports
// whether s was one.
func roundInt(s *big.Rat, m big.RoundingMode) (n *big.Int, exact bool) {
	q, r := new(big.Int).DivMod(s.Num(), s.Denom(), new(big.Int)) // q = floor(s), 0 <= r < denom
	if r.Sign() == 0 {
		return q, true
	}
	up := false
	switch m {
	case big.ToPositiveInf:
		up = true
	case big.ToZero:
		up = s.Sign() < 0
	case big.ToNearestEven:
		switch new(big.Int).Lsh(r, 1).Cmp(s.Denom()) {
		case 1:
			up = true
		case 0:
			up = q.Bit(0) == 1
		}
	}
	if up {
		q.Add(q, big.NewInt(1))
	}
	return q, false
}

// pack is the result of an operation whose exact value is r (not zero):
// rounded to the precision with unbounded exponent, then overflow, tininess
// (judged on that rounded value), FTZ and the denormal rounding.
func (o oracle) pack(r *big.Rat) (uint64, uint32) {
	neg := r.Sign() < 0
	u := new(big.Float).SetPrec(o.prec()).SetMode(o.mode()).SetRat(r)
	inexact := u.Acc() != big.Exact
	e := u.MantExp(nil) - 1 // exponent of the leading bit
	switch {
	case e < o.emin():
		if o.ftz {
			return o.zero(neg), fUE | fPE
		}
		// in units of the smallest denormal
		unit := new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), uint(-(o.emin()-int(o.prec())+1))))
		n, exact := roundInt(new(big.Rat).Quo(r, unit), o.mode())
		var fl uint32
		if !exact {
			fl = fUE | fPE
		}
		return o.zero(neg) | n.Abs(n).Uint64(), fl
	case e > o.emax():
		if o.rc == 0 || o.rc == 1 && neg || o.rc == 2 && !neg {
			return o.inf(neg), fOE | fPE
		}
		return o.inf(neg) - 1, fOE | fPE
	}
	var fl uint32
	if inexact {
		fl = fPE
	}
	if o.bits == 32 {
		f, _ := u.Float32()
		return uint64(math.Float32bits(f)), fl
	}
	f, _ := u.Float64()
	return math.Float64bits(f), fl
}

// arith is the oracle of ADD (+), SUB (-), MUL (*), DIV (/).
func (o oracle) arith(op byte, a, b uint64) (uint64, uint32) {
	if o.isNaN(a) || o.isNaN(b) {
		var fl uint32
		if o.isSNaN(a) || o.isSNaN(b) {
			fl = fIE
		}
		if o.isNaN(a) {
			return o.quiet(a), fl
		}
		return o.quiet(b), fl
	}
	x, dx := o.val(a)
	y, dy := o.val(b)
	var fl uint32
	if dx || dy {
		fl = fDE
	}
	if op == '-' {
		y = -y
	}
	sx, sy := math.Signbit(x), math.Signbit(y)
	ix, iy := math.IsInf(x, 0), math.IsInf(y, 0)
	var r *big.Rat
	switch op {
	case '+', '-':
		switch {
		case ix && iy && sx != sy:
			return o.defNaN(), fIE
		case ix:
			return o.inf(sx), fl
		case iy:
			return o.inf(sy), fl
		case x == 0 && y == 0 && sx == sy:
			return o.zero(sx), fl
		}
		r = new(big.Rat).Add(rat(x), rat(y))
		if r.Sign() == 0 {
			return o.zero(o.rc == 1), fl
		}
	case '*':
		switch {
		case ix && y == 0 || iy && x == 0:
			return o.defNaN(), fIE
		case ix || iy:
			return o.inf(sx != sy), fl
		case x == 0 || y == 0:
			return o.zero(sx != sy), fl
		}
		r = new(big.Rat).Mul(rat(x), rat(y))
	case '/':
		switch {
		case ix && iy || x == 0 && y == 0:
			return o.defNaN(), fIE
		case ix:
			return o.inf(sx != sy), fl
		case iy:
			return o.zero(sx != sy), fl
		case y == 0:
			return o.inf(sx != sy), fZE
		case x == 0:
			return o.zero(sx != sy), fl
		}
		r = new(big.Rat).Quo(rat(x), rat(y))
	}
	res, rf := o.pack(r)
	return res, fl | rf
}

func (o oracle) sqrt(_, b uint64) (uint64, uint32) {
	if o.isNaN(b) {
		if o.isSNaN(b) {
			return o.quiet(b), fIE
		}
		return b, 0
	}
	x, den := o.val(b)
	switch {
	case x == 0:
		return o.zero(math.Signbit(x)), 0
	case x < 0:
		return o.defNaN(), fIE
	case math.IsInf(x, 1):
		return b, 0
	}
	var fl uint32
	if den {
		fl = fDE
	}
	bx := new(big.Float).SetPrec(2000).SetFloat64(x)
	u := new(big.Float).SetPrec(o.prec()).SetMode(o.mode()).Sqrt(bx)
	// big's Sqrt rounds to nearest only: correct it by comparing the square
	// (exact at this precision) with x
	sq := func(v *big.Float) int { return new(big.Float).SetPrec(2000).Mul(v, v).Cmp(bx) }
	ulp := new(big.Float).SetMantExp(big.NewFloat(1), u.MantExp(nil)-int(o.prec()))
	step := func(v *big.Float, d int) *big.Float {
		w := new(big.Float).SetPrec(2000)
		if d > 0 {
			return w.Add(v, ulp)
		}
		return w.Sub(v, ulp)
	}
	lo := new(big.Float).SetPrec(2000).Set(u) // the largest float with lo^2 <= x
	for sq(lo) > 0 {
		lo = step(lo, -1)
	}
	for sq(step(lo, 1)) <= 0 {
		lo = step(lo, 1)
	}
	if sq(lo) == 0 {
		u = lo
	} else {
		fl |= fPE
		hi := step(lo, 1)
		switch o.rc {
		case 1, 3:
			u = lo
		case 2:
			u = hi
		default: // x against the square of the midpoint
			mid := new(big.Float).SetPrec(2000).Add(lo, hi)
			mid.Quo(mid, big.NewFloat(2))
			if sq(mid) < 0 { // no tie: a square root's midpoint is never exact
				u = hi
			} else {
				u = lo
			}
		}
	}
	if o.bits == 32 {
		f, _ := u.Float32()
		return uint64(math.Float32bits(f)), fl
	}
	f, _ := u.Float64()
	return math.Float64bits(f), fl
}

// minmax is the oracle of MIN / MAX: the second operand unless the first
// is strictly less / greater; IE for any NaN. DAZ makes the operands zeros.
func (o oracle) minmax(max bool) func(a, b uint64) (uint64, uint32) {
	return func(a, b uint64) (uint64, uint32) {
		if o.daz && o.isDen(a) {
			a &= o.signBit()
		}
		if o.daz && o.isDen(b) {
			b &= o.signBit()
		}
		if o.isNaN(a) || o.isNaN(b) {
			return b, fIE
		}
		x, dx := o.val(a)
		y, dy := o.val(b)
		var fl uint32
		if dx || dy {
			fl = fDE
		}
		if x < y && !max || x > y && max {
			return a, fl
		}
		return b, fl
	}
}

// comis is the oracle of COMIS (signaling) / UCOMIS: ZF, PF, CF.
func (o oracle) comis(signaling bool) func(a, b uint64) (uint64, uint32) {
	return func(a, b uint64) (uint64, uint32) {
		if o.isNaN(a) || o.isNaN(b) {
			var fl uint32
			if signaling || o.isSNaN(a) || o.isSNaN(b) {
				fl = fIE
			}
			return cpu.FlagZF | cpu.FlagPF | cpu.FlagCF, fl
		}
		x, dx := o.val(a)
		y, dy := o.val(b)
		var fl uint32
		if dx || dy {
			fl = fDE
		}
		switch {
		case x < y:
			return cpu.FlagCF, fl
		case x == y:
			return cpu.FlagZF, fl
		}
		return 0, fl
	}
}

// cmpPred is the oracle of CMPSS/CMPSD with predicate p: a mask.
func (o oracle) cmpPred(p int) func(a, b uint64) (uint64, uint32) {
	return func(a, b uint64) (uint64, uint32) {
		un := o.isNaN(a) || o.isNaN(b)
		var fl uint32
		var x, y float64
		if un {
			if p == 1 || p == 2 || p == 5 || p == 6 || o.isSNaN(a) || o.isSNaN(b) {
				fl = fIE
			}
		} else {
			var dx, dy bool
			x, dx = o.val(a)
			y, dy = o.val(b)
			if dx || dy {
				fl = fDE
			}
		}
		t := [8]bool{!un && x == y, !un && x < y, !un && x <= y, un, un || x != y, un || !(x < y), un || !(x <= y), !un}[p]
		if !t {
			return 0, fl
		}
		return 1<<o.bits - 1, fl
	}
}

// toInt is the oracle of the conversions to a signed integer of w bits with
// rounding mode m.
func (o oracle) toInt(w int, m big.RoundingMode) func(a, b uint64) (uint64, uint32) {
	return func(_, b uint64) (uint64, uint32) {
		indef := uint64(1) << (w - 1)
		if o.isNaN(b) {
			return indef, fIE
		}
		x, _ := o.val(b)
		if math.IsInf(x, 0) {
			return indef, fIE
		}
		n, exact := roundInt(rat(x), m)
		lim := new(big.Int).Lsh(big.NewInt(1), uint(w-1))
		if n.Cmp(lim) >= 0 || n.Cmp(new(big.Int).Neg(lim)) < 0 {
			return indef, fIE
		}
		var fl uint32
		if !exact {
			fl = fPE
		}
		return uint64(n.Int64()) & (1<<w - 1), fl // w 64: the mask is all ones
	}
}

// fromInt is the oracle of CVTSI2SS/SD of a 64-bit integer.
func (o oracle) fromInt(_, b uint64) (uint64, uint32) {
	if b == 0 {
		return 0, 0
	}
	return o.pack(new(big.Rat).SetInt64(int64(b)))
}

// narrow is the oracle of CVTSD2SS (o is the 32-bit format).
func (o oracle) narrow(_, b uint64) (uint64, uint32) {
	s := oracle{bits: 64, daz: o.daz}
	if s.isNaN(b) {
		var fl uint32
		if s.isSNaN(b) {
			fl = fIE
		}
		return b>>63<<31 | 0x7FC00000 | b>>29&0x3FFFFF, fl
	}
	x, den := s.val(b)
	switch {
	case math.IsInf(x, 0):
		return o.inf(x < 0), 0
	case x == 0:
		return o.zero(math.Signbit(x)), 0
	}
	res, fl := o.pack(rat(x))
	if den {
		fl |= fDE
	}
	return res, fl
}

// widen is the oracle of CVTSS2SD (o is the 32-bit format).
func (o oracle) widen(_, b uint64) (uint64, uint32) {
	if o.isNaN(b) {
		var fl uint32
		if o.isSNaN(b) {
			fl = fIE
		}
		return b>>31<<63 | 0x7FF8<<48 | (b&(1<<23-1))<<29, fl
	}
	x, den := o.val(b)
	var fl uint32
	if den {
		fl = fDE
	}
	return math.Float64bits(x), fl
}

// rint is the oracle of ROUNDSS/SD with the immediate imm.
func (o oracle) rint(imm int) func(a, b uint64) (uint64, uint32) {
	return func(_, b uint64) (uint64, uint32) {
		if o.isNaN(b) {
			if o.isSNaN(b) {
				return o.quiet(b), fIE
			}
			return b, 0
		}
		x, _ := o.val(b)
		if math.IsInf(x, 0) {
			return b, 0
		}
		m := o.mode()
		if imm&4 == 0 {
			m = oracle{rc: imm & 3}.mode()
		}
		n, exact := roundInt(rat(x), m)
		var fl uint32
		if !exact && imm&8 == 0 {
			fl = fPE
		}
		f, _ := new(big.Float).SetInt(n).Float64() // an integer of at most 53 bits: exact
		f = math.Copysign(f, x)
		if o.bits == 32 {
			return uint64(math.Float32bits(float32(f))), fl
		}
		return math.Float64bits(f), fl
	}
}

// fpOp is one instruction under test: xmm0 = a, the instruction with the
// memory operand b at [rbx+disp32] (code, then the displacement, then
// tail), result in the low inBits... outBits of xmm0.
type fpOp struct {
	name       string
	code, tail string
	in, out    int  // operand and result width in bits
	fbits      int  // the floating-point format of the oracle (0: in)
	cross      bool // run on the whole cross product of the special operands
	orc        func(o oracle) func(a, b uint64) (uint64, uint32)
}

const movqXmm0Rax = "66 48 0f 6e c0"

func fpOps() []fpOp {
	ar := func(op byte) func(o oracle) func(a, b uint64) (uint64, uint32) {
		return func(o oracle) func(a, b uint64) (uint64, uint32) {
			return func(a, b uint64) (uint64, uint32) { return o.arith(op, a, b) }
		}
	}
	var ops []fpOp
	for _, w := range []struct {
		pfx, sfx string
		bits     int
	}{{"f2", "sd", 64}, {"f3", "ss", 32}} {
		add := func(name, opc string, orc func(o oracle) func(a, b uint64) (uint64, uint32)) {
			ops = append(ops, fpOp{name: name + w.sfx, code: w.pfx + " 0f " + opc + " 83", in: w.bits, out: w.bits, orc: orc,
				cross: opc == "58" || opc == "5c" || opc == "59" || opc == "5e"})
		}
		add("add", "58", ar('+'))
		add("sub", "5c", ar('-'))
		add("mul", "59", ar('*'))
		add("div", "5e", ar('/'))
		add("sqrt", "51", func(o oracle) func(a, b uint64) (uint64, uint32) { return o.sqrt })
		add("min", "5d", func(o oracle) func(a, b uint64) (uint64, uint32) { return o.minmax(false) })
		add("max", "5f", func(o oracle) func(a, b uint64) (uint64, uint32) { return o.minmax(true) })
		for _, p := range []int{0, 1, 2, 3, 4, 5, 6, 7} {
			ops = append(ops, fpOp{name: fmt.Sprintf("cmp%s/%d", w.sfx, p), code: w.pfx + " 0f c2 83", tail: fmt.Sprintf("%02x", p),
				in: w.bits, out: w.bits, orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.cmpPred(p) }})
		}
		rnd := map[int]string{64: "66 0f 3a 0b 83", 32: "66 0f 3a 0a 83"}[w.bits]
		for _, imm := range []int{0, 1, 2, 3, 4, 12} {
			ops = append(ops, fpOp{name: fmt.Sprintf("round%s/%d", w.sfx, imm), code: rnd, tail: fmt.Sprintf("%02x", imm),
				in: w.bits, out: w.bits, orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.rint(imm) }})
		}
		cm := map[int]string{64: "66 ", 32: ""}[w.bits]
		flags := "9c 58 25 d5 08 00 00 " + movqXmm0Rax // pushfq; pop rax; and eax, 0x8d5; movq xmm0, rax
		ops = append(ops,
			fpOp{name: "comi" + w.sfx, code: cm + "0f 2f 83", tail: flags, in: w.bits, out: 64,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.comis(true) }},
			fpOp{name: "ucomi" + w.sfx, code: cm + "0f 2e 83", tail: flags, in: w.bits, out: 64,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.comis(false) }},
			fpOp{name: "cvt" + w.sfx + "2si64", code: w.pfx + " 48 0f 2d 83", tail: movqXmm0Rax, in: w.bits, out: 64,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.toInt(64, o.mode()) }},
			fpOp{name: "cvt" + w.sfx + "2si32", code: w.pfx + " 0f 2d 83", tail: movqXmm0Rax, in: w.bits, out: 64,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.toInt(32, o.mode()) }},
			fpOp{name: "cvtt" + w.sfx + "2si64", code: w.pfx + " 48 0f 2c 83", tail: movqXmm0Rax, in: w.bits, out: 64,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.toInt(64, big.ToZero) }},
			fpOp{name: "cvtsi2" + w.sfx, code: w.pfx + " 48 0f 2a 83", in: 64, out: w.bits, fbits: w.bits,
				orc: func(o oracle) func(a, b uint64) (uint64, uint32) { return o.fromInt }},
		)
	}
	ops = append(ops,
		fpOp{name: "cvtsd2ss", code: "f2 0f 5a 83", in: 64, out: 32,
			orc: func(o oracle) func(a, b uint64) (uint64, uint32) { o.bits = 32; return o.narrow }},
		fpOp{name: "cvtss2sd", code: "f3 0f 5a 83", in: 32, out: 64,
			orc: func(o oracle) func(a, b uint64) (uint64, uint32) { o.bits = 32; return o.widen }},
	)
	return ops
}

// operands returns special and n random operand pairs of the given width:
// every special value as the second operand, with every special value
// (cross) or four of them as the first.
func operands(bits int, r *rand.Rand, n int, cross bool) [][2]uint64 {
	p, emaxF := uint64(52), uint64(0x7FF)
	if bits == 32 {
		p, emaxF = 23, 0xFF
	}
	mk := func(neg bool, e, m uint64) uint64 {
		v := e<<p | m&(1<<p-1)
		if neg {
			v |= 1 << (bits - 1)
		}
		return v
	}
	bias := emaxF / 2
	all := uint64(1)<<p - 1
	var sp []uint64
	for _, neg := range []bool{false, true} {
		sp = append(sp, mk(neg, 0, 0), mk(neg, 0, 1), mk(neg, 0, all), mk(neg, 0, 1<<(p-1)), // zero, denormals
			mk(neg, 1, 0), mk(neg, 1, 1), mk(neg, emaxF-1, all), mk(neg, emaxF-1, all-1), // smallest normals, largest
			mk(neg, emaxF, 0), mk(neg, emaxF, 1<<(p-1)), mk(neg, emaxF, 1<<(p-1)|5), mk(neg, emaxF, 3), // inf, QNaN, SNaN
			mk(neg, bias, 0), mk(neg, bias, 1), mk(neg, bias-1, all), mk(neg, bias+1, 0), mk(neg, bias-1, 0), // 1, 1+ulp, 1-ulp/2, 2, 0.5
			mk(neg, bias+1, 1<<(p-1)), mk(neg, bias+p, 1), mk(neg, bias+p+1, 1), mk(neg, bias-1, 1<<(p-1)), // 3, 2^p+2, 2^(p+1)+4, 0.75
			mk(neg, bias+bias/2+1, 0), mk(neg, bias-bias/2, 0), mk(neg, bias-bias/2-p/2, all), // near sqrt of the range ends
			mk(neg, bias+31, 0), mk(neg, bias+30, all), mk(neg, bias+63, 0), mk(neg, bias+62, all), mk(neg, bias+31, 1), // integer limits
			mk(neg, bias+1, 1<<(p-2)), mk(neg, bias+2, 1<<(p-3)), mk(neg, bias, 1<<(p-1)), mk(neg, bias-2, 0)) // 2.5, 4.5, 1.5, 0.25
	}
	var out [][2]uint64
	for _, b := range sp {
		if cross {
			for _, a := range sp {
				out = append(out, [2]uint64{a, b})
			}
			continue
		}
		for range 4 {
			out = append(out, [2]uint64{sp[r.Intn(len(sp))], b})
		}
	}
	mant := func() uint64 {
		switch r.Intn(4) {
		case 0:
			return r.Uint64() & all &^ (1<<uint(r.Intn(int(p))) - 1) // trailing zeros: ties and exact results
		case 1:
			return all &^ (1<<uint(r.Intn(int(p))) - 1)
		}
		return r.Uint64() & all
	}
	exp := func() uint64 {
		switch r.Intn(6) {
		case 0:
			return uint64(r.Intn(int(p) + 4)) // denormals and the smallest normals
		case 1:
			return emaxF - 1 - uint64(r.Intn(4))
		case 2, 3:
			return bias - 3 + uint64(r.Intn(7))
		}
		return 1 + uint64(r.Intn(int(emaxF-1)))
	}
	one := func() uint64 {
		if r.Intn(12) == 0 {
			return sp[r.Intn(len(sp))]
		}
		return mk(r.Intn(2) == 0, exp(), mant())
	}
	for range n {
		a := one()
		b := one()
		e := a >> p & emaxF
		switch r.Intn(6) {
		case 0: // close values: cancellation
			b = a + uint64(r.Intn(5)) - 2
			if r.Intn(2) == 0 {
				b ^= 1 << (bits - 1)
			}
		case 1: // products and quotients at the underflow threshold
			if e2 := int64(bias) + 1 - int64(e) + int64(r.Intn(5)) - 2; e2 > 0 && e2 < int64(emaxF) {
				b = mk(r.Intn(2) == 0, uint64(e2), mant())
			}
		case 2: // and at the overflow threshold
			if e2 := 3*int64(bias) - int64(e) + int64(r.Intn(5)) - 2; e2 > 0 && e2 < int64(emaxF) {
				b = mk(r.Intn(2) == 0, uint64(e2), mant())
			}
		}
		out = append(out, [2]uint64{a, b})
	}
	return out
}

const (
	fpIn   = cpu.TData          // pairs: a, b (8 bytes each)
	fpOut  = cpu.TData + 0x8000 // per pair: result (8 bytes), MXCSR (4 bytes)
	fpMode = cpu.TData + 0xF000 // the MXCSR value of the run
	fpMax  = 1000               // pairs per run
)

func fpLE32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// fpProgram runs op over n pairs: MXCSR is loaded with the mode (flags
// clear) before each, and each result is stored with the MXCSR after it.
func fpProgram(op fpOp, n int) []byte {
	code := hexBytes("0f ae 16") // ldmxcsr [rsi]
	for i := range n {
		d := uint32(16 * i)
		code = cpu.Cat(code,
			hexBytes("f3 0f 7e 83"), fpLE32(d), // movq xmm0, [rbx+d]
			hexBytes(op.code), fpLE32(d+8), hexBytes(op.tail),
			hexBytes("66 0f d6 82"), fpLE32(d), // movq [rdx+d], xmm0
			hexBytes("0f ae 9a"), fpLE32(d+8), // stmxcsr [rdx+d+8]
			hexBytes("0f ae 16")) // ldmxcsr [rsi]
	}
	return cpu.Cat(code, cpu.Stop())
}

func fpEngines(t *testing.T) map[string]cpu.Engine {
	engines := map[string]cpu.Engine{"interp": cpu.EngineInterp, "block": cpu.EngineBlock, "check": cpu.EngineCheck}
	if jit.Available {
		x, err := jit.NewExecutor(4 << 20)
		if err != nil {
			t.Fatal(err)
		}
		cpu.RegisterBlockExecutor(x)
		t.Cleanup(func() { cpu.RegisterBlockExecutor(nil) })
		engines["jit"], engines["checkjit"] = cpu.EngineJIT, cpu.EngineCheckJIT
	}
	return engines
}

// TestFPExactOracle: every scalar floating-point instruction, in all four
// rounding modes with and without DAZ and FTZ, on special and random
// operands, under every engine, against the oracle (result and flags).
func TestFPExactOracle(t *testing.T) {
	engines := fpEngines(t)
	random := 1500
	if testing.Short() {
		random = 200
	}
	mask := func(bits int) uint64 {
		if bits == 32 {
			return 1<<32 - 1
		}
		return ^uint64(0)
	}
	for oi, op := range fpOps() {
		pairs := operands(op.in, rand.New(rand.NewSource(int64(oi)+1)), random, op.cross)
		fbits := op.in
		if op.fbits != 0 {
			fbits = op.fbits
		}
		for mode := range 16 {
			o := oracle{bits: fbits, rc: mode & 3, daz: mode&4 != 0, ftz: mode&8 != 0}
			orc := op.orc(o)
			for at := 0; at < len(pairs); at += fpMax {
				chunk := pairs[at:min(at+fpMax, len(pairs))]
				code := fpProgram(op, len(chunk))
				for name, eng := range engines {
					c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
						c.R[cpu.RBX], c.R[cpu.RDX], c.R[cpu.RSI] = fpIn, fpOut, fpMode
						c.Mem.W32(fpMode, o.mxcsr())
						for i, p := range chunk {
							c.Mem.W64(fpIn+uint64(16*i), p[0])
							c.Mem.W64(fpIn+uint64(16*i)+8, p[1])
						}
					})
					c.Run(20 * fpMax)
					if !c.Stop {
						t.Fatalf("%s %s: did not finish", op.name, name)
					}
					bad := 0
					for i, p := range chunk {
						want, wfl := orc(p[0]&mask(op.in), p[1]&mask(op.in))
						got := c.Mem.R64(fpOut+uint64(16*i)) & mask(op.out)
						gmx := c.Mem.R32(fpOut + uint64(16*i) + 8)
						if got != want&mask(op.out) || gmx != o.mxcsr()|wfl {
							t.Errorf("%s %s mxcsr %#x: a %#x b %#x: result %#x mxcsr %#x, want %#x flags %#x",
								op.name, name, o.mxcsr(), p[0]&mask(op.in), p[1]&mask(op.in), got, gmx, want&mask(op.out), wfl)
							if bad++; bad > 5 {
								break
							}
						}
					}
					cpu.ReleaseCode(c.Mem)
					if bad != 0 {
						return
					}
				}
			}
		}
	}
}

// TestFPNativeDefault: with the default control bits the scalar forms still
// run as native code (the stop hypercall is the first exit), whatever the
// flags are, and MXCSR gets the flags of the native operations.
func TestFPNativeDefault(t *testing.T) {
	x := newExec(t, 1<<20)
	third := 1.0 / 3
	for _, tc := range []struct {
		code string
		a, b float64
		rax  uint64
		fl   uint32
	}{
		{"f2 0f 58 c1", 1, 2, 0, 0},                                 // addsd: exact
		{"f2 0f 58 c1", 1, 1e-30, 0, fPE},                           // inexact
		{"f2 0f 58 c1", 1.7e308, 1.7e308, 0, fOE | fPE},             // overflow
		{"f2 0f 5c c1", 3e-308, 2.5e-308, 0, 0},                     // subsd: a denormal result is exact
		{"f2 0f 59 c1", 3, third, 0, fPE},                           // mulsd
		{"f2 0f 59 c1", 1e200, 1e200, 0, fOE | fPE},                 //
		{"f2 0f 59 c1", 0, 5, 0, 0},                                 // a zero operand
		{"f2 0f 5e c1", 1, 3, 0, fPE},                               // divsd
		{"f2 0f 5e c1", 1, 4, 0, 0},                                 //
		{"66 0f 2e c1", 1, 2, 0, 0},                                 // ucomisd
		{"f2 0f 2c c1", 0, 2.5, 0, fPE},                             // cvttsd2si eax, xmm1
		{"f2 48 0f 2c c1", 0, -4, 0, 0},                             // cvttsd2si rax, xmm1
		{"f2 48 0f 2a c0", 0, 0, 1<<53 + 1, fPE},                    // cvtsi2sd xmm0, rax
		{"f3 48 0f 2a c0", 0, 0, 1 << 24, 0},                        // cvtsi2ss xmm0, rax
		{"f2 0f 58 c1 f2 0f 5e c1", 1.7e308, 1.7e308, 0, fOE | fPE}, // two ops: inf / 1.7e308 bails, the flags of the first stay
	} {
		for _, mx := range []uint32{0x1F80, 0x1F80 | fPE, 0x1F80 | fIE | fUE} {
			code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
			setup := sseSetup(1, func(c *cpu.CPU) {
				c.MXCSR = mx
				c.R[cpu.RAX] = tc.rax
			})
			full := func(c *cpu.CPU) {
				setup(c)
				c.X[0].SetF64(0, tc.a)
				c.X[1].SetF64(0, tc.b)
			}
			res, d := cpu.CompareDirect(t, x, code, full, 100, nil, false)
			if d != "" {
				t.Errorf("%s %v %v mxcsr %#x: %s", tc.code, tc.a, tc.b, mx, d)
			}
			if two := len(tc.code) > 20; !two && res.First.Reason != cpu.ExitExt || two && (res.First.Reason != cpu.ExitUntranslated || res.First.Op != 1) {
				t.Errorf("%s %v %v mxcsr %#x: exit %+v: not native", tc.code, tc.a, tc.b, mx, res.First)
			}
			c := cpu.TMachine(t, cpu.EngineInterp, code, full) // the reference agrees with the test's own flags
			c.Run(10)
			if c.MXCSR != mx|tc.fl {
				t.Errorf("%s %v %v mxcsr %#x: reference MXCSR %#x, want flags %#x", tc.code, tc.a, tc.b, mx, c.MXCSR, tc.fl)
			}
			if d := cpu.CompareCheckJIT(t, x, code, full, 100); d != "" {
				t.Errorf("%s %v %v mxcsr %#x: ref/checkjit:%s", tc.code, tc.a, tc.b, mx, d)
			}
		}
	}
}

// fpLoop is a loop of n iterations, each a division, a multiplication, two
// additions and two conversions on a running value, every result stored at
// [rdx+8*i] with MXCSR at [r8+4*i]; when sw is set, an LDMXCSR of
// [rsi+4*(i&3)] switches the mode at the top of every iteration, else only
// when i reaches rdi (to [rsi+4]) and r9 (back to [rsi]).
func fpLoop(sw bool) []byte {
	top := "48 89 c8 83 e0 03 0f ae 14 86" // mov rax, rcx; and eax, 3; ldmxcsr [rsi+rax*4]
	if !sw {
		// cmp rcx, rdi; jne +4; ldmxcsr [rsi+4]; cmp rcx, r9; jne +3; ldmxcsr [rsi]
		top = "48 39 f9 75 04 0f ae 56 04 4c 39 c9 75 03 0f ae 16"
	}
	body := top +
		" f2 0f 10 c1" + // movsd xmm0, xmm1
		" f2 0f 5e c2" + // divsd xmm0, xmm2
		" f2 0f 59 c3" + // mulsd xmm0, xmm3
		" f2 0f 58 c8" + // addsd xmm1, xmm0
		" f2 48 0f 2c c1" + // cvttsd2si rax, xmm1
		" f2 48 0f 2a e0" + // cvtsi2sd xmm4, rax
		" f2 0f 58 ec" + // addsd xmm5, xmm4
		" f2 0f 11 0c ca" + // movsd [rdx+rcx*8], xmm1
		" 41 0f ae 1c 88" + // stmxcsr [r8+rcx*4]
		" 48 ff c1" + // inc rcx
		" 4c 39 d1" // cmp rcx, r10
	b := hexBytes(body)
	return cpu.Cat(b, []byte{0x72, byte(-(len(b) + 2))}, cpu.Stop()) // jb top
}

func fpLoopSetup(n, at1, at2 uint64, modes [4]uint32) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		c.R[cpu.RCX], c.R[cpu.RDX], c.R[cpu.R8], c.R[cpu.RSI] = 0, cpu.TData, cpu.TData+0x8000, cpu.TData+0xF000
		c.R[cpu.RDI], c.R[cpu.R9], c.R[cpu.R10] = at1, at2, n
		for i, m := range modes {
			c.Mem.W32(cpu.TData+0xF000+uint64(4*i), m)
		}
		c.X[1].SetF64(0, 1)
		c.X[2].SetF64(0, 1000)
		c.X[3].SetF64(0, 1.0000001)
		c.X[5].SetF64(0, 0)
	}
}

// TestFPModeSwitchLoop: a hot loop under the JIT whose MXCSR mode changes
// every iteration (all four rounding modes, FTZ/DAZ), and one that runs
// chained in the default mode, switches once to another mode and back; the
// results and the MXCSR after every iteration are the reference's, the
// default-mode part runs natively (no floating-point op is left to Go), and
// slices of every length give the same.
func TestFPModeSwitchLoop(t *testing.T) {
	x := newExec(t, 4<<20)
	for _, tc := range []struct {
		name  string
		sw    bool
		modes [4]uint32
	}{
		{"every iteration", true, [4]uint32{0x1F80, 0x3F80, 0x5F80, 0xFFC0}},
		{"once and back", false, [4]uint32{0x1F80, 0x5F80}},
		{"flags kept", false, [4]uint32{0x1FBF, 0x7FBF}},
	} {
		code, setup := fpLoop(tc.sw), fpLoopSetup(3000, 1000, 2000, tc.modes)
		for _, budgets := range [][]int{{1 << 20}, {7, 1000, 13, 50000, 1, 1 << 20}, {997, 997, 997, 997, 997, 997, 997, 997, 1 << 20}} {
			if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
				t.Errorf("%s %v: %s", tc.name, budgets, d)
			}
		}
	}
	// the test itself: the loop runs to its end, in the modes asked for, and the modes matter
	ref := func(sw bool, modes [4]uint32) *cpu.CPU {
		c := cpu.TMachine(t, cpu.EngineInterp, fpLoop(sw), fpLoopSetup(3000, 1000, 2000, modes))
		c.Run(1 << 20)
		return c
	}
	m0, m1 := ref(true, [4]uint32{0x1F80, 0x3F80, 0x5F80, 0xFFC0}), ref(true, [4]uint32{0x1F80, 0x1F80, 0x1F80, 0x1F80})
	if m0.R[cpu.RCX] != 3000 || !m0.Stop || m0.Mem.R32(cpu.TData+0x8000+4*2999)&0xFFC0 != 0xFFC0 || m0.Mem.R32(cpu.TData+0x8000+4*2998)&0xFFC0 != 0x5F80 ||
		m0.Mem.R64(cpu.TData+8*2999) == m1.Mem.R64(cpu.TData+8*2999) || m1.MXCSR != 0x1FA0 {
		t.Errorf("loop: %d iterations, MXCSR log %#x %#x, last results %#x %#x, default-mode MXCSR %#x", m0.R[cpu.RCX],
			m0.Mem.R32(cpu.TData+0x8000+4*2998), m0.Mem.R32(cpu.TData+0x8000+4*2999), m0.Mem.R64(cpu.TData+8*2999), m1.Mem.R64(cpu.TData+8*2999), m1.MXCSR)
	}
	// the default-mode loop alone: no exit at a floating-point op
	before := x.UntranslatedKinds()
	code, setup := fpLoop(false), fpLoopSetup(3000, 1<<40, 1<<40, [4]uint32{0x1F80})
	if d := cpu.CompareEngineJIT(t, x, code, setup, []int{1 << 20}); d != "" {
		t.Error(d)
	}
	after := x.UntranslatedKinds()
	for _, k := range []cpu.OpKind{cpu.KindSseArith, cpu.KindSseCvtIF, cpu.KindSseCvtFI} {
		if after[k] != before[k] {
			t.Errorf("default mode: %d exits at %v ops: not native", after[k]-before[k], k)
		}
	}
}

// TestFPThreads: two threads of one address space (one translation cache),
// one in the default mode and one rounding upwards with FTZ, run the same
// code in alternating slices under the JIT; each gets the results the
// reference computes for its mode.
func TestFPThreads(t *testing.T) {
	x := newExec(t, 4<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	code := fpLoop(false)
	modes := [2]uint32{0x1F80, 0xDF80}
	mk := func(eng cpu.Engine, mode uint32, data uint64) func(c *cpu.CPU) {
		return func(c *cpu.CPU) {
			fpLoopSetup(1500, 1<<40, 1<<40, [4]uint32{})(c)
			c.Engine, c.MXCSR = eng, mode
			c.R[cpu.RDX], c.R[cpu.R8] = data, data+0x3000
		}
	}
	var want [2][]byte
	for i, m := range modes {
		c := cpu.TMachine(t, cpu.EngineInterp, code, mk(cpu.EngineInterp, m, cpu.TData))
		c.Run(1 << 20)
		want[i] = c.Mem.ReadBytes(cpu.TData, 0x6000)
	}
	a := cpu.TMachine(t, cpu.EngineJIT, code, mk(cpu.EngineJIT, modes[0], cpu.TData))
	defer cpu.ReleaseCode(a.Mem)
	b := cpu.New(a.Mem)
	b.Hyper, b.RIP = a.Hyper, cpu.TCode
	mk(cpu.EngineJIT, modes[1], cpu.TData+0x6000)(b)
	for i := 0; !(a.Stop && b.Stop) && i < 1000; i++ {
		for _, c := range []*cpu.CPU{a, b} {
			if !c.Stop { // Run clears Stop at entry: a stopped thread is not run again
				c.Run(700 + 13*i)
			}
		}
	}
	if !a.Stop || !b.Stop {
		t.Fatal("the threads did not finish")
	}
	for i, off := range []uint64{0, 0x6000} {
		if got := a.Mem.ReadBytes(cpu.TData+off, 0x6000); string(got) != string(want[i]) {
			t.Errorf("thread %d (MXCSR %#x): results differ from the reference", i, modes[i])
		}
	}
	if a.R[cpu.RCX] != 1500 || b.R[cpu.RCX] != 1500 || string(want[0]) == string(want[1]) {
		t.Errorf("the loops ran %d and %d iterations, results equal in both modes: %v", a.R[cpu.RCX], b.R[cpu.RCX], string(want[0]) == string(want[1]))
	}
}

// TestFPPacked: the packed and horizontal forms give, per element, what the
// scalar instruction gives (which TestFPExactOracle checks), and the union
// of the elements' flags; in all engines.
func TestFPPacked(t *testing.T) {
	engines := fpEngines(t)
	r := rand.New(rand.NewSource(77))
	sd := operands(64, r, 60, false)
	ss := operands(32, r, 120, false)
	r.Shuffle(len(sd), func(i, j int) { sd[i], sd[j] = sd[j], sd[i] })
	r.Shuffle(len(ss), func(i, j int) { ss[i], ss[j] = ss[j], ss[i] })
	sd = sd[:48]
	// scalar runs op (prefix f2/f3) on (a, b) under mx on the reference
	scalar := func(pfx string, opc byte, mx uint32, a, b uint64) (uint64, uint32) {
		code := cpu.Cat(hexBytes(pfx), []byte{0x0F, opc, 0xC1}, cpu.Stop())
		c := cpu.TMachine(t, cpu.EngineInterp, code, func(c *cpu.CPU) {
			c.MXCSR = mx
			c.X[0].SetQ(0, a)
			c.X[1].SetQ(0, b)
		})
		c.Run(10)
		return c.X[0].Q(0), c.MXCSR
	}
	for _, mx := range []uint32{0x1F80, 0x3F80, 0x5FC0, 0xFF80, 0x1FA0} {
		for _, opc := range []byte{0x58, 0x59, 0x5C, 0x5E, 0x51, 0x5D, 0x5F} {
			for i := 0; i+1 < len(sd); i += 2 {
				var a, b, wantPD, wantPS cpu.Vec
				flPD, flPS := mx, mx
				for k := range 2 {
					a.SetQ(k, sd[i+k][0])
					b.SetQ(k, sd[i+k][1])
					v, f := scalar("f2", opc, mx, sd[i+k][0], sd[i+k][1])
					wantPD.SetQ(k, v)
					flPD |= f
				}
				var a4, b4 cpu.Vec
				for k := range 4 {
					p := ss[(2*i+k)%len(ss)]
					a4.SetD(k, uint32(p[0]))
					b4.SetD(k, uint32(p[1]))
					v, f := scalar("f3", opc, mx, p[0]&0xFFFFFFFF, p[1]&0xFFFFFFFF)
					wantPS.SetD(k, uint32(v))
					flPS |= f
				}
				for name, eng := range engines {
					for _, f := range []struct {
						pfx        []byte
						a, b, want cpu.Vec
						fl         uint32
					}{{[]byte{0x66}, a, b, wantPD, flPD}, {nil, a4, b4, wantPS, flPS}} {
						code := cpu.Cat(f.pfx, []byte{0x0F, opc, 0xC1}, cpu.Stop())
						c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) { c.MXCSR, c.X[0], c.X[1] = mx, f.a, f.b })
						c.Run(10)
						if c.X[0] != f.want || c.MXCSR != f.fl {
							t.Fatalf("%s %x 0f %02x mxcsr %#x: a %x b %x: got %x mxcsr %#x, want %x %#x", name, f.pfx, opc, mx, f.a, f.b, c.X[0], c.MXCSR, f.want, f.fl)
						}
						cpu.ReleaseCode(c.Mem)
					}
				}
			}
		}
	}
	// HADDPD/HSUBPD/ADDSUBPD and DPPD from the scalar add, sub and mul
	for _, mx := range []uint32{0x1F80, 0x7F80, 0x9FC0} {
		for i := 0; i+1 < len(sd); i += 2 {
			var a, b cpu.Vec
			a.SetQ(0, sd[i][0])
			a.SetQ(1, sd[i][1])
			b.SetQ(0, sd[i+1][0])
			b.SetQ(1, sd[i+1][1])
			type want struct {
				v  cpu.Vec
				fl uint32
			}
			two := func(op0, op1 byte, x0, y0, x1, y1 uint64) (w want) {
				v0, f0 := scalar("f2", op0, mx, x0, y0)
				v1, f1 := scalar("f2", op1, mx, x1, y1)
				w.v.SetQ(0, v0)
				w.v.SetQ(1, v1)
				w.fl = f0 | f1
				return
			}
			p0, f0 := scalar("f2", 0x59, mx, a.Q(0), b.Q(0))
			p1, f1 := scalar("f2", 0x59, mx, a.Q(1), b.Q(1))
			sum, f2 := scalar("f2", 0x58, mx, p0, p1)
			var dp cpu.Vec
			dp.SetQ(0, sum)
			for code, w := range map[string]want{
				"66 0f 7c c1":          two(0x58, 0x58, a.Q(0), a.Q(1), b.Q(0), b.Q(1)),
				"66 0f 7d c1":          two(0x5C, 0x5C, a.Q(0), a.Q(1), b.Q(0), b.Q(1)),
				"66 0f d0 c1":          two(0x5C, 0x58, a.Q(0), b.Q(0), a.Q(1), b.Q(1)),
				"66 0f 3a 41 c1 31":    {dp, f0 | f1 | f2},
				"66 0f 5a c1 0f 5a c0": {}, // cvtpd2ps; cvtps2pd: checked against the engines only
			} {
				ref := cpu.TMachine(t, cpu.EngineInterp, cpu.Cat(hexBytes(code), cpu.Stop()), func(c *cpu.CPU) { c.MXCSR, c.X[0], c.X[1] = mx, a, b })
				ref.Run(10)
				if w.fl != 0 && (ref.X[0] != w.v || ref.MXCSR != w.fl) {
					t.Fatalf("%s mxcsr %#x: a %x b %x: got %x mxcsr %#x, want %x %#x", code, mx, a, b, ref.X[0], ref.MXCSR, w.v, w.fl)
				}
				for name, eng := range engines {
					c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(code), cpu.Stop()), func(c *cpu.CPU) { c.MXCSR, c.X[0], c.X[1] = mx, a, b })
					c.Run(10)
					if c.X[0] != ref.X[0] || c.MXCSR != ref.MXCSR {
						t.Fatalf("%s %s mxcsr %#x: differs from the reference", name, code, mx)
					}
					cpu.ReleaseCode(c.Mem)
				}
			}
		}
	}
}

// TestFPUnmasked: an unmasked exception faults at the instruction with the
// STATUS_FLOAT_* code, the flag set and the destination unchanged; masked,
// the same operation completes. In all engines.
func TestFPUnmasked(t *testing.T) {
	engines := fpEngines(t)
	denormal := math.Float64frombits(1)
	for _, tc := range []struct {
		name  string
		code  string
		a, b  float64
		flag  uint32 // the exception to unmask
		raise uint32 // flags set at the fault
		exc   uint32
		mfl   uint32 // the flags of the masked operation
	}{
		{"divide by zero", "f2 0f 5e c1", 1, 0, fZE, fZE, cpu.ExcFltDivZero, fZE},
		{"invalid", "f2 0f 5e c1", 0, 0, fIE, fIE, cpu.ExcFltInvalid, fIE},
		{"invalid sqrt", "f2 0f 51 c1", 5, -1, fIE, fIE, cpu.ExcFltInvalid, fIE},
		{"denormal", "f2 0f 58 c1", 1, denormal, fDE, fDE, cpu.ExcFltDenormal, fDE | fPE},
		{"overflow", "f2 0f 59 c1", 1e200, 1e200, fOE, fOE | fPE, cpu.ExcFltOverflow, fOE | fPE},
		{"underflow", "f2 0f 59 c1", 1e-200, 1e-200, fUE, fUE | fPE, cpu.ExcFltUnderflow, fUE | fPE},
		{"underflow, exact", "f2 0f 59 c1", 0.5, 2.2250738585072014e-308, fUE, fUE, cpu.ExcFltUnderflow, 0},
		{"inexact", "f2 0f 5e c1", 1, 3, fPE, fPE, cpu.ExcFltInexact, fPE},
		{"inexact conversion", "f2 0f 2d c1", 7, 2.5, fPE, fPE, cpu.ExcFltInexact, fPE},
		{"packed", "66 0f 5e c1", 1, 0, fZE, fZE, cpu.ExcFltDivZero, fZE},
		{"comisd qnan", "66 0f 2f c1", 1, math.NaN(), fIE, fIE, cpu.ExcFltInvalid, fIE},
	} {
		for name, eng := range engines {
			for _, masked := range []bool{false, true} {
				mx := uint32(0x1F80)
				if !masked {
					mx &^= tc.flag << 7
				}
				var before cpu.Vec
				c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(tc.code), cpu.Stop()), func(c *cpu.CPU) {
					c.MXCSR = mx
					c.R[cpu.RAX] = 0x1234
					c.X[0].SetF64(0, tc.a)
					c.X[0].SetF64(1, 3)
					c.X[1].SetF64(0, tc.b)
					c.X[1].SetF64(1, 4)
					before = c.X[0]
				})
				var exc *cpu.Exception
				func() {
					defer func() {
						if r := recover(); r != nil {
							exc, _ = r.(*cpu.Exception)
							if exc == nil {
								panic(r)
							}
						}
					}()
					c.Run(10)
				}()
				cpu.ReleaseCode(c.Mem)
				switch {
				case masked && exc != nil:
					t.Errorf("%s %s masked: %v", tc.name, name, exc)
				case masked && c.MXCSR != mx|tc.mfl:
					t.Errorf("%s %s masked: MXCSR %#x, want flags %#x", tc.name, name, c.MXCSR, tc.mfl)
				case masked:
				case exc == nil:
					t.Errorf("%s %s: no exception (MXCSR %#x)", tc.name, name, c.MXCSR)
				case exc.Code != tc.exc || exc.Addr != cpu.TCode || c.RIP != cpu.TCode || c.MXCSR != mx|tc.raise ||
					c.X[0] != before || c.R[cpu.RAX] != 0x1234 || len(exc.Params) != 2 || exc.Params[1] != uint64(c.MXCSR):
					t.Errorf("%s %s: exception %#x at %#x params %#x, RIP %#x MXCSR %#x xmm0 %x; want %#x at %#x, MXCSR %#x, xmm0 unchanged",
						tc.name, name, exc.Code, exc.Addr, exc.Params, c.RIP, c.MXCSR, c.X[0], tc.exc, uint64(cpu.TCode), mx|tc.raise)
				}
			}
		}
	}
}

// fpFault runs code under eng and returns the exception it raises (nil: none).
func fpFault(t *testing.T, eng cpu.Engine, code []byte, setup func(c *cpu.CPU)) (c *cpu.CPU, exc *cpu.Exception) {
	t.Helper()
	c = cpu.TMachine(t, eng, code, setup)
	defer cpu.ReleaseCode(c.Mem)
	defer func() {
		if r := recover(); r != nil {
			var ok bool
			if exc, ok = r.(*cpu.Exception); !ok {
				panic(r)
			}
		}
	}()
	c.Run(10)
	return
}

// TestFPDPStages: DPPS/DPPD determine their exceptions separately for the
// multiplications, the first and the second additions, in this order (SDM):
// an unmasked one ends the instruction before the later steps, with the
// flags of the earlier ones set and the destination unchanged.
func TestFPDPStages(t *testing.T) {
	engines := fpEngines(t)
	vec := func(x ...float32) (v cpu.Vec) {
		for i, f := range x {
			v.SetF32(i, f)
		}
		return
	}
	vec2 := func(x, y float64) (v cpu.Vec) {
		v.SetF64(0, x)
		v.SetF64(1, y)
		return
	}
	inf := float32(math.Inf(1))
	for _, tc := range []struct {
		name   string
		code   string
		a, b   cpu.Vec
		unmask uint32
		raise  uint32
		exc    uint32
	}{
		{"overflow of the products, invalid sum", "66 0f 3a 41 c1 33", vec2(1e200, -1e200), vec2(1e200, 1e200), fOE, fOE | fPE, cpu.ExcFltOverflow},
		{"the same, both unmasked", "66 0f 3a 41 c1 33", vec2(1e200, -1e200), vec2(1e200, 1e200), fOE | fIE, fOE | fPE, cpu.ExcFltOverflow},
		{"inexact product, invalid sum", "66 0f 3a 40 c1 ff", vec(1.1, 1, inf, -inf), vec(1.1, 1, 1, 1), fIE, fIE | fPE, cpu.ExcFltInvalid},
		{"invalid second sum", "66 0f 3a 40 c1 ff", vec(inf, 1, -inf, 1), vec(1, 1, 1, 1), fIE, fIE, cpu.ExcFltInvalid},
		{"tiny product", "66 0f 3a 40 c1 ff", vec(1e-30, 1, 1, 1.1), vec(1e-30, 1, 1, 1), fUE, fUE | fPE, cpu.ExcFltUnderflow},
		{"underflow masked, inexact sum", "66 0f 3a 41 c1 33", vec2(1, 0x1p-60), vec2(1, 1), fPE, fPE, cpu.ExcFltInexact},
	} {
		for name, eng := range engines {
			mx := uint32(0x1F80) &^ (tc.unmask << 7)
			c, exc := fpFault(t, eng, cpu.Cat(hexBytes(tc.code), cpu.Stop()), func(c *cpu.CPU) { c.MXCSR, c.X[0], c.X[1] = mx, tc.a, tc.b })
			if exc == nil || exc.Code != tc.exc || c.MXCSR != mx|tc.raise || c.X[0] != tc.a || c.RIP != cpu.TCode {
				t.Errorf("%s %s: exception %v MXCSR %#x xmm0 %x, want %#x flags %#x, xmm0 unchanged", tc.name, name, exc, c.MXCSR, c.X[0], tc.exc, tc.raise)
			}
		}
	}
}

// TestFPLoadControl: LDMXCSR, FXRSTOR and XRSTOR of a value with a reserved
// bit (outside FXSAVE's MXCSR_MASK) raise #GP and load nothing; a flag
// loaded together with its cleared mask does not trap, not even at the next
// instruction, until one raises the exception anew.
func TestFPLoadControl(t *testing.T) {
	for name, eng := range fpEngines(t) {
		for _, code := range []string{"0f ae 13", "0f ae 0b", "0f ae 2b"} { // ldmxcsr, fxrstor, xrstor [rbx]
			c, exc := fpFault(t, eng, cpu.Cat(hexBytes(code), cpu.Stop()), func(c *cpu.CPU) {
				c.R[cpu.RBX] = fpIn
				c.Mem.W32(fpIn, 0x00011F80)
				c.Mem.W32(fpIn+0x18, 0x00011F80)
			})
			if exc == nil || exc.Code != cpu.ExcAccessViolation || len(exc.Params) != 2 || exc.Params[0] != 0 || exc.Params[1] != ^uint64(0) ||
				c.MXCSR != 0x1F80 || c.RIP != cpu.TCode || c.FPU.CW != 0x27F {
				t.Errorf("%s %s: exception %v MXCSR %#x FCW %#x, want #GP and no change", code, name, exc, c.MXCSR, c.FPU.CW)
			}
		}
		// fxsave [rbx]; ldmxcsr [rbx+0x1c] (MXCSR_MASK)
		c, exc := fpFault(t, eng, cpu.Cat(hexBytes("0f ae 03 0f ae 53 1c"), cpu.Stop()), func(c *cpu.CPU) { c.R[cpu.RBX] = fpIn })
		if exc != nil || c.MXCSR != 0xFFFF {
			t.Errorf("%s: LDMXCSR of MXCSR_MASK: exception %v MXCSR %#x", name, exc, c.MXCSR)
		}
		// ldmxcsr [rbx]; divsd xmm0, xmm1 (1/4); divsd xmm2, xmm3 (1/0)
		c, exc = fpFault(t, eng, cpu.Cat(hexBytes("0f ae 13 f2 0f 5e c1 f2 0f 5e d3"), cpu.Stop()), func(c *cpu.CPU) {
			c.R[cpu.RBX] = fpIn
			c.Mem.W32(fpIn, 0x1F80&^(fZE<<7)|fZE)
			c.X[0].SetF64(0, 1)
			c.X[1].SetF64(0, 4)
			c.X[2].SetF64(0, 1)
		})
		if exc == nil || exc.Code != cpu.ExcFltDivZero || exc.Addr != cpu.TCode+7 || c.X[0].F64(0) != 0.25 {
			t.Errorf("%s: a pending unmasked flag: exception %v xmm0 %v, want it at the second division", name, exc, c.X[0].F64(0))
		}
	}
}

// TestFPModeTemplates: address spaces that share templates and run the same
// code in different modes get their own translations in either order (the
// exact-mode plan ends before the floating-point op), and a space that saw
// an exact-mode thread translates floating point again after 2^16 calls
// without one.
func TestFPModeTemplates(t *testing.T) {
	code := cpu.Cat(hexBytes("48 ff c0 f2 0f 5e c1 48 ff c0"), cpu.Stop()) // inc rax; divsd xmm0, xmm1; inc rax
	third := math.Float64bits(1.0 / 3)
	run := func(c *cpu.CPU, mx uint32, want uint64) {
		t.Helper()
		c.RIP, c.MXCSR, c.R[cpu.RAX], c.Stop = cpu.TCode, mx, 0, false
		c.X[0].SetF64(0, 1)
		c.X[1].SetF64(0, 3)
		c.Run(10)
		if c.X[0].Q(0) != want || c.MXCSR != mx|fPE || c.R[cpu.RAX] != 2 || !c.Stop {
			t.Fatalf("MXCSR %#x: 1/3 = %#x, MXCSR %#x rax %d, want %#x", mx, c.X[0].Q(0), c.MXCSR, c.R[cpu.RAX], want)
		}
	}
	for _, first := range []uint32{0x1F80, 0x5F80} {
		x := reuseExec(t, 1<<20, jit.ReuseConfig{Mode: jit.ReuseVerify})
		cpu.RegisterBlockExecutor(x)
		t.Cleanup(func() { cpu.RegisterBlockExecutor(nil) })
		for i := range 6 {
			c := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
			mx, want := first, third
			if i&1 != 0 {
				mx ^= 0x4000
			}
			if mx == 0x5F80 {
				want = third + 1
			}
			run(c, mx, want)
			cpu.ReleaseCode(c.Mem)
		}
		if st := x.Stats(); st.TemplateHits == 0 {
			t.Errorf("no template was reused: %+v", st)
		}

		c := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
		run(c, 0x5F80, third+1)
		exits := func() uint64 { return x.UntranslatedKinds()[cpu.KindSseArith] }
		n := exits()
		run(c, 0x1F80, third)
		if exits() == n {
			t.Error("native floating point in a space that just ran an exact-mode thread")
		}
		for range 1 << 17 {
			run(c, 0x1F80, third)
		}
		n = exits()
		run(c, 0x1F80, third)
		if exits() != n {
			t.Error("no native floating point 2^17 runs after the exact-mode thread")
		}
		run(c, 0x5F80, third+1)
		run(c, 0x1F80, third)
		cpu.ReleaseCode(c.Mem)
	}
}
