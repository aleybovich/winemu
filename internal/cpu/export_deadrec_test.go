package cpu

// LazyRecord is a CPU's flag state reduced to what the engines read
// (jitlayout.go Lazy*): the record kind, size and the fields its kind lists
// (the others zero), and Flags without the six arithmetic bits while a
// record is pending (they are ignored then).
type LazyRecord struct {
	Kind, Sz, Op uint8
	A, B, R, CF  uint64
	Flags        uint64
}

// LazyRecordOf is the LazyRecord of c.
func LazyRecordOf(c *CPU) LazyRecord {
	const arith = FlagCF | FlagPF | FlagAF | FlagZF | FlagSF | FlagOF
	lf := c.lf
	r := LazyRecord{Kind: lf.kind, Sz: lf.sz, Flags: c.Flags &^ arith}
	switch lf.kind {
	case lfNone:
		return LazyRecord{Flags: c.Flags}
	case lfAdd, lfSub:
		r.A, r.B, r.R = lf.a, lf.b, lf.r
	case lfLogic:
		r.R = lf.r
	case lfInc, lfDec:
		r.A, r.R, r.CF = lf.a, lf.r, lf.cf
	case lfShift:
		r.Op, r.A, r.B, r.R = lf.op, lf.a, lf.b, lf.r
	}
	return r
}

// RunOps runs the first n ops of b on c with the block engine's handlers
// (they must not fault), leaving the flags as the handlers leave them.
func RunOps(c *CPU, b *Block, n int) {
	if n > 0 {
		c.execOps(b.ops[:n])
	}
}
