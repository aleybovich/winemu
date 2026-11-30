package cpu

// SetRawRecord leaves a pending record with exactly the given fields (also a
// kind that does not exist: flags() then only clears the kind).
func SetRawRecord(c *CPU, kind, sz, op uint8, a, b, r, cf uint64) {
	c.lf = lazyFlags{kind: kind, sz: sz, op: op, a: a, b: b, r: r, cf: cf}
}

// Cond is c.cond(cc) on the materialised flags.
func Cond(c *CPU, cc uint8) bool { c.flags(); return c.cond(cc) }
