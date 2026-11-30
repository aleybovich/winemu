package cpu

// DecodeBlockAt predecodes the block at ip exactly as the block engine and
// the JIT see it, without running it; nil if not even its first instruction
// can be predecoded. It is a hook for static audits of guest code the
// emulator supplies itself (internal/win/guestcrt_test.go) and is not used
// on any execution path.
func (c *CPU) DecodeBlockAt(ip uint64) *Block { return c.decodeBlock(ip) }
