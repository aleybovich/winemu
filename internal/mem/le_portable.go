//go:build !arm64 && !amd64

package mem

// Portable versions of le_unsafe.go (any byte order, any alignment rule).

func ld16(c *chunk, o uint64) uint16 { return le.Uint16(c[o : o+2]) }
func ld32(c *chunk, o uint64) uint32 { return le.Uint32(c[o : o+4]) }
func ld64(c *chunk, o uint64) uint64 { return le.Uint64(c[o : o+8]) }

func st16(c *chunk, o uint64, v uint16) { le.PutUint16(c[o:o+2], v) }
func st32(c *chunk, o uint64, v uint32) { le.PutUint32(c[o:o+4], v) }
func st64(c *chunk, o uint64, v uint64) { le.PutUint64(c[o:o+8], v) }
