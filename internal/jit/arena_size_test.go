package jit

import (
	"testing"

	"winemu/internal/jit/a64"
)

// A linked stub's B (Arena.Link, ±128 MiB) reaches every chained entry of
// an arena of DefaultArenaSize, from any stub of it: the largest distance
// between two words of the arena is its size minus 4, both ways, and the
// size keeps a margin to the B range.
func TestDefaultArenaBranchRange(t *testing.T) {
	const bRange = 128 << 20
	if DefaultArenaSize > bRange-16<<20 {
		t.Fatalf("DefaultArenaSize %d leaves less than 16 MiB to the B range %d", DefaultArenaSize, bRange)
	}
	for _, d := range []int64{DefaultArenaSize - 4, -(DefaultArenaSize - 4)} {
		if _, err := a64.EncodeB(d); err != nil {
			t.Fatalf("B over %d bytes: %v", d, err)
		}
	}
}
