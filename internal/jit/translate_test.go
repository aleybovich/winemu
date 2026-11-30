package jit

import (
	"testing"

	"winemu/internal/cpu"
)

// Every flag-setting kind is in both nextFlags and flagWidth: a kind that
// changes the flag state must give the record size, and one that gives a
// size must change the state (else readers after it would use a stale size
// or a stale kind).
func TestFlagKindsConsistent(t *testing.T) {
	producers := 0
	for k := range 256 {
		kind := cpu.OpKind(k)
		if kind.String() == "OpKind(invalid)" {
			break
		}
		for _, sz := range []uint8{1, 2, 4, 8} {
			v := cpu.OpView{Kind: kind, Size: sz, Imm: 1}
			if materialises(v, flagsUnknown) { // J2e6: Flags complete after it (flagsNone), no record size
				continue
			}
			sets := nextFlags(v, flagsUnknown) != flagsUnknown
			width := flagWidth(v, 0)
			if sets != (width != 0) {
				t.Errorf("%v size %d: nextFlags sets a state %v, flagWidth %d", kind, sz, sets, width)
			}
			if sets {
				producers++
			}
		}
	}
	if producers == 0 {
		t.Fatal("no flag producers found")
	}
}
