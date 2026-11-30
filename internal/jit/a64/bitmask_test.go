package a64

import (
	"math/rand"
	"testing"
)

// TestLogicalImmExhaustive enumerates every canonical (N, immr, imms) for
// both sizes, decodes it with the architectural algorithm, and checks that
// LogicalImm returns exactly that encoding; and that every other value of a
// random sample is rejected consistently with the set of encodable values.
func TestLogicalImmExhaustive(t *testing.T) {
	for _, is64 := range []bool{false, true} {
		valid := map[uint64]bool{}
		for enc := range uint32(1 << 13) {
			v, ok := decodeBitmask(enc, is64)
			if !ok {
				continue
			}
			// Canonical form: immr < element size (higher immr bits are ignored
			// by the decoder and give duplicates).
			n, immr, imms := enc>>12, enc>>6&0x3f, enc&0x3f
			esize := uint32(64)
			if n == 0 {
				for esize = 32; imms&esize != 0; esize >>= 1 {
				}
			}
			if immr >= esize {
				continue
			}
			if valid[v] {
				t.Fatalf("is64=%v: value %#x decoded twice", is64, v)
			}
			valid[v] = true
			got, ok := LogicalImm(v, is64)
			if !ok || got != enc {
				t.Fatalf("is64=%v: LogicalImm(%#x) = %#x,%v; want %#x", is64, v, got, ok, enc)
			}
		}
		want := 5334
		if !is64 {
			want = 1302
		}
		if len(valid) != want {
			t.Errorf("is64=%v: %d encodable values, want %d", is64, len(valid), want)
		}
		// Rejections.
		all := ^uint64(0)
		if !is64 {
			all = 0xffffffff
		}
		for _, v := range []uint64{0, all, 0x1234, 0x5, 0xabcdef, 0x8000000000000001 & all} {
			if valid[v] {
				continue
			}
			if _, ok := LogicalImm(v, is64); ok {
				t.Errorf("is64=%v: %#x accepted", is64, v)
			}
		}
		r := rand.New(rand.NewSource(1))
		for range 200000 {
			v := r.Uint64() & all
			if _, ok := LogicalImm(v, is64); ok != valid[v] {
				t.Fatalf("is64=%v: LogicalImm(%#x) ok=%v, encodable=%v", is64, v, ok, valid[v])
			}
		}
	}
	if _, ok := LogicalImm(1<<32, false); ok {
		t.Error("32-bit: value above bit 31 accepted")
	}
}

func TestAddSubImmOK(t *testing.T) {
	for v, ok := range map[uint64]bool{0: true, 4095: true, 4096: true, 4097: false, 0xfff000: true, 0x1000000: false, 0xfff001: false} {
		if AddSubImmOK(v) != ok {
			t.Errorf("AddSubImmOK(%#x) = %v", v, !ok)
		}
	}
}

// simMov executes a MovImm sequence (MOVZ/MOVN/MOVK/ORR-immediate from ZR)
// on one register and returns its value.
func simMov(t *testing.T, ws []uint32) uint64 {
	t.Helper()
	var x uint64
	for _, w := range ws {
		is64 := w>>31 != 0
		mask := ^uint64(0)
		if !is64 {
			mask = 0xffffffff
		}
		switch {
		case w&0x7f800000 == 0x52800000: // MOVZ
			x = uint64(w>>5&0xffff) << (16 * (w >> 21 & 3))
		case w&0x7f800000 == 0x12800000: // MOVN
			x = ^(uint64(w>>5&0xffff) << (16 * (w >> 21 & 3)))
		case w&0x7f800000 == 0x72800000: // MOVK
			sh := 16 * (w >> 21 & 3)
			x = x&^(0xffff<<sh) | uint64(w>>5&0xffff)<<sh
		case w&0x7f8003e0 == 0x320003e0: // ORR rd, zr, #imm
			v, ok := decodeBitmask(w>>10&0x1fff, is64)
			if !ok {
				t.Fatalf("bad bitmask in %08x", w)
			}
			x = v
		default:
			t.Fatalf("unexpected instruction %08x", w)
		}
		x &= mask
	}
	return x
}

func TestMovImm(t *testing.T) {
	vals := []uint64{0, 1, 0xffff, 0x10000, 0xffffffff, 0xffffffffffffffff, 0xfffffffffffffffe,
		0x123456789abcdef0, 0x00ff00ff00ff00ff, 0xffff0000ffff1234, 0x5555555555555555,
		0x8000000000000000, 0x0000123400005678, 0xffffedcbffffffff, 0x00ff00ff12ff00ff,
		0xaaaaaaaa1234aaaa}
	r := rand.New(rand.NewSource(2))
	for range 20000 {
		v := r.Uint64()
		switch r.Intn(4) {
		case 0:
			v &= 0x0000ffff0000ffff
		case 1:
			v |= 0xffff0000ffff0000
		}
		vals = append(vals, v)
	}
	for _, v := range vals {
		for _, rd := range []Reg{X5, W5} {
			v := v
			if rd.Is32() {
				v &= 0xffffffff
			}
			var a Asm
			a.MovImm(rd, v)
			ws, err := a.Finish()
			if err != nil {
				t.Fatalf("MovImm(%v, %#x): %v", rd, v, err)
			}
			for _, w := range ws {
				if w&31 != 5 {
					t.Fatalf("MovImm(%v, %#x): wrong rd in %08x", rd, v, w)
				}
			}
			if got := simMov(t, ws); got != v {
				t.Fatalf("MovImm(%v, %#x) computes %#x", rd, v, got)
			}
			if lim := movBound(v, rd.Is32()); len(ws) > lim {
				t.Fatalf("MovImm(%v, %#x): %d instructions, bound %d", rd, v, len(ws), lim)
			}
		}
	}
	// Exact lengths for representative values.
	for _, c := range []struct {
		v uint64
		n int
	}{{0, 1}, {0xffffffffffffffff, 1}, {0x5555555555555555, 1}, {0x1234 << 32, 1},
		{0xffffffffffff1234, 1}, {0x0000123400005678, 2}, {0x123456789abcdef0, 4},
		{0x00ff00ff12ff00ff, 2}, {0xaaaaaaaa1234aaaa, 2}} {
		var a Asm
		a.MovImm(X0, c.v)
		if a.Len() != c.n {
			t.Errorf("MovImm(%#x): %d instructions, want %d", c.v, a.Len(), c.n)
		}
	}
}

// movBound is the MOVZ/MOVN+MOVK length, computed independently.
func movBound(v uint64, is32 bool) int {
	n := 4
	if is32 {
		n = 2
	}
	z, o := 0, 0
	for i := range n {
		switch uint16(v >> (16 * i)) {
		case 0:
			z++
		case 0xffff:
			o++
		}
	}
	return max(1, n-max(z, o))
}
