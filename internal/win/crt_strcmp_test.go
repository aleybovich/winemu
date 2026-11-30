package win

import (
	"strings"
	"testing"

	"winemu/internal/mem"
)

// strcmp / strncmp: sign of the first differing byte (unsigned), length
// bounds, chunk-straddling strings, and faults only for bytes the string
// itself (up to its terminator or n) occupies.

func TestStrcmpStrncmp(t *testing.T) {
	h := newTestEmu(t)
	neg := ^uint64(0)
	cases := []struct {
		a, b string
		n    uint64 // strncmp bound
		cmp  uint64 // strcmp
		ncmp uint64 // strncmp
	}{
		{"", "", 0, 0, 0},
		{"abc", "abc", 3, 0, 0},
		{"abc", "abd", 2, neg, 0},
		{"abc", "abd", 3, neg, neg},
		{"abd", "abc", 100, 1, 1},
		{"ab", "abc", 2, neg, 0},
		{"ab", "abc", 3, neg, neg},
		{"abc", "ab", 3, 1, 1},
		{"\x80", "\x01", 1, 1, 1},
		{"a\x01", "a\xff", 5, neg, neg},
		{"x", "y", 0, neg, 0},
		{strings.Repeat("q", 9000) + "a", strings.Repeat("q", 9000) + "b", 9001, neg, neg},
		{strings.Repeat("q", 9000) + "a", strings.Repeat("q", 9000) + "b", 9000, neg, 0},
		{strings.Repeat("z", 5000), strings.Repeat("z", 5000), 1 << 40, 0, 0},
	}
	for i, c := range cases {
		a, b := h.astr(c.a), h.astr(c.b)
		if got := h.call(dUcrt, "strcmp", a, b); got != c.cmp {
			t.Errorf("%d: strcmp = %#x, want %#x", i, got, c.cmp)
		}
		if got := h.call(dUcrt, "strncmp", a, b, c.n); got != c.ncmp {
			t.Errorf("%d: strncmp(%d) = %#x, want %#x", i, c.n, got, c.ncmp)
		}
	}
}

func TestStrcmpChunkEdge(t *testing.T) {
	h := newTestEmu(t)
	r, err := h.E.Mem.Alloc(3*mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "strcmp edge")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Repeat("k", 40) + "Z"
	a := r.Base + mem.ChunkSize - 20 // straddles the first chunk boundary
	b := r.Base + 2*mem.ChunkSize - 7
	h.write(a, append([]byte(s), 0))
	h.write(b, append([]byte(s[:40]+"Y"), 0))
	if got := h.call(dUcrt, "strcmp", a, b); got != 1 {
		t.Fatalf("strcmp across chunks = %#x", got)
	}
	if got := h.call(dUcrt, "strncmp", a, b, 40); got != 0 {
		t.Fatalf("strncmp(40) across chunks = %#x", got)
	}
}

// strcmp / strncmp touch exactly what a bytewise walk touches (a[i], b[i], up
// to the first difference, the NUL or n), on every engine and with and
// without the guest bodies: reading unmapped memory behind that is not a
// fault, reaching unmapped memory is one, at its first byte.
func TestStrcmpUnmapped(t *testing.T) {
	neg := ^uint64(0)
	edgeEach(t, func(t *testing.T, h *testEmu) {
		edge := partlyUnmapped(t, h) // 10 mapped bytes, then unmapped
		h.write(edge, []byte("0123456789"))
		end := edge + 10
		ok, diff, last := h.astr("0123456789xyz"), h.astr("9"), h.astr("012345678X")
		for _, c := range []struct {
			fn    string
			args  []uint64
			fault uint64 // address, 0: none
			want  uint64
		}{
			{"strncmp", []uint64{edge, ok, 10}, 0, 0},
			{"strncmp", []uint64{ok, edge, 10}, 0, 0},
			{"strncmp", []uint64{edge, ok, 11}, end, 0},
			{"strncmp", []uint64{ok, edge, 11}, end, 0},
			{"strncmp", []uint64{edge, ok, neg}, end, 0},
			{"strncmp", []uint64{edge, diff, 11}, 0, neg}, // differs at byte 0
			{"strncmp", []uint64{diff, edge, 11}, 0, 1},
			{"strncmp", []uint64{edge, last, 11}, 0, neg}, // differs at the last mapped byte
			{"strncmp", []uint64{last, edge, neg}, 0, 1},
			{"strncmp", []uint64{edge, diff, 0}, 0, 0},
			{"strncmp", []uint64{end, end, 0}, 0, 0},
			{"strncmp", []uint64{end, diff, 1}, end, 0},
			{"strncmp", []uint64{diff, end, 1}, end, 0},
			{"strncmp", []uint64{end, end + 5, 9}, end, 0},
			{"strcmp", []uint64{edge, diff}, 0, neg},
			{"strcmp", []uint64{diff, edge}, 0, 1},
			{"strcmp", []uint64{last, edge}, 0, 1},
			{"strcmp", []uint64{edge, ok}, end, 0},
			{"strcmp", []uint64{ok, edge}, end, 0},
			{"strcmp", []uint64{end, ok}, end, 0},
			{"strcmp", []uint64{ok, end}, end, 0},
		} {
			got, fault := h.edgeCall(t, dUcrt, c.fn, c.args...)
			if fault != c.fault || got != c.want {
				t.Errorf("%s%#x = %#x, fault %#x; want %#x, fault %#x", c.fn, c.args, got, fault, c.want, c.fault)
			}
		}
	})
}
