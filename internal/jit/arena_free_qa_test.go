package jit

import (
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
)

// qaModel is a naive reference allocator: the live slots as a sorted slice of
// [lo, hi) with hi rounded up to CodeAlign. It only records what slotAlloc
// returned and derives the gaps from that.
type qaModel struct {
	size int
	live [][3]int // lo, hi, requested n
}

// gaps returns the holes between live slots and the tail above the topmost one.
func (m *qaModel) gaps() (holes [][2]int, tail [2]int) {
	at := 0
	for _, v := range m.live {
		if v[0] > at {
			holes = append(holes, [2]int{at, v[0]})
		}
		at = v[1]
	}
	return holes, [2]int{at, m.size}
}

func (m *qaModel) add(t *testing.T, lo, n int) {
	t.Helper()
	hi := lo + alignUp(n)
	if lo < 0 || lo%CodeAlign != 0 || hi > m.size {
		t.Fatalf("slot [%d,%d) misaligned or outside [0,%d)", lo, hi, m.size)
	}
	i, _ := slices.BinarySearchFunc(m.live, lo, func(v [3]int, lo int) int { return v[0] - lo })
	if i > 0 && m.live[i-1][1] > lo || i < len(m.live) && m.live[i][0] < hi {
		t.Fatalf("slot [%d,%d) overlaps a live slot", lo, hi)
	}
	m.live = slices.Insert(m.live, i, [3]int{lo, hi, n})
}

// qaAlloc allocates n and checks the result against the model: the allocation
// fails only when neither a hole nor the tail can hold it, and otherwise
// lands in the smallest hole that fits (lowest on a tie is not required), or
// at the start of the tail when no hole fits.
func qaAlloc(t *testing.T, s *slotAlloc, m *qaModel, n int) (int, bool) {
	t.Helper()
	r := alignUp(n)
	holes, tail := m.gaps()
	best := -1
	for _, h := range holes {
		if sz := h[1] - h[0]; sz >= r && (best < 0 || sz < best) {
			best = sz
		}
	}
	o, err := s.alloc(n)
	if best < 0 && tail[1]-tail[0] < r {
		if !errors.Is(err, ErrArenaFull) {
			t.Fatalf("alloc(%d) = %d, %v with no room (holes %v tail %v)", n, o, err, holes, tail)
		}
		return 0, false
	}
	if err != nil {
		t.Fatalf("alloc(%d) failed with room: %v (holes %v tail %v)", n, err, holes, tail)
	}
	if best < 0 {
		if o != tail[0] {
			t.Fatalf("alloc(%d) = %d, want the tail start %d", n, o, tail[0])
		}
	} else if !slices.ContainsFunc(holes, func(h [2]int) bool { return h[0] == o && h[1]-h[0] == best }) {
		t.Fatalf("alloc(%d) = %d, want the start of a hole of %d bytes (holes %v)", n, o, best, holes)
	}
	m.add(t, o, n)
	return o, true
}

func qaFree(t *testing.T, s *slotAlloc, m *qaModel, i int) {
	t.Helper()
	v := m.live[i]
	// wrong calls first: they must fail and change nothing
	before := s.stats()
	if v[1]-v[0] > CodeAlign {
		if err := s.free(v[0]+CodeAlign, v[2]); err == nil {
			t.Fatalf("free of interior offset %d succeeded", v[0]+CodeAlign)
		}
	}
	if err := s.free(v[0], v[2]+CodeAlign); err == nil {
		t.Fatalf("free(%d) with a wrong size succeeded", v[0])
	}
	if s.stats() != before {
		t.Fatalf("failed free changed stats: %+v -> %+v", before, s.stats())
	}
	if err := s.free(v[0], v[2]); err != nil {
		t.Fatalf("free(%d, %d): %v", v[0], v[2], err)
	}
	if err := s.free(v[0], v[2]); err == nil {
		t.Fatalf("double free(%d) succeeded", v[0])
	}
	m.live = slices.Delete(m.live, i, i+1)
}

// qaCheck compares the allocator with the model after a step.
func qaCheck(t *testing.T, s *slotAlloc, m *qaModel, rng *rand.Rand) {
	t.Helper()
	checkSlots(t, s)
	holes, tail := m.gaps()
	st := s.stats()
	live, free, largest := 0, 0, 0
	for _, v := range m.live {
		live += v[1] - v[0]
	}
	for _, h := range holes {
		free += h[1] - h[0]
		largest = max(largest, h[1]-h[0])
	}
	want := ArenaStats{Mapped: m.size, Bump: tail[0], HighWater: st.HighWater, Live: live, Free: free,
		LiveSlots: len(m.live), FreeSlots: len(holes), LargestFree: largest}
	if st != want {
		t.Fatalf("stats %+v, model %+v", st, want)
	}
	if st.Live+st.Free+(st.Mapped-st.Bump) != st.Mapped {
		t.Fatalf("stats invariant broken: %+v", st)
	}
	// freeOverlaps on random ranges and on the edges of every hole
	overlaps := func(lo, hi int) bool {
		return slices.ContainsFunc(holes, func(h [2]int) bool { return lo < h[1] && h[0] < hi })
	}
	for range 8 {
		if tail[0] == 0 {
			break
		}
		lo := rng.IntN(tail[0])
		hi := lo + 1 + rng.IntN(tail[0]-lo)
		if got := s.freeOverlaps(lo, hi); got != overlaps(lo, hi) {
			t.Fatalf("freeOverlaps(%d, %d) = %v, holes %v", lo, hi, got, holes)
		}
	}
	for _, h := range holes {
		for _, c := range [][2]int{{h[0], h[1]}, {max(h[0]-1, 0), h[0] + 1}, {h[1] - 1, h[1] + 1}, {max(h[0]-1, 0), h[1] + 1}} {
			if !s.freeOverlaps(c[0], c[1]) {
				t.Fatalf("freeOverlaps(%d, %d) = false for hole %v", c[0], c[1], h)
			}
		}
		// touching a hole from either side is not an overlap (holes are
		// coalesced, so both neighbours are live)
		if h[0] > 0 && s.freeOverlaps(h[0]-CodeAlign, h[0]) || s.freeOverlaps(h[1], h[1]+1) {
			t.Fatalf("freeOverlaps reports a range that only touches hole %v", h)
		}
	}
}

// TestQASlotModel drives slotAlloc against the naive model with few, equal
// and multiple-of-each-other sizes in a small arena that is full most of the
// time, freeing in LIFO, FIFO and random order and re-requesting exactly the
// size just freed.
func TestQASlotModel(t *testing.T) {
	for seed := range uint64(6) {
		rng := rand.New(rand.NewPCG(seed, 0x51a))
		size := []int{256, 1024, 4096}[seed%3]
		s := newSlotAlloc(size)
		m := &qaModel{size: size}
		var order []int // offsets in allocation order, for LIFO / FIFO
		pick := func() int {
			switch rng.IntN(8) {
			case 0:
				return 1 + rng.IntN(100) // unaligned
			case 1:
				return CodeAlign * (1 + rng.IntN(8))
			case 2:
				return size / 4
			default:
				return []int{16, 16, 32, 48, 64}[rng.IntN(5)]
			}
		}
		freeOff := func(o int) int {
			i, ok := slices.BinarySearchFunc(m.live, o, func(v [3]int, o int) int { return v[0] - o })
			if !ok {
				t.Fatalf("offset %d not in the model", o)
			}
			n := m.live[i][2]
			qaFree(t, &s, m, i)
			return n
		}
		for step := range 6000 {
			mode := (step / 500) % 4 // 0 fill, 1 LIFO, 2 FIFO, 3 random + exact refill
			doFree := len(order) > 0 && (mode != 0 && rng.IntN(2) == 0 || mode == 0 && rng.IntN(6) == 0)
			if !doFree {
				if o, ok := qaAlloc(t, &s, m, pick()); ok {
					order = append(order, o)
				}
			} else {
				k := len(order) - 1
				switch mode {
				case 2:
					k = 0
				case 0, 3:
					k = rng.IntN(len(order))
				}
				n := freeOff(order[k])
				order = slices.Delete(order, k, k+1)
				if mode == 3 && rng.IntN(2) == 0 {
					qaCheck(t, &s, m, rng)
					// a request equal to the hole just made must succeed
					o, ok := qaAlloc(t, &s, m, n)
					if !ok {
						t.Fatalf("alloc(%d) right after freeing a slot of that size failed", n)
					}
					order = append(order, o)
				}
			}
			qaCheck(t, &s, m, rng)
		}
		for len(order) > 0 {
			freeOff(order[len(order)-1])
			order = order[:len(order)-1]
			qaCheck(t, &s, m, rng)
		}
		if st := s.stats(); st.Bump != 0 || st.Live != 0 || st.Free != 0 || st.FreeSlots != 0 {
			t.Fatalf("seed %d: after freeing everything: %+v", seed, st)
		}
		// the whole arena is one allocation again
		if o, ok := qaAlloc(t, &s, m, size); !ok || o != 0 {
			t.Fatalf("seed %d: alloc(%d) of the emptied arena = %d, %v", seed, size, o, ok)
		}
	}
}

// TestQATreap checks the ordered set against a sorted slice.
func TestQATreap(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	var tr treap
	var keys []uint64
	var depth func(n *tnode) int
	depth = func(n *tnode) int {
		if n == nil {
			return 0
		}
		if n.l != nil && (n.l.key >= n.key || n.l.pri > n.pri) || n.r != nil && (n.r.key <= n.key || n.r.pri > n.pri) {
			t.Fatalf("node %d violates the search or heap order", n.key)
		}
		return 1 + max(depth(n.l), depth(n.r))
	}
	for step := range 20000 {
		k := uint64(rng.IntN(3000))<<32 | uint64(rng.IntN(4))
		i, found := slices.BinarySearch(keys, k)
		switch {
		case found:
			tr.delete(k)
			keys = slices.Delete(keys, i, i+1)
		case step%5000 < 3500: // grow, then shrink
			tr.insert(k, k+1)
			keys = slices.Insert(keys, i, k)
		}
		if tr.n != len(keys) {
			t.Fatalf("n = %d, want %d", tr.n, len(keys))
		}
		q := uint64(rng.IntN(3001))<<32 | uint64(rng.IntN(5))
		j, ok := slices.BinarySearch(keys, q)
		var wantC, wantF *uint64
		if j < len(keys) {
			wantC = &keys[j]
		}
		if ok {
			wantF = &keys[j]
		} else if j > 0 {
			wantF = &keys[j-1]
		}
		if c := tr.ceil(q); (c == nil) != (wantC == nil) || c != nil && (c.key != *wantC || c.val != c.key+1) {
			t.Fatalf("ceil(%#x) = %v, want %v", q, c, wantC)
		}
		if f := tr.floor(q); (f == nil) != (wantF == nil) || f != nil && f.key != *wantF {
			t.Fatalf("floor(%#x) = %v, want %v", q, f, wantF)
		}
	}
	if dp := depth(tr.root); len(keys) > 100 && dp > 64 {
		t.Errorf("treap of %d keys is %d deep", len(keys), dp)
	}
	// sorted (worst case for an unbalanced tree) insertion stays shallow
	var sorted treap
	for k := range uint64(1 << 16) {
		sorted.insert(k, 0)
	}
	if dp := depth(sorted.root); dp > 80 {
		t.Errorf("treap of 65536 ascending keys is %d deep", dp)
	}
}
