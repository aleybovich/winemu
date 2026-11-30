package jit

import (
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
)

// checkSlots verifies the allocator's invariants: live slots and free
// ranges tile [0, Bump) without overlap, free ranges are coalesced and below
// the top, the counters and Stats agree, and freeOverlaps matches the ranges.
func checkSlots(t *testing.T, s *slotAlloc) {
	t.Helper()
	type iv struct {
		lo, hi int
		free   bool
	}
	var ivs []iv
	for o, sz := range s.live {
		ivs = append(ivs, iv{int(o), int(o) + int(sz), false})
	}
	var walk func(n *tnode)
	walk = func(n *tnode) {
		if n != nil {
			walk(n.l)
			ivs = append(ivs, iv{int(n.key), int(n.val), true})
			walk(n.r)
		}
	}
	walk(s.starts.root)
	slices.SortFunc(ivs, func(a, b iv) int { return a.lo - b.lo })
	at, live, free, largest := 0, 0, 0, 0
	for i, v := range ivs {
		if v.lo != at || v.hi <= v.lo || v.lo%CodeAlign != 0 || v.hi%CodeAlign != 0 {
			t.Fatalf("interval %d [%d,%d) free=%v: want start %d, aligned, non-empty", i, v.lo, v.hi, v.free, at)
		}
		if v.free {
			if i > 0 && ivs[i-1].free {
				t.Fatalf("free ranges [%d,%d) and [%d,%d) not coalesced", ivs[i-1].lo, ivs[i-1].hi, v.lo, v.hi)
			}
			if !s.freeOverlaps(v.lo, v.lo+1) || !s.freeOverlaps(v.hi-1, v.hi) {
				t.Fatalf("freeOverlaps misses [%d,%d)", v.lo, v.hi)
			}
			free += v.hi - v.lo
			largest = max(largest, v.hi-v.lo)
		} else {
			if s.freeOverlaps(v.lo, v.hi) {
				t.Fatalf("freeOverlaps reports live slot [%d,%d)", v.lo, v.hi)
			}
			live += v.hi - v.lo
		}
		at = v.hi
	}
	st := s.stats()
	if len(ivs) > 0 && ivs[len(ivs)-1].free {
		t.Fatalf("free range [%d,%d) at the top", ivs[len(ivs)-1].lo, ivs[len(ivs)-1].hi)
	}
	if at != st.Bump || st.Live != live || st.Free != free || st.LargestFree != largest ||
		st.LiveSlots != len(s.live) || st.FreeSlots != s.sizes.n || st.Live+st.Free+(st.Mapped-st.Bump) != st.Mapped ||
		st.Bump > st.HighWater || st.HighWater > st.Mapped {
		t.Fatalf("stats %+v inconsistent with tiling end %d live %d free %d largest %d", st, at, live, free, largest)
	}
}

func mustAlloc(t *testing.T, s *slotAlloc, n int) int {
	t.Helper()
	o, err := s.alloc(n)
	if err != nil {
		t.Fatalf("alloc(%d): %v (stats %+v)", n, err, s.stats())
	}
	return o
}

func mustFree(t *testing.T, s *slotAlloc, o, n int) {
	t.Helper()
	if err := s.free(o, n); err != nil {
		t.Fatalf("free(%d, %d): %v", o, n, err)
	}
}

func TestSlotSplitAndReuse(t *testing.T) {
	s := newSlotAlloc(4096)
	a := mustAlloc(t, &s, 100) // [0,112)
	b := mustAlloc(t, &s, 50)  // [112,176)
	if a != 0 || b != 112 {
		t.Fatalf("a=%d b=%d", a, b)
	}
	mustFree(t, &s, a, 100)
	checkSlots(t, &s)
	if c := mustAlloc(t, &s, 64); c != 0 { // split [0,112)
		t.Fatalf("c=%d, want 0", c)
	}
	if d := mustAlloc(t, &s, 33); d != 64 { // remainder [64,112) holds 48
		t.Fatalf("d=%d, want 64", d)
	}
	if e := mustAlloc(t, &s, 1); e != 176 { // nothing free: bump
		t.Fatalf("e=%d, want 176", e)
	}
	checkSlots(t, &s)
	// freeing the topmost slot lowers the bump pointer instead of adding a free range
	mustFree(t, &s, 0, 64)
	mustFree(t, &s, 176, 1) // top: lowers the bump pointer
	if st := s.stats(); st.Bump != 176 || st.HighWater != 192 || st.FreeSlots != 1 {
		t.Fatalf("stats %+v", st)
	}
	checkSlots(t, &s)
}

func TestSlotCoalesce(t *testing.T) {
	s := newSlotAlloc(4096)
	a := mustAlloc(t, &s, 48)
	b := mustAlloc(t, &s, 80)
	c := mustAlloc(t, &s, 16)
	_ = mustAlloc(t, &s, 16) // keeps c's neighbours below the top
	mustFree(t, &s, a, 48)
	mustFree(t, &s, c, 16)
	mustFree(t, &s, b, 80) // merges with both neighbours
	checkSlots(t, &s)
	st := s.stats()
	if st.FreeSlots != 1 || st.LargestFree != 144 {
		t.Fatalf("after coalescing: %+v", st)
	}
	if o := mustAlloc(t, &s, 144); o != a || s.stats().Bump != st.Bump {
		t.Fatalf("A+B+C alloc at %d (bump %d), want %d without bumping", o, s.stats().Bump, a)
	}
	checkSlots(t, &s)

	// freeing down from the top folds free ranges into the bump space
	s = newSlotAlloc(4096)
	x := mustAlloc(t, &s, 32)
	y := mustAlloc(t, &s, 32)
	mustFree(t, &s, x, 32)
	mustFree(t, &s, y, 32)
	if st := s.stats(); st.Bump != 0 || st.FreeSlots != 0 || st.Free != 0 {
		t.Fatalf("all freed: %+v", st)
	}
}

func TestSlotFreeErrors(t *testing.T) {
	s := newSlotAlloc(4096)
	a := mustAlloc(t, &s, 40) // [0,48)
	b := mustAlloc(t, &s, 16) // [48,64)
	_ = mustAlloc(t, &s, 16)
	mustFree(t, &s, b, 16)
	before := s.stats()
	for _, c := range []struct {
		name string
		o, n int
	}{
		{"double free", b, 16},
		{"wrong size", a, 64},
		{"zero size", a, 0},
		{"interior", a + 16, 16},
		{"past bump", 512, 16},
		{"outside", 4096, 16},
		{"negative", -16, 16},
		{"huge size", a, int(^uint(0) >> 1)},
	} {
		if err := s.free(c.o, c.n); err == nil {
			t.Errorf("%s: free(%d, %d) succeeded", c.name, c.o, c.n)
		}
		if st := s.stats(); st != before {
			t.Errorf("%s: stats changed %+v -> %+v", c.name, before, st)
		}
	}
	// a size rounding to the same slot size is accepted, as Alloc rounds
	mustFree(t, &s, a, 33)
	checkSlots(t, &s)
}

func TestSlotExhaustFreeReset(t *testing.T) {
	s := newSlotAlloc(1024)
	var offs []int
	for {
		o, err := s.alloc(16)
		if errors.Is(err, ErrArenaFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		offs = append(offs, o)
	}
	if len(offs) != 1024/16 {
		t.Fatalf("%d slots fit", len(offs))
	}
	if _, err := s.alloc(16); !errors.Is(err, ErrArenaFull) {
		t.Fatalf("full: %v", err)
	}
	mustFree(t, &s, offs[10], 16)
	mustFree(t, &s, offs[11], 16)
	if _, err := s.alloc(48); !errors.Is(err, ErrArenaFull) {
		t.Fatalf("48 bytes in a 32-byte hole: %v", err)
	}
	if o := mustAlloc(t, &s, 32); o != offs[10] {
		t.Fatalf("reuse at %d, want %d", o, offs[10])
	}
	mustFree(t, &s, offs[3], 16)
	checkSlots(t, &s)
	s.reset()
	st := s.stats()
	if st.Bump != 0 || st.Live != 0 || st.Free != 0 || st.LiveSlots != 0 || st.FreeSlots != 0 || st.HighWater != 1024 {
		t.Fatalf("after reset: %+v", st)
	}
	if err := s.free(offs[0], 16); err == nil {
		t.Error("free of a slot released by reset succeeded")
	}
	if o := mustAlloc(t, &s, 1024); o != 0 {
		t.Fatalf("whole arena after reset at %d", o)
	}
}

// TestSlotRandom runs random alloc/free sequences, checking after every step
// that live slots are disjoint, inside the arena, and that the structure's
// invariants hold.
func TestSlotRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	s := newSlotAlloc(64 << 10)
	type slot struct{ o, n int }
	var live []slot
	for i := range 4000 {
		if len(live) > 0 && r.IntN(5) < 2 {
			j := r.IntN(len(live))
			mustFree(t, &s, live[j].o, live[j].n)
			live[j] = live[len(live)-1]
			live = live[:len(live)-1]
		} else {
			n := 1 + r.IntN(2000)
			o, err := s.alloc(n)
			if errors.Is(err, ErrArenaFull) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if o%CodeAlign != 0 || o < 0 || o+n > s.size {
				t.Fatalf("step %d: slot [%d,+%d) misaligned or outside", i, o, n)
			}
			for _, l := range live {
				if o < l.o+l.n && l.o < o+n {
					t.Fatalf("step %d: [%d,+%d) overlaps live [%d,+%d)", i, o, n, l.o, l.n)
				}
			}
			live = append(live, slot{o, n})
		}
		checkSlots(t, &s)
	}
}

// TestSlotChurn: mixed sizes, total live size bounded at a quarter of the
// arena; allocation must never fail.
func TestSlotChurn(t *testing.T) {
	const size, bound = 4 << 20, 1 << 20
	r := rand.New(rand.NewPCG(3, 4))
	s := newSlotAlloc(size)
	type slot struct{ o, n int }
	var live []slot
	liveB := 0
	for i := range 200000 {
		n := 16 + r.IntN(240) // mostly small blocks, some large
		if r.IntN(8) == 0 {
			n = 256 + r.IntN(3840)
		}
		for liveB+n > bound {
			j := r.IntN(len(live))
			mustFree(t, &s, live[j].o, live[j].n)
			liveB -= alignUp(live[j].n)
			live[j] = live[len(live)-1]
			live = live[:len(live)-1]
		}
		o, err := s.alloc(n)
		if err != nil {
			t.Fatalf("step %d: alloc(%d) with %d live: %v (stats %+v)", i, n, liveB, err, s.stats())
		}
		live = append(live, slot{o, n})
		liveB += alignUp(n)
	}
	checkSlots(t, &s)
	st := s.stats()
	t.Logf("churn end: %+v", st)
	if st.HighWater > size/2 {
		t.Errorf("high water %d for live <= %d: fragmentation", st.HighWater, bound)
	}
}
