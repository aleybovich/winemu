package jit

import (
	"testing"
	"unsafe"

	"winemu/internal/cpu"
)

// The sizes of the records a space keeps per translation and per exit (a
// space of a large process holds several hundred thousand translations with
// about six exits each).
func TestExitRecordSizes(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"exitRec", unsafe.Sizeof(exitRec{}), 12},
		{"stubLink", unsafe.Sizeof(stubLink{}), 32},
		{"slotRef", unsafe.Sizeof(slotRef{}), 16},
		{"translation", unsafe.Sizeof(translation{}), 128},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d bytes, want %d", c.name, c.got, c.want)
		}
	}
}

func TestPackExit(t *testing.T) {
	for _, e := range []cpu.BlockExit{{Reason: cpu.ExitLeft, Op: 63, Retired: 64}, {Reason: cpu.ExitBudget}, {Reason: cpu.ExitSlowPath, Op: 65535, Retired: 65535},
		{Reason: cpu.ExitUntranslated, Op: 7, Retired: 3}, {Reason: cpu.ExitExt, Op: 1, Retired: 1}} {
		for _, native := range []uint32{ExitReasonStub, ExitReasonBudget, ExitReasonSlow} {
			r, err := packExit(1<<32-1, native, e)
			if err != nil || r.exit() != e || r.native() != native || r.off != 1<<32-1 || r.link != noLink || r.side() || r.ind() || r.kind != 0 {
				t.Errorf("packExit(%+v, native %d) = %+v, %v", e, native, r, err)
			}
			r.bits |= exitSide | exitInd
			if r.exit() != e || r.native() != native || !r.side() || !r.ind() {
				t.Errorf("flags disturb %+v: %+v", e, r)
			}
		}
	}
	for _, e := range []cpu.BlockExit{{Op: 1 << 16}, {Retired: 1 << 16}, {Op: -1}, {Retired: -1}, {Reason: 8}} {
		if _, err := packExit(0, ExitReasonStub, e); err == nil {
			t.Errorf("packExit(%+v) succeeded", e)
		}
	}
	if _, err := packExit(1<<32, ExitReasonStub, cpu.BlockExit{}); err == nil {
		t.Error("packExit with a 33-bit offset succeeded")
	}
}

// The index of translations by arena offset: exits are found from their
// address in the slot's own region, in a later region (a slot crossing
// region boundaries, with empty regions below the address) and next to
// neighbours; nothing is found between exits, in gaps, outside the arena or
// after the translation left the index.
func TestSpaceExitAt(t *testing.T) {
	const base, rg = 0x4000_0000, 1 << regionShift
	sp := &space{ar: &Arena{base: base}}
	mk := func(off, size int, exits ...uint32) *translation {
		tr := &translation{sp: sp, base: base + uintptr(off), size: size}
		for _, o := range exits {
			tr.exits = append(tr.exits, exitRec{off: o, link: noLink})
		}
		return tr
	}
	ts := []*translation{
		mk(0, 64, 0, 20, 60),
		mk(64, 16, 12),
		mk(rg-32, 3*rg, 0, 31, 32, rg+8, 3*rg-4), // crosses three boundaries; regions 2 and 3 hold no slot
		mk(4*rg, 48, 4, 44),
		mk(4*rg+48, 32, 28),
		mk(9*rg+160, 32, 0), // empty regions below it
	}
	for _, i := range []int{3, 0, 5, 2, 4, 1} {
		sp.index(ts[i])
	}
	check := func(live []bool) {
		t.Helper()
		for i, tr := range ts {
			for a := tr.base - 1; a <= tr.base+uintptr(tr.size); a++ {
				want := -1
				for j, r := range tr.exits {
					if live[i] && a == tr.base+uintptr(r.off) {
						want = j
					}
				}
				gt, gr := sp.exitAt(a)
				if a < tr.base || a == tr.base+uintptr(tr.size) { // a neighbour's or nobody's
					if gt == tr {
						t.Fatalf("translation %d found at %#x outside its slot", i, a)
					}
					continue
				}
				if want < 0 && (gt != nil || gr != nil) || want >= 0 && (gt != tr || gr != &tr.exits[want]) {
					t.Fatalf("translation %d (live %v): exitAt(%#x) = %p %p, want exit %d", i, live[i], a, gt, gr, want)
				}
			}
		}
		for i, tr := range ts { // again: the exits remembered by the first pass
			for j := range tr.exits {
				if gt, gr := sp.exitAt(tr.base + uintptr(tr.exits[j].off)); live[i] && (gt != tr || gr != &tr.exits[j]) || !live[i] && gr != nil {
					t.Fatalf("translation %d (live %v): second lookup of exit %d = %p %p", i, live[i], j, gt, gr)
				}
			}
		}
		for _, a := range []uintptr{0, base - 1, base + 5*rg, base + 9*rg, base + 20*rg, base + MaxArenaSize, base + 1<<32, ^uintptr(0)} {
			if gt, gr := sp.exitAt(a); gt != nil || gr != nil {
				t.Fatalf("exitAt(%#x) found an exit", a)
			}
		}
	}
	live := []bool{true, true, true, true, true, true}
	check(live)
	for _, i := range []int{2, 0, 4, 5, 1, 3} {
		sp.unindex(ts[i])
		sp.recent = [recentExits]recentExit{} // as drop does
		live[i] = false
		check(live)
	}
	for g, r := range sp.regions {
		if r != nil {
			t.Errorf("region %d not empty after every translation left: %v", g, r)
		}
	}
	sp.index(ts[2])
	live[2] = true
	check(live)
}

// BenchmarkSpaceExitAt measures the lookup of an exit from its address in a
// space of 200000 translations of 480 bytes with 6 exits each: hot, among 64
// exits a chain keeps leaving through, and cold, a random translation every
// time (the recent exits never hit, every level misses the CPU cache).
func BenchmarkSpaceExitAt(b *testing.B) {
	const base, n, size = 0x4000_0000, 200_000, 480
	sp := &space{ar: &Arena{base: base}}
	ts := make([]*translation, n)
	for i := range ts {
		t := &translation{sp: sp, base: base + uintptr(i*size), size: size}
		for j := range 6 {
			t.exits = append(t.exits, exitRec{off: uint32(j * 80), link: noLink})
		}
		ts[i] = t
		sp.index(t)
	}
	look := func(b *testing.B, t *translation) {
		if rt, r := sp.exitAt(t.base + 400); rt != t || r != &t.exits[5] {
			b.Fatal("wrong exit")
		}
	}
	b.Run("hot", func(b *testing.B) {
		for k := range b.N {
			look(b, ts[k%64*3001])
		}
	})
	b.Run("cold", func(b *testing.B) {
		i := uint32(1)
		for range b.N {
			i = i*1664525 + 1013904223
			look(b, ts[i>>8%n])
		}
	})
}
