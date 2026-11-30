package jit

import (
	"testing"
	"unsafe"

	"winemu/internal/jit/a64"
)

// No target can match an empty slot: the empty tag of slot i hashes to
// another slot; a fresh or reset table is all empty.
func TestIndEmptyTags(t *testing.T) {
	tab := newIndTable()
	for i := range tab {
		if indSlot(indEmptyTag(i)) == i || tab[i].tag != indEmptyTag(i) || tab[i].entry != 0 {
			t.Fatalf("slot %d: empty tag %#x hashes to itself or table not empty (%+v)", i, indEmptyTag(i), tab[i])
		}
	}
	tab[7] = indEntry{tag: 7, entry: 1}
	tab.reset()
	if tab[7] != (indEntry{tag: indEmptyTag(7)}) {
		t.Fatalf("reset: %+v", tab[7])
	}
}

// The hash spreads 16-byte aligned function starts at the same page offset
// over different slots, and the probe assembles with the documented length.
func TestIndSlotAndProbe(t *testing.T) {
	seen := map[int]bool{}
	for p := range uint64(64) {
		seen[indSlot(0x140000000+p<<12+0x40)] = true
	}
	if len(seen) != 64 {
		t.Fatalf("64 targets at one page offset use %d slots", len(seen))
	}
	if indSlot(0x400005) != indSlot(0x400005+1<<32) {
		t.Fatal("targets 4 GiB apart should share a slot (only the tag tells them apart)")
	}
	var a a64.Asm
	emitIndProbe(&a, 32, a64.X0)
	w, err := a.Finish()
	if err != nil || len(w) != 8 {
		t.Fatalf("probe: %d words, %v", len(w), err)
	}
}

// The probe's exact encoding (hand-assembled from the Arm ARM, independent
// of the a64 package) and the entry layout LDP relies on: tag at +0, entry
// at +8, 16 bytes, no Go pointers.
func TestIndProbeEncoding(t *testing.T) {
	var e indEntry
	if unsafe.Offsetof(e.tag) != 0 || unsafe.Offsetof(e.entry) != 8 || unsafe.Sizeof(e) != 16 ||
		unsafe.Sizeof(indTable{}) != 16*indEntries || indEntries != 4096 || indShift != 12 {
		t.Fatalf("entry layout: tag %d entry %d size %d", unsafe.Offsetof(e.tag), unsafe.Offsetof(e.entry), unsafe.Sizeof(e))
	}
	var a a64.Asm
	emitIndProbe(&a, 0x128, a64.X0)
	got, err := a.Finish()
	if err != nil {
		t.Fatal(err)
	}
	want := []uint32{
		0xF9400000 | 0x128/8<<10 | 19<<5 | 16, // LDR X16, [X19, #0x128]
		0xCA403011,                            // EOR X17, X0, X0, LSR #12
		0xD37C2E31,                            // UBFM X17, X17, #60, #11 (UBFIZ #4, #12)
		0x8B110210,                            // ADD X16, X16, X17
		0xA9404211,                            // LDP X17, X16, [X16]
		0xCA000231,                            // EOR X17, X17, X0
		0xB5000051,                            // CBNZ X17, .+8
		0xD61F0200,                            // BR X16
	}
	if len(got) != len(want) {
		t.Fatalf("%d words", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("word %d: %#08x, want %#08x", i, got[i], want[i])
		}
	}
}
