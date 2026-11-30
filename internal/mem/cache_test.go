package mem

import "testing"

// cacheMem maps n private chunks at 0x1000000 and materialises them.
func cacheMem(t *testing.T, n int) *Memory {
	t.Helper()
	m := New()
	if _, err := m.Map(0x1000000, uint64(n)*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
		t.Fatal(err)
	}
	for i := range uint64(n) {
		m.W8(0x1000000+i*ChunkSize, 0)
	}
	return m
}

// Chunks in different slots stay cached side by side (stack/heap ping-pong);
// three chunks of one slot evict each other but never alias.
func TestCacheMultiEntry(t *testing.T) {
	m := cacheMem(t, 2*cacheSize+1)
	var k Cache
	at := func(i uint64) uint64 { return 0x1000000 + i*ChunkSize + 0x100 }
	for range 3 {
		for _, i := range []uint64{0, 1, cacheSize, 2 * cacheSize, 5} {
			k.W64(m, at(i), i+100)
		}
		for _, i := range []uint64{0, 1, cacheSize, 2 * cacheSize, 5} {
			if v := k.R64(m, at(i)); v != i+100 {
				t.Fatalf("chunk %d reads %d", i, v)
			}
			if v := m.R64(at(i)); v != i+100 {
				t.Fatalf("chunk %d: memory holds %d", i, v)
			}
		}
	}
	// chunks 1 and 5 were used last in their slots: both are still cached
	for _, i := range []uint64{1, 5} {
		if e := k.r[cacheIndex(at(i))][0]; e.tag != cacheTag(at(i)) || e.c != m.lookup(at(i)) {
			t.Errorf("chunk %d not cached for loads: %+v", i, e)
		}
		if e := k.w[cacheIndex(at(i))][0]; e.tag != cacheTag(at(i)) || e.c != m.wlookup(at(i)) {
			t.Errorf("chunk %d not cached for stores: %+v", i, e)
		}
	}
}

// Unmapping one cached chunk discards it; the others still read correctly.
func TestCacheUnmapAmongMany(t *testing.T) {
	m := New()
	for i := range uint64(4) {
		if _, err := m.Map(0x1000000+i*ChunkSize, ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
			t.Fatal(err)
		}
	}
	var k Cache
	for i := range uint64(4) {
		k.W32(m, 0x1000000+i*ChunkSize, uint32(i+1))
		k.W32(m, 0x1000000+i*ChunkSize, uint32(i+1)) // cached now
	}
	m.Unmap(0x1020000)
	k.Sync(m)
	for i := range uint64(4) {
		a := 0x1000000 + i*ChunkSize
		var v uint32
		faulted := func() (f bool) {
			defer func() { _, f = recover().(*Fault) }()
			v = k.R32(m, a)
			return false
		}()
		if i == 2 {
			if !faulted {
				t.Errorf("read of the unmapped chunk returned %d", v)
			}
		} else if faulted || v != uint32(i+1) {
			t.Errorf("chunk %d: faulted %v, value %d", i, faulted, v)
		}
	}
}

// One Cache moved between two address spaces (with Sync at each switch, as
// Run does) never serves one's chunk for the other: generations are unique
// across Memory values.
func TestCacheTwoMemories(t *testing.T) {
	m1, m2 := cacheMem(t, 1), cacheMem(t, 1)
	const a = 0x1000010
	m1.W64(a, 1)
	m2.W64(a, 2)
	var k Cache
	r := func(m *Memory) uint64 { k.Sync(m); return k.R64(m, a) }
	w := func(m *Memory, v uint64) { k.Sync(m); k.W64(m, a, v) }
	for range 3 {
		if r(m1) != 1 || r(m2) != 2 {
			t.Fatal("cache mixed up address spaces (load)")
		}
	}
	w(m1, 3)
	w(m2, 4)
	w(m1, 5)
	if m1.R64(a) != 5 || m2.R64(a) != 4 {
		t.Fatalf("cache mixed up address spaces (store): %d %d", m1.R64(a), m2.R64(a))
	}
}

// Accesses at every offset near a chunk end (unaligned, straddling) agree
// with the uncached accessors.
func TestCacheUnalignedAndStraddling(t *testing.T) {
	m, ref := cacheMem(t, 2), cacheMem(t, 2)
	for i := range uint64(32) {
		m.W8(0x1000000+ChunkSize-16+i, uint8(0xA0+i))
		ref.W8(0x1000000+ChunkSize-16+i, uint8(0xA0+i))
	}
	var k Cache
	for off := uint64(0); off < 24; off++ {
		a := 0x1000000 + ChunkSize - 16 + off
		if k.R8(m, a) != m.R8(a) || k.R16(m, a) != m.R16(a) || k.R32(m, a) != m.R32(a) || k.R64(m, a) != m.R64(a) {
			t.Fatalf("load at %#x differs", a)
		}
	}
	for off := uint64(0); off < 24; off++ {
		a := 0x1000000 + ChunkSize - 16 + off
		v := 0x0102030405060708 * (off + 1)
		k.W64(m, a, v)
		ref.W64(a, v)
		k.W32(m, a+1, uint32(v>>3))
		ref.W32(a+1, uint32(v>>3))
		k.W16(m, a+2, uint16(v>>5))
		ref.W16(a+2, uint16(v>>5))
		k.W8(m, a+3, uint8(v>>7))
		ref.W8(a+3, uint8(v>>7))
	}
	got, want := m.ReadBytes(0x1000000+ChunkSize-32, 64), ref.ReadBytes(0x1000000+ChunkSize-32, 64)
	if string(got) != string(want) {
		t.Fatalf("stores differ:\n% x\n% x", got, want)
	}
}

// Sync keeps the entries while the generation is unchanged and discards them
// after a removal; the slow paths validate on their own.
func TestCacheSync(t *testing.T) {
	m := cacheMem(t, 2)
	const a, b = 0x1000008, 0x1010008
	var k Cache
	k.R64(m, a)
	k.W64(m, b, 1)
	k.Sync(m)
	if k.r[cacheIndex(a)][0].tag == 0 || k.w[cacheIndex(b)][0].tag == 0 {
		t.Fatal("Sync without a generation change dropped entries")
	}
	m.Zero(0x1010000, ChunkSize) // drops chunk b
	k.Sync(m)
	if k.r[cacheIndex(a)][0].tag != 0 || k.w[cacheIndex(b)][0].tag != 0 {
		t.Fatal("Sync after a removal kept entries")
	}
	if k.R64(m, b) != 0 || k.R64(m, a) != 0 {
		t.Fatal("zeroed chunk reads old data")
	}
	// a miss filled after a removal is filled under the new generation
	m.Unmap(0x1000000)
	if _, err := m.Map(0x1000000, 2*ChunkSize, PageReadWrite, MemPrivate, "t2"); err != nil {
		t.Fatal(err)
	}
	k.W64(m, b, 7) // slow path: reset, then fill
	if k.gen != m.gen.Load() || k.R64(m, b) != 7 || m.R64(b) != 7 {
		t.Fatalf("slow path did not revalidate: gen %d/%d", k.gen, m.gen.Load())
	}
}

// The shared-chunk table: filled by the slow paths only while enabled and
// the journal is off, with the materialised section chunk; MapSection and
// unmapping a view give a new generation, so a Sync discards it; disabling
// the fill empties it; the Go accessors never use it.
func TestCacheSharedTable(t *testing.T) {
	m := New()
	const base = 0x7FF0000
	s := NewSection(2 * ChunkSize)
	g := m.gen.Load()
	if _, err := m.MapSection(base, s, 0, 2*ChunkSize, PageReadWrite, MemMapped, "s"); err != nil {
		t.Fatal(err)
	}
	if m.gen.Load() == g {
		t.Fatal("MapSection kept the generation")
	}
	a := uint64(base + ChunkSize + 0x10)
	i := cacheIndex(a)
	var k Cache
	k.Sync(m)
	k.W64(m, a, 7)
	if k.s[i].tag != 0 || k.SharedEntries() != 0 {
		t.Fatal("filled while disabled")
	}
	k.SetSharedFill(true)
	m.BeginJournal()
	k.R64(m, a)
	m.EndJournal()
	if k.s[i].tag != 0 {
		t.Fatal("filled while the journal was on")
	}
	f0 := SharedFills()
	if k.R32(m, a) != 7 || k.s[i].tag != cacheTag(a) || k.s[i].c != s.chunks[1].Load() || SharedFills() != f0+1 {
		t.Fatalf("not filled with the section chunk: %+v", k.s[i])
	}
	k.W8(m, a, 9) // already present: no second fill
	if SharedFills() != f0+1 || k.r[i][0].tag != 0 || k.w[i][0].tag != 0 {
		t.Fatal("refilled, or a shared chunk entered r/w")
	}
	// Go never uses the shared table: a poisoned entry changes nothing
	var fake chunk
	k.s[i].c = &fake
	if v, ok := k.Hit64(a); ok || k.R64(m, a) != 9 {
		t.Fatalf("Go accessor used the shared table (%d %v)", v, ok)
	}
	k.s[i].c = s.chunks[1].Load()
	// unmapping the view: new generation, Sync empties the table
	g = m.gen.Load()
	if !m.Unmap(base) || m.gen.Load() == g {
		t.Fatal("unmap of a shared view kept the generation")
	}
	k.Sync(m)
	if k.SharedEntries() != 0 || !k.shFill {
		t.Fatal("Sync after unmap kept shared entries or lost the fill switch")
	}
	// remap, fill, disable: emptied
	if _, err := m.MapSection(base, s, 0, 2*ChunkSize, PageReadWrite, MemMapped, "s"); err != nil {
		t.Fatal(err)
	}
	k.Sync(m)
	k.R8(m, a)
	if k.SharedEntries() != 1 {
		t.Fatal("no fill after remap")
	}
	k.SetSharedFill(false)
	if k.SharedEntries() != 0 {
		t.Fatal("disabling kept entries")
	}
	// a private chunk's slow path fills nothing
	k.SetSharedFill(true)
	if _, err := m.Map(0x9000000, ChunkSize, PageReadWrite, MemPrivate, "p"); err != nil {
		t.Fatal(err)
	}
	k.W8(m, 0x9000000, 1)
	if k.SharedEntries() != 0 {
		t.Fatal("private chunk entered the shared table")
	}
}
