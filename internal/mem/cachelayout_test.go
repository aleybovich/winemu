package mem

import (
	"testing"
	"unsafe"
)

func TestCacheLayout(t *testing.T) {
	l := CacheTables
	if l.EntrySize != unsafe.Sizeof(cacheEntry{}) || l.EntrySize%8 != 0 || l.Load%8 != 0 || l.Store%8 != 0 {
		t.Fatalf("layout %+v", l)
	}
	if l.Store-l.Load != CacheEntries*CacheWays*l.EntrySize || l.Shared-l.Store != CacheEntries*CacheWays*l.EntrySize || l.Tag == l.Chunk {
		t.Fatalf("layout %+v", l)
	}
	m := New()
	const base = 0x7FF0000
	if _, err := m.Map(base, 2*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
		t.Fatal(err)
	}
	var k Cache
	k.Sync(m)
	a := uint64(base + ChunkSize + 0x123)
	m.W8(a, 0x5A)
	k.R8(m, a)       // fills the load table
	k.W8(m, a, 0x5A) // fills the store table
	p := unsafe.Pointer(&k)
	idx := CacheIndex(a)
	for _, tab := range []uintptr{l.Load, l.Store} {
		e := unsafe.Add(p, tab+idx*CacheWays*l.EntrySize)
		if tag := *(*uint64)(unsafe.Add(e, l.Tag)); tag != CacheTag(a) {
			t.Fatalf("table %#x: tag %#x", tab, tag)
		}
		host := *(*unsafe.Pointer)(unsafe.Add(e, l.Chunk))
		if got := *(*byte)(unsafe.Add(host, a&(ChunkSize-1))); got != 0x5A {
			t.Fatalf("table %#x: byte %#x", tab, got)
		}
	}
	// writes through the offsets land in the intended fields
	*(*uint64)(unsafe.Add(p, l.Load+3*CacheWays*l.EntrySize+l.Tag)) = 77
	*(*uint64)(unsafe.Add(p, l.Store+(5*CacheWays+1)*l.EntrySize+l.Tag)) = 99
	if k.r[3][0].tag != 77 || k.w[5][1].tag != 99 {
		t.Fatal("offsets do not address r[3][0].tag / w[5][1].tag")
	}
}

// TestCacheFreshChunk: materialising a chunk (the first store into reserved
// memory) does not change the generation, so it discards no Cache entries;
// that store itself fills no entry (the chunk is not in the store table when
// it is looked up), the next one does.
func TestCacheFreshChunk(t *testing.T) {
	m := New()
	const base = 0x7FF0000
	if _, err := m.Map(base, 2*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
		t.Fatal(err)
	}
	var k Cache
	k.Sync(m)
	m.W8(base, 1)
	k.R8(m, base) // an entry of another chunk
	g := m.gen.Load()
	a := uint64(base + ChunkSize + 8)
	i := cacheIndex(a)
	k.W64(m, a, 1) // materialises the chunk
	if m.gen.Load() != g || k.gen != g {
		t.Fatalf("first store into a fresh chunk changed the generation: %d -> %d (cache %d)", g, m.gen.Load(), k.gen)
	}
	if k.r[cacheIndex(base)][0].tag != cacheTag(base) {
		t.Fatal("first store into a fresh chunk discarded another chunk's entry")
	}
	if k.w[i][0].tag != 0 {
		t.Fatal("the materialising store filled the store table: update this test's comment")
	}
	k.W64(m, a, 2)
	if k.w[i][0].tag != cacheTag(a) || m.gen.Load() != g {
		t.Fatal("second store did not fill the store table")
	}
}
