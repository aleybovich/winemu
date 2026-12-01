package mem

import "sync/atomic"

// Cache remembers recently used private chunks for loads and for stores in
// front of a Memory's scalar accessors: two small two-way tables
// indexed by chunk number (cacheIndex; so the stack and the heap do not evict each
// other). The Memory accessors themselves write no shared state, so Go-side
// API code, other processes and the owning thread may all use them; a Cache
// belongs to one goroutine at a time (each cpu.CPU owns one). The zero value
// is empty.
//
// An entry is valid only for the chunk-table generation it was filled under:
// every change that removes a chunk from l1 or w1 (unmap, decommit, code
// watch, DisableFastWrite) gives the Memory a new generation, which discards
// all entries; a chunk that only becomes paged (a decommit inside it) is
// evicted alone (Memory.evict). Generations are unique across all Memory values, so an entry
// never matches another address space. Shared-section chunks are never in
// l1/w1, so never in r or w; adding or removing a shared view also gives a
// new generation (MapSection, unmapShared), which discards s.
//
// The hits do not look at the generation: the owner calls Sync whenever it
// may have changed other than through this Cache's own slow paths (which
// validate before filling and after their Memory slow path). The CPU does so
// at Run entry, after hypercalls, fallback instructions, CPUID hooks and
// block decoding: chunks only leave the tables on the owning goroutine in
// API code or while decoding, or from another process's goroutine while it
// holds the owner's run lock, which the owner releases only between slices
// and inside API calls (docs/engine.md).
//
// A third table, s, maps shared-section chunks for native code only (the
// JIT's inline path, plan-jit.md rule 11; docs/jit.md "Shared memory"): Go
// code never reads it (the accessors and Hit/Put paths go through
// sharedRead/sharedWrite with host atomics). It is filled by the slow paths
// below after a shared access, only while SetSharedFill(true) is in effect
// (engine jit) and never while the write journal is on (the checker requires
// every shared access to go through Go); it is discarded with the others.
//
// A fourth table, p, holds paged chunks (commit.go: chunks with an
// uncommitted page, which are in neither l1 nor w1, so never in r or w), for
// loads and stores alike: an entry points at the chunk's pchunk, whose live
// page words decide at every access whether it may be done here; anything
// else goes to the Memory slow path, which faults exactly. It is probed
// after r or w missed (the *Slow functions below; native code out of line,
// docs/jit.md "Paged chunks") and filled by the slow paths.
type Cache struct {
	gen    uint64
	r, w   [cacheSize][cacheWays]cacheEntry
	s      [cacheSize]cacheEntry // shared chunks (native code only)
	shFill bool                  // fill s (SetSharedFill)
	p      [cacheSize][cacheWays]pagedEntry
}

// pagedEntry is cacheEntry for the paged table (the same layout).
type pagedEntry struct {
	tag uint64
	p   *pchunk
}

// paged returns a's chunk when the paged table holds it and the n-byte
// access at a (inside the chunk, n <= PageSize) may be done directly: its
// first and last page are set in the pchunk's word for loads or stores.
func (k *Cache) paged(a, n uint64, store bool) *chunk {
	s := &k.p[cacheIndex(a)]
	p := s[0].p
	if s[0].tag != cacheTag(a) {
		if s[1].tag != cacheTag(a) {
			return nil
		}
		p = s[1].p
	}
	w := p.r
	if store {
		w = p.w
	}
	o := a & chunkMask
	if w>>(o/PageSize)&(w>>((o+n-1)/PageSize))&1 == 0 {
		return nil
	}
	return p.c
}

// fillPaged enters a's paged chunk into the paged table after a slow-path
// access at a, like loadSlow (the slot keeps the two chunks filled last; an
// entry of a's chunk is replaced in place: its pchunk may be a dropped one).
// It runs after the slow path's Sync.
func (k *Cache) fillPaged(m *Memory, a uint64) {
	p := m.paged[a>>ChunkBits]
	if p == nil {
		return
	}
	s := &k.p[cacheIndex(a)]
	e := pagedEntry{cacheTag(a), p}
	switch e.tag {
	case s[0].tag:
		s[0] = e
	case s[1].tag:
		s[1] = e
	default:
		s[1] = s[0]
		s[0] = e
	}
}

// fillSlow follows a Memory slow-path access at a and its Sync: the chunk
// enters the table for its kind (a full private chunk was entered by
// loadSlow/storeSlow already, or will be at the next miss).
func (k *Cache) fillSlow(m *Memory, a uint64) {
	k.fillShared(m, a)
	k.fillPaged(m, a)
}

const (
	cacheBits = 6
	cacheSize = 1 << cacheBits
	cacheMask = cacheSize - 1

	// cacheWays is the number of entries per slot of the load and store
	// tables (the shared table has one).
	cacheWays = 2
)

// cacheEntry holds the chunk whose number is ^tag (cacheTag; tag 0: empty,
// as chunk numbers have at most 64-ChunkBits bits).
type cacheEntry struct {
	tag uint64
	c   *chunk
}

// cacheIndex returns the slot of a's chunk in every table: the low cacheBits
// bits of the chunk number, so the chunks of 4 MiB of contiguous memory never
// share a slot. Chunks that differ only above those bits do, and the usual
// layout is full of hot pairs of them: an image at 0x140000000 (chunks
// 0x14000+i) against low allocations (chunks i), heap chunks a multiple of
// cacheSize apart. A slot of the load and store tables therefore holds
// cacheWays entries: way 0 is the one the inlined hit paths (load, store,
// Hit*, Put*, and the first probe of native code) look at; way 1 is looked
// at only after a miss in way 0 (loadSlow, storeSlow; native code out of
// line). A fill puts the new chunk into way 0 and moves the former way 0 to
// way 1 (dropping the former way 1): a slot keeps the two chunks filled
// last. Nothing is moved on a hit (native code never writes the tables).
// This is the one definition of the index and of the tag; native code
// derives its lookup from the same constants (cachelayout.go).
func cacheIndex(a uint64) uint64 { return a >> ChunkBits & cacheMask }

// cacheTag returns the tag of a's chunk; never 0.
func cacheTag(a uint64) uint64 { return ^(a >> ChunkBits) }

// load returns a's cached chunk for loads, or nil (then loadSlow); small
// enough to inline into the accessors.
func (k *Cache) load(m *Memory, a uint64) *chunk {
	if e := &k.r[cacheIndex(a)][0]; e.tag == cacheTag(a) {
		return e.c
	}
	return nil
}

func (k *Cache) loadSlow(m *Memory, a uint64) *chunk {
	if e := &k.r[cacheIndex(a)][1]; e.tag == cacheTag(a) {
		return e.c // a hit in way 1: as valid as one in way 0 (Sync contract)
	}
	g := m.gen.Load()
	c := m.lookup(a)
	if c != nil {
		k.reset(m, g)
		s := &k.r[cacheIndex(a)]
		s[1] = s[0]
		s[0] = cacheEntry{cacheTag(a), c}
	}
	return c
}

// store is load for stores (then storeSlow).
func (k *Cache) store(m *Memory, a uint64) *chunk {
	if e := &k.w[cacheIndex(a)][0]; e.tag == cacheTag(a) {
		return e.c
	}
	return nil
}

func (k *Cache) storeSlow(m *Memory, a uint64) *chunk {
	if e := &k.w[cacheIndex(a)][1]; e.tag == cacheTag(a) {
		return e.c // a hit in way 1: as valid as one in way 0 (Sync contract)
	}
	g := m.gen.Load()
	c := m.wlookup(a)
	if c != nil {
		k.reset(m, g)
		s := &k.w[cacheIndex(a)]
		s[1] = s[0]
		s[0] = cacheEntry{cacheTag(a), c}
	}
	return c
}

// Sync discards the entries if m's generation changed since they were filled
// (or they belong to another Memory).
func (k *Cache) Sync(m *Memory) { k.reset(m, m.gen.Load()) }

// reset empties the cache unless it was filled under generation g of m. A
// generation that differs only by evictions (Memory.evict) discards just the
// evicted chunks, while m still lists them all.
func (k *Cache) reset(m *Memory, g uint64) {
	if k.gen == g {
		return
	}
	if g>>genEvBits != k.gen>>genEvBits || g-k.gen > uint64(len(m.ev)) {
		*k = Cache{gen: g, shFill: k.shFill}
		return
	}
	for i := k.gen; i != g; i++ {
		cn := m.ev[i%uint64(len(m.ev))]
		s, tag := cn&cacheMask, ^cn
		for w := range cacheWays {
			if k.r[s][w].tag == tag {
				k.r[s][w] = cacheEntry{}
			}
			if k.w[s][w].tag == tag {
				k.w[s][w] = cacheEntry{}
			}
			if k.p[s][w].tag == tag { // the record of an earlier paged period
				k.p[s][w] = pagedEntry{}
			}
		}
	}
	k.gen = g
}

// SetSharedFill enables or disables filling the shared table; disabling it
// also empties the table.
func (k *Cache) SetSharedFill(on bool) {
	if k.shFill && !on {
		k.s = [cacheSize]cacheEntry{}
	}
	k.shFill = on
}

// SharedEntries returns the number of filled shared-table entries (tests).
func (k *Cache) SharedEntries() int {
	n := 0
	for _, e := range k.s {
		if e.tag != 0 {
			n++
		}
	}
	return n
}

// sharedFills counts shared-table fills of all Caches (SharedFills).
var sharedFills atomic.Uint64

// SharedFills returns the number of shared-table entries written so far by
// all Caches of this host process.
func SharedFills() uint64 { return sharedFills.Load() }

// fillShared enters a's shared chunk into the shared table after a slow-path
// access at a (which materialised it), if enabled and a is shared. It runs
// after the slow path's Sync, so an entry found with a's tag is current.
func (k *Cache) fillShared(m *Memory, a uint64) {
	if !k.shFill || m.shared == nil || m.jrn.on {
		return
	}
	if k.s[cacheIndex(a)].tag == cacheTag(a) {
		return
	}
	g := m.gen.Load()
	se := m.shared[a>>ChunkBits]
	if se == nil {
		return
	}
	c := se.p.Load() // set once, never replaced (sharedChunk)
	if c == nil {
		return
	}
	k.reset(m, g)
	k.s[cacheIndex(a)] = cacheEntry{cacheTag(a), c}
	sharedFills.Add(1)
}

// genSeq hands out generations (Memory.newGen). A generation is a number of
// the sequence in the bits above genEvBits and, below, the count of single
// chunks evicted since (Memory.evict).
var genSeq atomic.Uint64

const genEvBits = 16

func (m *Memory) newGen() { m.gen.Store(genSeq.Add(1) << genEvBits) }

// evict tells the Caches that the chunk at a left l1 and w1 without
// discarding their other entries: the generation counts one eviction more,
// and a Cache that is behind by no more than the evictions m remembers drops
// those chunks at its next reset; any other gets a new generation's
// treatment. Like every change of the tables it is made by the goroutine
// that owns the address space at that moment (the Cache comment above).
func (m *Memory) evict(a uint64) {
	g := m.gen.Load()
	if g&(1<<genEvBits-1) == 1<<genEvBits-1 {
		m.newGen()
		return
	}
	m.ev[g%uint64(len(m.ev))] = a >> ChunkBits
	m.gen.Store(g + 1)
}

// The accessors below are Memory.R8 .. Memory.W64 with cached lookups. They
// are too big to inline; see Hit64 for hit paths that do. Their slow halves
// probe way 1, the chunk tables and then the paged table (paged).

func (k *Cache) R8(m *Memory, a uint64) uint8 {
	if c := k.load(m, a); c != nil {
		return c[a&chunkMask]
	}
	return k.r8Slow(m, a)
}

func (k *Cache) r8Slow(m *Memory, a uint64) uint8 {
	if c := k.loadSlow(m, a); c != nil {
		return c[a&chunkMask]
	}
	if c := k.paged(a, 1, false); c != nil {
		return c[a&chunkMask]
	}
	v := uint8(m.readSlow(a, 1))
	k.Sync(m)
	k.fillSlow(m, a)
	return v
}

func (k *Cache) R16(m *Memory, a uint64) uint16 {
	if o := a & chunkMask; o <= chunkMask-1 {
		if c := k.load(m, a); c != nil {
			return ld16(c, o)
		}
	}
	return k.r16Slow(m, a)
}

func (k *Cache) r16Slow(m *Memory, a uint64) uint16 {
	if o := a & chunkMask; o <= chunkMask-1 {
		if c := k.loadSlow(m, a); c != nil {
			return ld16(c, o)
		}
		if c := k.paged(a, 2, false); c != nil {
			return ld16(c, o)
		}
	}
	v := uint16(m.readSlow(a, 2))
	k.Sync(m)
	k.fillSlow(m, a)
	return v
}

func (k *Cache) R32(m *Memory, a uint64) uint32 {
	if o := a & chunkMask; o <= chunkMask-3 {
		if c := k.load(m, a); c != nil {
			return ld32(c, o)
		}
	}
	return k.r32Slow(m, a)
}

func (k *Cache) r32Slow(m *Memory, a uint64) uint32 {
	if o := a & chunkMask; o <= chunkMask-3 {
		if c := k.loadSlow(m, a); c != nil {
			return ld32(c, o)
		}
		if c := k.paged(a, 4, false); c != nil {
			return ld32(c, o)
		}
	}
	v := uint32(m.readSlow(a, 4))
	k.Sync(m)
	k.fillSlow(m, a)
	return v
}

func (k *Cache) R64(m *Memory, a uint64) uint64 {
	if o := a & chunkMask; o <= chunkMask-7 {
		if c := k.load(m, a); c != nil {
			return ld64(c, o)
		}
	}
	return k.r64Slow(m, a)
}

func (k *Cache) r64Slow(m *Memory, a uint64) uint64 {
	if o := a & chunkMask; o <= chunkMask-7 {
		if c := k.loadSlow(m, a); c != nil {
			return ld64(c, o)
		}
		if c := k.paged(a, 8, false); c != nil {
			return ld64(c, o)
		}
	}
	v := m.readSlow(a, 8)
	k.Sync(m)
	k.fillSlow(m, a)
	return v
}

func (k *Cache) W8(m *Memory, a uint64, v uint8) {
	if c := k.store(m, a); c != nil {
		c[a&chunkMask] = v
		return
	}
	k.w8Slow(m, a, v)
}

func (k *Cache) w8Slow(m *Memory, a uint64, v uint8) {
	if c := k.storeSlow(m, a); c != nil {
		c[a&chunkMask] = v
		return
	}
	if c := k.paged(a, 1, true); c != nil {
		c[a&chunkMask] = v
		return
	}
	m.writeSlow(a, 1, uint64(v))
	k.Sync(m)
	k.fillSlow(m, a)
}

func (k *Cache) W16(m *Memory, a uint64, v uint16) {
	if o := a & chunkMask; o <= chunkMask-1 {
		if c := k.store(m, a); c != nil {
			st16(c, o, v)
			return
		}
	}
	k.w16Slow(m, a, v)
}

func (k *Cache) w16Slow(m *Memory, a uint64, v uint16) {
	if o := a & chunkMask; o <= chunkMask-1 {
		if c := k.storeSlow(m, a); c != nil {
			st16(c, o, v)
			return
		}
		if c := k.paged(a, 2, true); c != nil {
			st16(c, o, v)
			return
		}
	}
	m.writeSlow(a, 2, uint64(v))
	k.Sync(m)
	k.fillSlow(m, a)
}

func (k *Cache) W32(m *Memory, a uint64, v uint32) {
	if o := a & chunkMask; o <= chunkMask-3 {
		if c := k.store(m, a); c != nil {
			st32(c, o, v)
			return
		}
	}
	k.w32Slow(m, a, v)
}

func (k *Cache) w32Slow(m *Memory, a uint64, v uint32) {
	if o := a & chunkMask; o <= chunkMask-3 {
		if c := k.storeSlow(m, a); c != nil {
			st32(c, o, v)
			return
		}
		if c := k.paged(a, 4, true); c != nil {
			st32(c, o, v)
			return
		}
	}
	m.writeSlow(a, 4, uint64(v))
	k.Sync(m)
	k.fillSlow(m, a)
}

func (k *Cache) W64(m *Memory, a uint64, v uint64) {
	if o := a & chunkMask; o <= chunkMask-7 {
		if c := k.store(m, a); c != nil {
			st64(c, o, v)
			return
		}
	}
	k.w64Slow(m, a, v)
}

func (k *Cache) w64Slow(m *Memory, a uint64, v uint64) {
	if o := a & chunkMask; o <= chunkMask-7 {
		if c := k.storeSlow(m, a); c != nil {
			st64(c, o, v)
			return
		}
		if c := k.paged(a, 8, true); c != nil {
			st64(c, o, v)
			return
		}
	}
	m.writeSlow(a, 8, v)
	k.Sync(m)
	k.fillSlow(m, a)
}

// Hit64, Hit32, Hit8, Put64, Put32 and Put8 are the hit paths of R64, R32,
// R8, W64, W32 and W8, small enough to inline into a caller that is not itself inlined:
// ok is false on a miss, and the caller then uses the full accessor.

func (k *Cache) Hit64(a uint64) (uint64, bool) {
	if e := &k.r[cacheIndex(a)][0]; e.tag == cacheTag(a) && a&chunkMask <= chunkMask-7 {
		return ld64(e.c, a&chunkMask), true
	}
	return 0, false
}

func (k *Cache) Hit32(a uint64) (uint32, bool) {
	if e := &k.r[cacheIndex(a)][0]; e.tag == cacheTag(a) && a&chunkMask <= chunkMask-3 {
		return ld32(e.c, a&chunkMask), true
	}
	return 0, false
}

func (k *Cache) Hit8(a uint64) (uint8, bool) {
	if e := &k.r[cacheIndex(a)][0]; e.tag == cacheTag(a) {
		return e.c[a&chunkMask], true
	}
	return 0, false
}

func (k *Cache) Put64(a, v uint64) bool {
	if e := &k.w[cacheIndex(a)][0]; e.tag == cacheTag(a) && a&chunkMask <= chunkMask-7 {
		st64(e.c, a&chunkMask, v)
		return true
	}
	return false
}

func (k *Cache) Put32(a uint64, v uint32) bool {
	if e := &k.w[cacheIndex(a)][0]; e.tag == cacheTag(a) && a&chunkMask <= chunkMask-3 {
		st32(e.c, a&chunkMask, v)
		return true
	}
	return false
}

func (k *Cache) Put8(a uint64, v uint8) bool {
	if e := &k.w[cacheIndex(a)][0]; e.tag == cacheTag(a) {
		e.c[a&chunkMask] = v
		return true
	}
	return false
}
