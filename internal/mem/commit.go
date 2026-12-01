package mem

import "math/bits"

// Commit state of VirtualAlloc reservations. A region made by Reserve tracks
// which 4 KiB pages are committed, and an access to an uncommitted page
// faults, in every path. Regions that never called Reserve are committed as
// a whole.
//
// Memory is materialised per 64 KiB chunk, and the fast lookups (l1, w1,
// Cache.r/w, native code) test the chunk only. A materialised chunk is
// therefore in one of two states:
//
//	full   every page committed: in l1 (and in w1 unless stores must take
//	       the slow path, codewatch.go), as every chunk of a region without
//	       commit state
//	paged  some page not committed: in neither table but in Memory.paged,
//	       with one bit per page in two live words (pchunk), which every
//	       access tests; chunkFor and span check the page for the slow and
//	       bulk paths, Cache and native code hold the pchunk itself
//
// and a chunk without a committed page is dropped. SetCommitted moves a
// chunk between the states: a chunk leaving l1 for good gives the Memory a
// new generation (as every such removal, cache.go), one that becomes paged
// is evicted from the Caches alone (Memory.evict); a change of the pages of
// a paged chunk only changes its words, which every holder reads at its next
// access.

const PageSize = 0x1000

const fullChunk = 1<<(ChunkSize/PageSize) - 1

// Reserve marks every page of r as reserved but not committed.
func (r *Region) Reserve() { r.commit = make([]uint16, r.Size/ChunkSize) }

// pchunk is a materialised chunk with an inaccessible page. r and w have one
// bit per 4 KiB page: the pages a load (r) and a store (w) may access
// directly, without the Memory slow path. They are live: the Caches (and
// through them native code) that hold a pchunk read the words at every
// access, so a change takes effect at once, without a new generation.
//
// Today r is the chunk's committed pages, and w is r, or 0 while stores must
// take the slow path (a watched code page in the chunk, DisableFastWrite):
// w is always a subset of r. Page protection (PAGE_NOACCESS, PAGE_READONLY,
// PAGE_GUARD) would clear bits of the same words and decide in the slow
// path; nothing else would have to change.
//
// A pchunk that leaves Memory.paged keeps its words exact for the Caches
// still holding it: both 0 when the chunk was dropped, the full chunk's
// state when it became full (it then changes only with a new generation or
// the chunk's eviction, which drops the Caches' entry for it).
type pchunk struct {
	c    *chunk
	r, w uint16
}

// fastW returns the store word of the paged chunk at a with pages committed.
func (m *Memory) fastW(a uint64, pages uint16) uint16 {
	if m.noFastW || m.watch[a>>ChunkBits] != 0 {
		return 0
	}
	return pages
}

func (m *Memory) addPaged(a uint64, c *chunk, pages uint16) {
	if m.paged == nil {
		m.paged = map[uint64]*pchunk{}
	}
	m.paged[a>>ChunkBits] = &pchunk{c: c, r: pages, w: m.fastW(a, pages)}
}

// dropPaged forgets a's paged chunk, if any. No new generation: its words
// become 0, so every holder misses.
func (m *Memory) dropPaged(a uint64) {
	if p := m.paged[a>>ChunkBits]; p != nil {
		p.r, p.w = 0, 0
		delete(m.paged, a>>ChunkBits)
		m.chunks.Add(-1)
	}
}

// setL1 enters c as a's chunk into the load table.
func (m *Memory) setL1(a uint64, c *chunk) {
	hi := a >> 32
	t := m.l1[hi]
	if t == nil {
		t = new([l2Size]*chunk)
		m.l1[hi] = t
		m.l2s.Add(1)
	}
	t[(a>>16)&(l2Size-1)] = c
}

// retable puts the materialised chunk at cb (if any) into the state of its
// committed pages (the list at the top of this file).
func (m *Memory) retable(cb uint64, pages uint16) {
	p := m.paged[cb>>ChunkBits]
	switch pages {
	case 0:
		if m.lookup(cb) != nil {
			m.dropChunk(cb)
			m.newGen()
		}
		m.dropPaged(cb)
	case fullChunk:
		if p != nil { // paged -> full; p stays exact for the Caches holding it
			delete(m.paged, cb>>ChunkBits)
			m.setL1(cb, p.c)
			m.publishW1(cb, p.c)
			p.r, p.w = fullChunk, m.fastW(cb, fullChunk)
		}
	default:
		if c := m.lookup(cb); c != nil { // full -> paged: the Caches drop this chunk only
			m.setL1(cb, nil)
			if t := m.w1[cb>>32]; t != nil {
				t[(cb>>16)&(l2Size-1)] = nil
			}
			m.addPaged(cb, c, pages)
			m.evict(cb)
		} else if p != nil {
			p.r, p.w = pages, m.fastW(cb, pages)
		}
	}
}

// commitWord returns the committed pages of a's chunk (a inside r).
func (r *Region) commitWord(a uint64) uint16 {
	if r.commit == nil {
		return fullChunk
	}
	return r.commit[(a-r.Base)>>ChunkBits]
}

// pageRun returns the end of the run of committed pages from a's page (a
// committed one of r) inside a's chunk.
func (r *Region) pageRun(a uint64) uint64 {
	pg := (a & chunkMask) / PageSize
	n := bits.TrailingZeros16(^(r.commitWord(a) >> pg))
	return a&^(PageSize-1) + uint64(n)*PageSize
}

// Committed reports whether the page containing a (inside r) is committed.
func (r *Region) Committed(a uint64) bool {
	if r.commit == nil {
		return true
	}
	o := a - r.Base
	return r.commit[o>>ChunkBits]&(1<<((o&chunkMask)/PageSize)) != 0
}

// CommitRun returns the state of the page containing a and the end of the
// run of pages in r with the same state.
func (r *Region) CommitRun(a uint64) (committed bool, end uint64) {
	limit := r.Base + r.Size
	if r.commit == nil {
		return true, limit
	}
	committed = r.Committed(a)
	same := uint16(0)
	if committed {
		same = fullChunk
	}
	for end = a&^(PageSize-1) + PageSize; end < limit; {
		if end&chunkMask == 0 && r.commit[(end-r.Base)>>ChunkBits] == same {
			end += ChunkSize
			continue
		}
		if r.Committed(end) != committed {
			break
		}
		end += PageSize
	}
	return committed, end
}

// SetCommitted commits or decommits the pages of [a, a+n) (page aligned,
// inside r). Decommitted pages fault at once, for every thread of the
// address space, and read as zero once committed again. As after every
// change of mapped code, the fetch caches of the address space's CPUs are
// invalidated after a decommit (cpu.InvalidateCode): by OnRelease.
func (m *Memory) SetCommitted(r *Region, a, n uint64, on bool) {
	if r.commit == nil {
		if on {
			return
		}
		r.commit = make([]uint16, r.Size/ChunkSize)
		for i := range r.commit {
			r.commit[i] = fullChunk
		}
	}
	for p := a; p < a+n; p += PageSize {
		o := p - r.Base
		bit := uint16(1) << ((o & chunkMask) / PageSize)
		if on {
			r.commit[o>>ChunkBits] |= bit
		} else {
			r.commit[o>>ChunkBits] &^= bit
		}
	}
	if !on {
		m.Zero(a, n)
	}
	for c := a &^ chunkMask; c < a+n; c += ChunkSize {
		m.retable(c, r.commit[(c-r.Base)>>ChunkBits])
	}
	if !on && m.OnRelease != nil {
		m.OnRelease()
	}
}

// AccessibleLen returns how many bytes from a (up to n) are mapped and
// committed.
func (m *Memory) AccessibleLen(a, n uint64) uint64 {
	end := a + n
	if end < a {
		return 0
	}
	return m.accessibleEnd(a, end) - a
}
