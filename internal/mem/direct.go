package mem

// Chunk-wise bulk access for host I/O: the caller reads into or writes from
// guest memory one chunk at a time instead of staging the whole range in a
// host buffer.

// CanAccess reports whether Read or Write of [a, a+n) completes without a
// Fault: the same per-page checks as chunkFor, without materialising.
func (m *Memory) CanAccess(a, n uint64) bool {
	end := a + n
	if end < a {
		return false
	}
	return m.accessibleEnd(a, end) == end
}

// ProbeWrite panics with the *Fault a store to [a, a+n) ends in when a part
// of the range is not accessible, before anything is stored: for a store an
// instruction makes in several pieces (FXSAVE, the x87 environment), which
// would otherwise leave the pieces before the inaccessible page behind. A
// range inside one page needs no walk: its first piece faults.
func (m *Memory) ProbeWrite(a, n uint64) {
	if (a&(PageSize-1))+n <= PageSize {
		return
	}
	if end := m.accessibleEnd(a, a+n); end != a+n && a+n > a {
		panic(&Fault{Addr: end, Write: true})
	}
}

// accessibleEnd returns the end of the accessible bytes of [a, end): end,
// or the first address that is not mapped or not committed.
func (m *Memory) accessibleEnd(a, end uint64) uint64 {
	for p := a; p < end; {
		next := (p | chunkMask) + 1
		if m.lookup(p) == nil && (m.shared == nil || m.shared[p>>ChunkBits] == nil) {
			r := m.FindRegion(p)
			if r == nil || !r.Committed(p) {
				return p
			}
			if r.commit != nil {
				next = r.pageRun(p)
			}
		}
		if next < p { // the last chunk of the address space
			return end
		}
		p = next
	}
	return end
}

// WriteFunc stores into [a, a+n) in address order: fill receives successive
// pieces (at most one chunk each, span) and returns how many leading bytes of the
// piece it stored. WriteFunc stops after a piece fill did not complete and
// returns the total stored. The side effects for the stored bytes are those
// of Write: chunks are materialised, watched code pages are reported, the
// write journal records them, and shared-section chunks are written
// atomically (shared pieces, and every piece while the journal is on, are
// staged in a buffer of at most one chunk). A piece that is not mapped panics
// with *Fault like Write; CanAccess checks a range beforehand.
func (m *Memory) WriteFunc(a uint64, n int, fill func(p []byte) int) int {
	var stage []byte
	total := 0
	for total < n {
		o := a & chunkMask
		k := min(n-total, ChunkSize-int(o))
		var got int
		if m.jrn.on || m.sharedChunk(a) != nil {
			if stage == nil {
				stage = make([]byte, min(n, ChunkSize))
			}
			got = fill(stage[:k])
			m.Write(a, stage[:got])
		} else {
			c, run := m.span(a, uint64(k), true)
			k = int(run)
			got = fill(c[o : o+run])
			m.noteWrite(a, uint64(got))
		}
		total += got
		a += uint64(got)
		if got < k {
			break
		}
	}
	return total
}

// ReadFunc is WriteFunc for loads: use receives successive pieces of
// [a, a+n) and returns how many leading bytes it consumed. Shared-section
// pieces are copied out atomically into a staging buffer first.
func (m *Memory) ReadFunc(a uint64, n int, use func(p []byte) int) int {
	var stage []byte
	total := 0
	for total < n {
		o := a & chunkMask
		k := min(n-total, ChunkSize-int(o))
		var got int
		if sc := m.sharedChunk(a); sc != nil {
			if stage == nil {
				stage = make([]byte, min(n, ChunkSize))
			}
			copyOutShared(stage[:k], sc, o)
			got = use(stage[:k])
		} else {
			c, run := m.span(a, uint64(k), false)
			k = int(run)
			got = use(c[o : o+run])
		}
		total += got
		a += uint64(got)
		if got < k {
			break
		}
	}
	return total
}
