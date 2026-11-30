package mem

// Chunk-wise bulk access for host I/O: the caller reads into or writes from
// guest memory one chunk at a time instead of staging the whole range in a
// host buffer.

// CanAccess reports whether Read or Write of [a, a+n) completes without a
// Fault: the same per-piece checks as chunkFor, without materialising.
func (m *Memory) CanAccess(a, n uint64) bool {
	end := a + n
	if end < a {
		return false
	}
	for p := a; p < end; p = (p | chunkMask) + 1 {
		if m.shared != nil && m.shared[p>>ChunkBits] != nil {
			continue
		}
		if m.lookup(p) != nil {
			continue
		}
		if r := m.FindRegion(p); r == nil || !r.Committed(p) {
			return false
		}
	}
	return true
}

// WriteFunc stores into [a, a+n) in address order: fill receives successive
// pieces (at most one chunk each) and returns how many leading bytes of the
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
			c := m.chunkFor(a, true)
			got = fill(c[o : o+uint64(k)])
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
			c := m.chunkFor(a, false)
			got = use(c[o : o+uint64(k)])
		}
		total += got
		a += uint64(got)
		if got < k {
			break
		}
	}
	return total
}
