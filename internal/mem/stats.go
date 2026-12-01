package mem

import "sync/atomic"

// Footprint accounting for diagnostics (WINEMU_MEMSTATS).

// Footprint is the host memory held by an address space's private tables.
type Footprint struct {
	Chunks   int64 // materialised private 64 KiB chunks
	L2Tables int64 // second-level tables (load and store tables)
}

// Bytes returns the Go heap bytes of the chunks and tables (the two
// first-level tables included).
func (f Footprint) Bytes() int64 {
	return f.Chunks*ChunkSize + f.L2Tables*l2Size*8 + 2*l1Size*8
}

// Footprint returns m's counters; any goroutine may call it.
func (m *Memory) Footprint() Footprint {
	return Footprint{Chunks: m.chunks.Load(), L2Tables: m.l2s.Load()}
}

var sharedChunks atomic.Int64

// SharedChunks returns the number of section chunks ever materialised (all
// sections of the host process; a section's chunks are freed with it).
func SharedChunks() int64 { return sharedChunks.Load() }

// Release empties the address space (process exit): every region is
// unmapped and the chunks, tables and decoded-code cache are dropped, so that
// whatever still refers to m (the process object behind an open handle) no
// longer holds guest memory. m stays usable as an empty address space. The
// caller owns m (no guest code of it runs).
func (m *Memory) Release() {
	m.l1 = [l1Size]*[l2Size]*chunk{}
	m.w1 = [l1Size]*[l2Size]*chunk{}
	m.regions, m.hint = nil, 0x100000
	m.last.Store(nil)
	m.shared = nil
	for _, p := range m.paged {
		p.r, p.w = 0, 0
	}
	m.paged = nil
	m.shLast.Store(nil)
	m.watch = nil
	m.Code, m.OnCodeWrite, m.CodeWritten, m.OnRelease = nil, nil, false, nil
	m.chunks.Store(0)
	m.l2s.Store(0)
	m.newGen()
}
