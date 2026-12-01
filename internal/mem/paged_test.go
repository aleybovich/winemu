package mem

import (
	"bytes"
	"math/rand"
	"testing"
	"unsafe"
)

// Page-granular commit state inside one 64 KiB chunk (commit.go).

const pgBase = 0x2000000

// catch runs f and returns the Fault it panicked with, or nil.
func catch(f func()) (flt *Fault) {
	defer func() {
		if r := recover(); r != nil {
			p, ok := r.(*Fault)
			if !ok {
				panic(r)
			}
			flt = p
		}
	}()
	f()
	return nil
}

// wantFault checks that f faults at addr with the given kind.
func wantFault(t *testing.T, what string, addr uint64, write bool, f func()) {
	t.Helper()
	flt := catch(f)
	if flt == nil {
		t.Errorf("%s: no fault, want %#x write=%v", what, addr, write)
	} else if flt.Addr != addr || flt.Write != write {
		t.Errorf("%s: fault %#x write=%v, want %#x write=%v", what, flt.Addr, flt.Write, addr, write)
	}
}

// pagedMem reserves n chunks at pgBase and commits the given pages (page
// numbers from pgBase).
func pagedMem(t *testing.T, n int, pages ...uint64) (*Memory, *Region) {
	t.Helper()
	m := New()
	r, err := m.Map(pgBase, uint64(n)*ChunkSize, PageReadWrite, MemPrivate, "t")
	if err != nil {
		t.Fatal(err)
	}
	r.Reserve()
	for _, p := range pages {
		m.SetCommitted(r, pgBase+p*PageSize, PageSize, true)
	}
	return m, r
}

// The defect: an uncommitted page beside a touched committed one of the same
// chunk was accessible through every path.
func TestPagedFaultBesideTouchedPage(t *testing.T) {
	m, _ := pagedMem(t, 1, 0)
	var k Cache
	m.W8(pgBase, 1) // materialises the chunk
	k.W8(m, pgBase+8, 2)
	k.W8(m, pgBase+8, 2)
	p1 := uint64(pgBase + PageSize)
	wantFault(t, "R8", p1, false, func() { m.R8(p1) })
	wantFault(t, "W8", p1+5, true, func() { m.W8(p1+5, 1) })
	wantFault(t, "R64", p1+16, false, func() { m.R64(p1 + 16) })
	wantFault(t, "W64", p1+16, true, func() { m.W64(p1+16, 1) })
	wantFault(t, "Cache.R8", p1, false, func() { k.R8(m, p1) })
	wantFault(t, "Cache.R32", p1+4, false, func() { k.R32(m, p1+4) })
	wantFault(t, "Cache.W16", p1+2, true, func() { k.W16(m, p1+2, 1) })
	wantFault(t, "Cache.W64", p1+8, true, func() { k.W64(m, p1+8, 1) })
	wantFault(t, "Read", p1, false, func() { m.Read(p1-4, make([]byte, 8)) })
	wantFault(t, "Write", p1, true, func() { m.Write(p1-4, []byte{1, 2, 3, 4, 5, 6, 7, 8}) })
	wantFault(t, "Fill", p1, true, func() { m.Fill(p1-4, 9, 8) })
	wantFault(t, "Move read", p1, false, func() { m.Move(pgBase, p1-4, 8) })
	wantFault(t, "Move write", p1, true, func() { m.Move(p1-4, pgBase, 8) })
	wantFault(t, "CStrBytes", p1, false, func() { m.Fill(pgBase, 'x', PageSize); m.CStrBytes(pgBase + 10) })
	wantFault(t, "ReadFunc", p1, false, func() { m.ReadFunc(p1-4, 8, func(p []byte) int { return len(p) }) })
	wantFault(t, "WriteFunc", p1, true, func() { m.WriteFunc(p1-4, 8, func(p []byte) int { return len(p) }) })
	if m.Valid(p1) || m.CanAccess(p1, 1) || m.CanAccess(pgBase, PageSize+1) || !m.CanAccess(pgBase, PageSize) {
		t.Error("Valid/CanAccess disagree with the commit state")
	}
	if n := m.AccessibleLen(pgBase+100, 3*PageSize); n != PageSize-100 {
		t.Errorf("AccessibleLen = %#x", n)
	}
	// bulk writes store the bytes before the faulting page (as a string op)
	catch(func() { m.Fill(p1-4, 9, 8) })
	if !bytes.Equal(m.ReadBytes(p1-4, 4), []byte{9, 9, 9, 9}) {
		t.Errorf("bytes before the fault: % x", m.ReadBytes(p1-4, 4))
	}
}

// A scalar access straddling into an uncommitted page faults at the first
// byte of that page and stores nothing.
func TestPagedStraddle(t *testing.T) {
	m, r := pagedMem(t, 2, 0, 2, 15, 16)
	var k Cache
	p1 := uint64(pgBase + PageSize)
	m.W64(p1-8, 0x1111111111111111)
	for _, tc := range []struct {
		name string
		f    func()
		w    bool
	}{
		{"W64", func() { m.W64(p1-3, ^uint64(0)) }, true},
		{"W32", func() { m.W32(p1-1, ^uint32(0)) }, true},
		{"W16", func() { m.W16(p1-1, 0xffff) }, true},
		{"Cache.W64", func() { k.W64(m, p1-5, ^uint64(0)) }, true},
		{"Cache.W16", func() { k.W16(m, p1-1, 0xffff) }, true},
		{"R64", func() { m.R64(p1 - 3) }, false},
		{"Cache.R32", func() { k.R32(m, p1-2) }, false},
	} {
		wantFault(t, tc.name, p1, tc.w, tc.f)
		if v := m.R64(p1 - 8); v != 0x1111111111111111 {
			t.Fatalf("%s stored before faulting: %#x", tc.name, v)
		}
	}
	// the first page bad, the second good: the fault is at the access itself
	p2 := uint64(pgBase + 2*PageSize)
	wantFault(t, "W32 from a bad page", p2-2, true, func() { k.W32(m, p2-2, 1) })
	if m.R16(p2) != 0 {
		t.Error("stored into the good page")
	}
	// across the chunk end: both pages committed, then the far one not
	ce := uint64(pgBase + ChunkSize)
	k.W64(m, ce-4, 0x0102030405060708)
	if k.R64(m, ce-4) != 0x0102030405060708 || m.R32(ce) != 0x01020304 {
		t.Error("chunk-straddling access")
	}
	m.SetCommitted(r, ce, PageSize, false)
	wantFault(t, "W64 over the chunk end", ce, true, func() { k.W64(m, ce-4, 0) })
	if m.R32(ce-4) != 0x05060708 {
		t.Error("chunk-straddling store wrote its first half")
	}
}

// Decommit inside a live chunk: at once for a Cache that holds the chunk
// (no Sync when only the page words change), zero after a later commit.
func TestPagedDecommitLive(t *testing.T) {
	m, r := pagedMem(t, 1)
	m.SetCommitted(r, pgBase, ChunkSize, true)
	var k, k2 Cache
	for p := uint64(0); p < 16; p++ {
		k.W64(m, pgBase+p*PageSize+8, 0xAA00+p)
		k.W64(m, pgBase+p*PageSize+8, 0xAA00+p)
		k2.R64(m, pgBase+p*PageSize+8)
	}
	if m.lookup(pgBase) == nil || len(m.paged) != 0 {
		t.Fatal("fully committed chunk is not in the fast table")
	}
	c := m.lookup(pgBase)
	g := m.gen.Load()
	m.SetCommitted(r, pgBase+3*PageSize, PageSize, false) // full -> paged
	if m.lookup(pgBase) != nil || m.wlookup(pgBase) != nil || m.gen.Load() == g {
		t.Fatal("chunk with an uncommitted page still in the fast tables")
	}
	k.Sync(m) // as the owner does when chunks may have left the tables
	k2.Sync(m)
	p3 := uint64(pgBase + 3*PageSize)
	wantFault(t, "load after decommit", p3+8, false, func() { k.R64(m, p3+8) })
	wantFault(t, "store after decommit", p3+8, true, func() { k.W64(m, p3+8, 1) })
	if k.R64(m, pgBase+8) != 0xAA00 || k.R64(m, p3+PageSize+8) != 0xAA04 {
		t.Fatal("committed pages lost their contents")
	}
	k.W64(m, pgBase+16, 7) // the paged chunk is cached now
	k.W64(m, pgBase+16, 7)
	k2.R64(m, pgBase+16)
	// paged -> paged: no generation change, both caches see it at once
	g = m.gen.Load()
	m.SetCommitted(r, pgBase+5*PageSize, 2*PageSize, false)
	if m.gen.Load() != g {
		t.Error("page change inside a paged chunk changed the generation")
	}
	p5 := uint64(pgBase + 5*PageSize)
	wantFault(t, "cached load", p5+8, false, func() { k.R64(m, p5+8) })
	wantFault(t, "cached store", p5+PageSize, true, func() { k.W8(m, p5+PageSize, 1) })
	wantFault(t, "other cache", p5+8, false, func() { k2.R64(m, p5+8) })
	// commit again: zero, and visible without Sync
	m.SetCommitted(r, p3, 3*PageSize, true)
	if v := k.R64(m, p3+8); v != 0 {
		t.Errorf("recommitted page reads %#x", v)
	}
	if v := k2.R64(m, p5+8); v != 0 {
		t.Errorf("recommitted page reads %#x (other cache)", v)
	}
	wantFault(t, "page 6 still out", p5+PageSize, false, func() { k2.R8(m, p5+PageSize) })
	m.SetCommitted(r, p5+PageSize, PageSize, true) // paged -> full
	if m.lookup(pgBase) != c || m.wlookup(pgBase) != c || len(m.paged) != 0 {
		t.Fatal("fully committed chunk did not return to the fast tables")
	}
	k.W64(m, p5+PageSize, 5)
	if k2.R64(m, p5+PageSize) != 5 || k.R64(m, pgBase+8) != 0xAA00 {
		t.Error("contents after the chunk became full")
	}
	// all pages gone: the chunk is dropped, a later commit starts from zero
	m.SetCommitted(r, pgBase, ChunkSize, false)
	k.Sync(m) // the chunk left the fast tables
	k2.Sync(m)
	wantFault(t, "dropped chunk", pgBase+8, false, func() { k.R64(m, pgBase+8) })
	if m.Footprint().Chunks != 0 {
		t.Errorf("chunks = %d", m.Footprint().Chunks)
	}
	m.SetCommitted(r, pgBase, PageSize, true)
	if k.R64(m, pgBase+8) != 0 || k2.R64(m, pgBase+16) != 0 {
		t.Error("stale contents after drop and commit")
	}
}

// Bytes never reach an uncommitted page, so nothing reappears at a commit.
func TestPagedNothingReappears(t *testing.T) {
	m, r := pagedMem(t, 1, 0)
	m.W8(pgBase, 1)
	p1 := uint64(pgBase + PageSize)
	catch(func() { m.W64(p1, ^uint64(0)) })
	catch(func() { m.Fill(p1-8, 0xEE, 64) })
	m.SetCommitted(r, p1, PageSize, true)
	for i := uint64(0); i < 64; i += 8 {
		if v := m.R64(p1 + i); v != 0 {
			t.Fatalf("committed page holds %#x at +%d", v, i)
		}
	}
}

// Watched code pages and the write journal in a paged chunk.
func TestPagedWatchAndJournal(t *testing.T) {
	m, r := pagedMem(t, 1, 0, 1, 2)
	var hits []uint64
	m.OnCodeWrite = func(p uint64) { hits = append(hits, p) }
	var k Cache
	k.W64(m, pgBase+PageSize+8, 1)
	k.W64(m, pgBase+PageSize+8, 1) // cached for stores
	m.WatchCode(pgBase + PageSize)
	k.Sync(m)
	k.W8(m, pgBase+8, 3) // another page of the chunk: no report
	if len(hits) != 0 {
		t.Fatalf("store to an unwatched page reported %x", hits)
	}
	k.W64(m, pgBase+PageSize+8, 2)
	if len(hits) != 1 || hits[0] != pgBase+PageSize || !m.CodeWritten {
		t.Fatalf("store to the watched page of a paged chunk: hits %x", hits)
	}
	hits = nil
	m.WatchCode(pgBase + 2*PageSize)
	m.SetCommitted(r, pgBase+2*PageSize, PageSize, false)
	if len(hits) != 1 || hits[0] != pgBase+2*PageSize {
		t.Fatalf("decommit of a watched page: hits %x", hits)
	}

	m.DisableFastWrite() // as check mode: every store through the journal
	k.Sync(m)
	m.BeginJournal()
	k.W32(m, pgBase+8, 0xdeadbeef)
	m.Write(pgBase+PageSize+6, []byte{9, 9, 9, 9})
	j, _ := m.EndJournal()
	if len(j) != 2 || j[0].Old[0] != 3 || j[1].Old[2] != 2 {
		t.Fatalf("journal = %+v", j)
	}
	m.Undo(j)
	if m.R8(pgBase+8) != 3 || m.R64(pgBase+PageSize+8) != 2 {
		t.Error("undo in a paged chunk")
	}

	m.BeginJournal()
	k.W8(m, pgBase+9, 1)
	k.W8(m, pgBase+9, 2)
	if j, _ = m.EndJournal(); len(j) != 2 {
		t.Errorf("journal with fast writes disabled: %d entries", len(j))
	}
}

// CodeRun bounds instruction fetch at the end of the committed pages.
func TestPagedCodeRun(t *testing.T) {
	m, _ := pagedMem(t, 2, 1, 2, 16)
	b, base := m.CodeRun(pgBase + PageSize + 5)
	if base != pgBase+PageSize || len(b) != 2*PageSize {
		t.Errorf("CodeRun = %#x+%#x", base, len(b))
	}
	wantFault(t, "CodeRun", pgBase+3*PageSize, false, func() { m.CodeRun(pgBase + 3*PageSize) })
	m.W8(pgBase+ChunkSize+1, 0x90)
	if b, base = m.CodeRun(pgBase + ChunkSize + 1); base != pgBase+ChunkSize || len(b) != PageSize || b[1] != 0x90 {
		t.Errorf("CodeRun = %#x+%#x", base, len(b))
	}
	m2 := cacheMem(t, 1)
	if b, base = m2.CodeRun(0x1000000 + 77); base != 0x1000000 || len(b) != ChunkSize {
		t.Errorf("CodeRun of a full chunk = %#x+%#x", base, len(b))
	}
}

// pageModel is the reference of the differential test: commit state per
// page and the bytes of the committed ones.
type pageModel struct {
	base uint64
	on   []bool
	data []byte
}

func (pm *pageModel) ok(a uint64) bool {
	o := a - pm.base
	return o < uint64(len(pm.data)) && pm.on[o/PageSize]
}

// bad returns the first inaccessible address of [a, a+n), or false.
func (pm *pageModel) bad(a, n uint64) (uint64, bool) {
	for p := a; p < a+n; p = p&^(PageSize-1) + PageSize {
		if !pm.ok(p) {
			return p, true
		}
	}
	return 0, false
}

// Random commits, decommits and accesses through Memory and through three
// Caches (three threads of one process) against the page model.
func TestPagedDifferential(t *testing.T) {
	const chunks = 3
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		m, r := pagedMem(t, chunks)
		if seed%2 == 0 {
			m.OnCodeWrite = func(uint64) {}
		}
		pm := &pageModel{base: pgBase, on: make([]bool, chunks*16), data: make([]byte, chunks*ChunkSize)}
		var ks [3]Cache
		addr := func() uint64 {
			a := pgBase + uint64(rng.Intn(chunks*ChunkSize))
			if rng.Intn(3) == 0 { // near a page border
				a = a&^(PageSize-1) + PageSize - uint64(rng.Intn(9))
			}
			return min(a, pgBase+chunks*ChunkSize-1)
		}
		for step := 0; step < 60000; step++ {
			k := &ks[rng.Intn(len(ks))]
			switch op := rng.Intn(40); {
			case op < 2: // commit / decommit a run of pages
				p := rng.Intn(chunks * 16)
				n := 1 + rng.Intn(min(20, chunks*16-p))
				on := op == 0
				m.SetCommitted(r, pgBase+uint64(p)*PageSize, uint64(n)*PageSize, on)
				for i := p; i < p+n; i++ {
					if !on || !pm.on[i] {
						clear(pm.data[i*PageSize : (i+1)*PageSize])
					}
					pm.on[i] = on
				}
				for i := range ks { // the other threads' Run entry
					ks[i].Sync(m)
				}
			case op == 2 && seed%2 == 0:
				if a := addr(); pm.ok(a) {
					m.WatchCode(a)
				}
			case op < 20: // load
				a := addr()
				n := uint64(1) << rng.Intn(4)
				var got uint64
				flt := catch(func() {
					switch n {
					case 1:
						got = uint64(k.R8(m, a))
					case 2:
						got = uint64(k.R16(m, a))
					case 4:
						got = uint64(k.R32(m, a))
					default:
						if rng.Intn(4) == 0 {
							got = m.R64(a)
						} else {
							got = k.R64(m, a)
						}
					}
					k.Sync(m)
				})
				bad, isBad := pm.bad(a, n)
				if isBad != (flt != nil) || isBad && (flt.Addr != bad || flt.Write) {
					t.Fatalf("seed %d step %d: load %d at %#x: fault %v, model bad=%v at %#x", seed, step, n, a, flt, isBad, bad)
				}
				if !isBad {
					var b [8]byte
					copy(b[:], pm.data[a-pgBase:a-pgBase+n])
					if want := le.Uint64(b[:]); got != want {
						t.Fatalf("seed %d step %d: load %d at %#x = %#x, want %#x", seed, step, n, a, got, want)
					}
				}
			case op < 36: // store
				a := addr()
				n := uint64(1) << rng.Intn(4)
				v := rng.Uint64()
				flt := catch(func() {
					switch n {
					case 1:
						k.W8(m, a, uint8(v))
					case 2:
						k.W16(m, a, uint16(v))
					case 4:
						k.W32(m, a, uint32(v))
					default:
						if rng.Intn(4) == 0 {
							m.W64(a, v)
						} else {
							k.W64(m, a, v)
						}
					}
				})
				bad, isBad := pm.bad(a, n)
				if isBad != (flt != nil) || isBad && (flt.Addr != bad || !flt.Write) {
					t.Fatalf("seed %d step %d: store %d at %#x: fault %v, model bad=%v at %#x", seed, step, n, a, flt, isBad, bad)
				}
				if !isBad {
					var b [8]byte
					le.PutUint64(b[:], v)
					copy(pm.data[a-pgBase:], b[:n])
				}
			default: // bulk: the bytes before the first bad page are transferred
				a := addr()
				n := uint64(rng.Intn(3 * PageSize))
				if a+n > pgBase+chunks*ChunkSize {
					n = pgBase + chunks*ChunkSize - a
				}
				good := n
				bad, isBad := pm.bad(a, n)
				if isBad {
					good = bad - a
				}
				src := make([]byte, n)
				rng.Read(src)
				write := op&1 == 0
				dst := make([]byte, n)
				flt := catch(func() {
					if write {
						m.Write(a, src)
					} else {
						m.Read(a, dst)
					}
				})
				if n > 0 && isBad != (flt != nil) || flt != nil && (flt.Addr != bad || flt.Write != write) {
					t.Fatalf("seed %d step %d: bulk %#x+%#x write=%v: fault %v, model bad=%v at %#x", seed, step, a, n, write, flt, isBad, bad)
				}
				if write {
					copy(pm.data[a-pgBase:], src[:good])
				} else if !bytes.Equal(dst[:good], pm.data[a-pgBase:a-pgBase+good]) {
					t.Fatalf("seed %d step %d: bulk read %#x+%#x differs", seed, step, a, good)
				}
				if got := m.AccessibleLen(a, n); got != good {
					t.Fatalf("seed %d step %d: AccessibleLen(%#x, %#x) = %#x, want %#x", seed, step, a, n, got, good)
				}
				if m.CanAccess(a, n) != !isBad {
					t.Fatalf("seed %d step %d: CanAccess(%#x, %#x) = %v", seed, step, a, n, isBad)
				}
			}
		}
		// final sweep: every committed page holds the model's bytes
		for p := 0; p < chunks*16; p++ {
			a := pgBase + uint64(p)*PageSize
			if !pm.on[p] {
				if m.Valid(a) {
					t.Fatalf("seed %d: page %d valid", seed, p)
				}
				continue
			}
			if !bytes.Equal(m.ReadBytes(a, PageSize), pm.data[p*PageSize:(p+1)*PageSize]) {
				t.Fatalf("seed %d: page %d differs", seed, p)
			}
		}
	}
}

// The paged table as native code reads it (CacheTables).
func TestPagedLayout(t *testing.T) {
	l := CacheTables
	if unsafe.Sizeof(pagedEntry{}) != l.EntrySize || unsafe.Offsetof(pagedEntry{}.tag) != l.Tag || unsafe.Offsetof(pagedEntry{}.p) != l.Chunk ||
		l.Paged%8 != 0 || l.PagedChunk%8 != 0 || l.PagedLoad%2 != 0 || l.PagedStore%2 != 0 || l.PagedLoad == l.PagedStore {
		t.Fatalf("layout %+v", l)
	}
	m, _ := pagedMem(t, 1, 2, 5)
	var k Cache
	a := uint64(pgBase + 2*PageSize + 0x123)
	k.W8(m, a, 0x5A) // materialises, fills
	e := unsafe.Add(unsafe.Pointer(&k), l.Paged+CacheIndex(a)*CacheWays*l.EntrySize)
	if tag := *(*uint64)(unsafe.Add(e, l.Tag)); tag != CacheTag(a) {
		t.Fatalf("tag %#x", tag)
	}
	rec := *(*unsafe.Pointer)(unsafe.Add(e, l.Chunk))
	host := *(*unsafe.Pointer)(unsafe.Add(rec, l.PagedChunk))
	if got := *(*byte)(unsafe.Add(host, a&(ChunkSize-1))); got != 0x5A {
		t.Fatalf("byte %#x", got)
	}
	r, w := (*uint16)(unsafe.Add(rec, l.PagedLoad)), (*uint16)(unsafe.Add(rec, l.PagedStore))
	if *r != 1<<2|1<<5 || *w != *r {
		t.Fatalf("page words %#x %#x", *r, *w)
	}
	m.WatchCode(pgBase + 5*PageSize)
	if *r != 1<<2|1<<5 || *w != 0 {
		t.Fatalf("page words with a watched page: %#x %#x", *r, *w)
	}
	m.W8(pgBase+5*PageSize, 1) // the store ends the watch
	if *w != *r {
		t.Fatalf("store word after the watch: %#x", *w)
	}
}

// OnRelease is called after every decommit and unmap (the owner drops its
// CPUs' fetch caches there), and not for a commit.
func TestOnRelease(t *testing.T) {
	m := New()
	n := 0
	m.OnRelease = func() { n++ }
	r, err := m.Map(0x400000, 4*ChunkSize, PageReadWrite, MemPrivate, "t")
	if err != nil {
		t.Fatal(err)
	}
	r.Reserve()
	m.SetCommitted(r, 0x401000, 2*PageSize, true)
	if n != 0 {
		t.Fatalf("a commit called OnRelease %d times", n)
	}
	m.SetCommitted(r, 0x402000, PageSize, false)
	if n != 1 {
		t.Fatalf("a decommit called OnRelease %d times, want 1", n)
	}
	if !m.Unmap(0x400000) || n != 2 {
		t.Fatalf("after the unmap OnRelease was called %d times, want 2", n)
	}
	if m.Unmap(0x400000) || n != 2 {
		t.Fatalf("an unmap of nothing called OnRelease (%d)", n)
	}
}

// A chunk that becomes paged (a decommit inside a fully committed chunk in
// use) is evicted from the Caches at their next Sync; the entries of the
// other chunks stay. A Cache that still holds the chunk's page record of an
// earlier paged period must not serve the pages decommitted now.
func TestPagedEvictsOnlyItsChunk(t *testing.T) {
	const base = pgBase
	m, r := pagedMem(t, 3)
	m.SetCommitted(r, base, 2*ChunkSize, true)
	other, err := m.Map(pgBase+0x40000000, ChunkSize, PageReadWrite, MemPrivate, "other")
	if err != nil {
		t.Fatal(err)
	}
	var k Cache
	k.W64(m, base+0x100, 1)           // chunk 0: full
	k.W64(m, base+ChunkSize+0x100, 2) // chunk 1: full
	k.W64(m, other.Base+8, 3)
	for _, a := range []uint64{base + 0x100, base + ChunkSize + 0x100, other.Base + 8} {
		k.W64(m, a, k.R64(m, a)) // the chunks exist now: these fill the tables
		if k.w[cacheIndex(a)][0].tag != cacheTag(a) && k.w[cacheIndex(a)][1].tag != cacheTag(a) {
			t.Fatalf("%#x is not in the store table", a)
		}
	}
	g := k.gen
	m.SetCommitted(r, base+0x3000, PageSize, false) // chunk 0: full -> paged
	k.Sync(m)
	if k.gen == g {
		t.Fatal("the Cache did not notice the change")
	}
	for _, a := range []uint64{base + ChunkSize + 0x100, other.Base + 8} {
		if k.w[cacheIndex(a)][0].tag != cacheTag(a) && k.w[cacheIndex(a)][1].tag != cacheTag(a) {
			t.Errorf("the store entry of %#x was discarded", a)
		}
	}
	if a := uint64(base); k.w[cacheIndex(a)][0].tag == cacheTag(a) || k.r[cacheIndex(a)][0].tag == cacheTag(a) {
		t.Error("the chunk that became paged is still in the tables")
	}
	wantFault(t, "store to the decommitted page", base+0x3008, true, func() { k.W64(m, base+0x3008, 9) })
	if k.R64(m, base+0x100) != 1 || k.R64(m, base+ChunkSize+0x100) != 2 || k.R64(m, other.Base+8) != 3 {
		t.Error("data changed")
	}
	// paged -> full -> paged with another page gone: the record of the
	// first period (in the paged table, all pages set) is not used
	m.SetCommitted(r, base+0x3000, PageSize, true)
	k.Sync(m)
	k.W64(m, base+0x100, 4)
	m.SetCommitted(r, base+0x5000, PageSize, false)
	k.Sync(m)
	wantFault(t, "load from the page decommitted last", base+0x5010, false, func() { k.R64(m, base+0x5010) })
	if k.R64(m, base+0x100) != 4 {
		t.Error("data changed")
	}
	// many changes between two Syncs: everything is discarded, nothing stale
	for i := range uint64(40) {
		on := i%2 == 1
		m.SetCommitted(r, base+ChunkSize+0x1000*(i/2%8), PageSize, on)
		if on {
			k2 := Cache{}
			k2.W64(m, base+ChunkSize+0x100, 2) // the chunk is full and in use again
		}
	}
	m.SetCommitted(r, base+ChunkSize+0x7000, PageSize, false)
	k.Sync(m)
	wantFault(t, "load after many changes", base+ChunkSize+0x7000, false, func() { k.R8(m, base+ChunkSize+0x7000) })
	if k.R64(m, other.Base+8) != 3 {
		t.Error("data changed")
	}
}
