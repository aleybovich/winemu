package mem

import (
	"fmt"
	"math/rand"
	"testing"
)

// The slot index and the tag: contiguous chunks get different slots, the
// tag is the whole chunk number, and the exported functions (native code's
// reference) are the Cache's own.
func TestCacheIndexSpread(t *testing.T) {
	for _, base := range []uint64{0, 0x91, 0x7FC1, 0x14091, 0x7FF80000, 0x7FFE1234, 0x7FFFFFC0} {
		var seen [cacheSize]bool
		for i := range uint64(cacheSize) {
			x := cacheIndex((base + i) << ChunkBits)
			if x >= cacheSize || seen[x] {
				t.Fatalf("run at chunk %#x: chunk +%d collides (slot %d)", base, i, x)
			}
			seen[x] = true
		}
	}
	r := rand.New(rand.NewSource(1))
	for range 10000 {
		a, b := r.Uint64(), r.Uint64()
		if cacheTag(a) == 0 || (cacheTag(a) == cacheTag(b)) != (a>>ChunkBits == b>>ChunkBits) || ^cacheTag(a) != a>>ChunkBits {
			t.Fatalf("tags of %#x, %#x: %#x, %#x", a, b, cacheTag(a), cacheTag(b))
		}
		if CacheIndex(a) != uintptr(cacheIndex(a)) || CacheTag(a) != cacheTag(a) || cacheIndex(a) != cacheIndex(a|chunkMask) ||
			cacheIndex(a) != a>>ChunkBits&(CacheEntries-1) {
			t.Fatalf("index/tag of %#x", a)
		}
	}
}

// The pair that missed on every access with one entry per slot (PostgreSQL:
// chunk 0x14091 of the image against chunk 0x91): after one fill each, both
// stay in the slot's two ways and alternating accesses fill nothing more.
func TestCacheAliasPairHits(t *testing.T) {
	m := New()
	const lo, hi = 0x91 << ChunkBits, 0x14091 << ChunkBits
	if cacheIndex(lo) != cacheIndex(hi) {
		t.Fatal("the pair does not share a slot: this test wants one that does")
	}
	for _, b := range []uint64{lo, hi} {
		if _, err := m.Map(b, ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
			t.Fatal(err)
		}
		m.W64(b+8, b) // materialise
	}
	var k Cache
	k.Sync(m)
	for _, b := range []uint64{lo, hi} {
		k.W64(m, b+8, k.R64(m, b+8)) // fill both tables
	}
	i := cacheIndex(lo)
	r0, w0 := k.r[i], k.w[i]
	if r0[0].tag != cacheTag(hi) || r0[1].tag != cacheTag(lo) || w0[0].tag != cacheTag(hi) || w0[1].tag != cacheTag(lo) {
		t.Fatalf("slot %d after the fills: %+v %+v", i, r0, w0)
	}
	if _, ok := k.Hit64(hi + 8); !ok || !k.Put8(hi+0x20, 1) {
		t.Fatal("way 0 is not hit by the inlined paths")
	}
	if _, ok := k.Hit64(lo + 8); ok || k.Put8(lo+0x20, 1) {
		t.Fatal("the inlined paths looked at way 1") // they must stay one compare
	}
	if k.loadSlow(m, lo+8) != m.lookup(lo) || k.storeSlow(m, lo+8) != m.wlookup(lo) {
		t.Fatal("way 1 is not what the full lookup returns")
	}
	// drop the chunks from the chunk tables behind the Cache's back: only the
	// cached entries can serve the accesses below, so they prove hits
	want := map[uint64]uint64{lo: lo, hi: hi}
	cl, ch := m.lookup(lo), m.lookup(hi)
	m.l1[lo>>32][(lo>>16)&(l2Size-1)], m.l1[hi>>32][(hi>>16)&(l2Size-1)] = nil, nil
	for round := range 100 {
		for _, b := range []uint64{lo, hi} {
			if v := k.R64(m, b+8); v != want[b] {
				t.Fatalf("round %d: load of %#x: %#x, want %#x", round, b, v, want[b])
			}
			want[b]++
			k.W64(m, b+8, want[b])
			if k.R8(m, b+0x21) != 0 {
				t.Fatalf("round %d: byte load of %#x", round, b)
			}
			k.W32(m, b+0x30, uint32(round))
		}
	}
	if k.r[i] != r0 || k.w[i] != w0 {
		t.Fatalf("the slot changed during alternating accesses: %+v %+v", k.r[i], k.w[i])
	}
	if cl[8] != byte(want[lo]) || ch[8] != byte(want[hi]) {
		t.Fatal("the stores did not land in the chunks")
	}
}

// Three chunks of one slot: a fill keeps the two filled last (the new chunk
// in way 0, the former way 0 in way 1), deterministically.
func TestCacheReplacement(t *testing.T) {
	m := New()
	cs := []uint64{0x91 << ChunkBits, 0x14091 << ChunkBits, 0xC51 << ChunkBits}
	for _, b := range cs {
		if _, err := m.Map(b, ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
			t.Fatal(err)
		}
		m.W64(b, b)
	}
	var k Cache
	k.Sync(m)
	i := cacheIndex(cs[0])
	tags := func(s [cacheWays]cacheEntry) [2]uint64 { return [2]uint64{^s[0].tag, ^s[1].tag} }
	ci := func(j int) uint64 { return cs[j] >> ChunkBits }
	for step, tc := range []struct {
		acc  int
		want [2]uint64
	}{
		{0, [2]uint64{ci(0), ^uint64(0)}}, {1, [2]uint64{ci(1), ci(0)}}, {0, [2]uint64{ci(1), ci(0)}}, {1, [2]uint64{ci(1), ci(0)}},
		{2, [2]uint64{ci(2), ci(1)}}, {1, [2]uint64{ci(2), ci(1)}}, {0, [2]uint64{ci(0), ci(2)}}, {1, [2]uint64{ci(1), ci(0)}},
	} {
		b := cs[tc.acc]
		if v := k.R64(m, b); v != b {
			t.Fatalf("step %d: load %#x", step, v)
		}
		k.W64(m, b, b)
		if tags(k.r[i]) != tc.want || tags(k.w[i]) != tc.want {
			t.Fatalf("step %d (chunk %#x): slot holds %#x / %#x, want %#x", step, ci(tc.acc), tags(k.r[i]), tags(k.w[i]), tc.want)
		}
	}
}

// cacheExact fails unless every entry of every table is what the full
// lookup returns now, at the slot and with the tag of its chunk.
func cacheExact(t *testing.T, m *Memory, k *Cache, what string) {
	t.Helper()
	for i := range cacheSize {
		for ti, e := range []cacheEntry{k.r[i][0], k.w[i][0], k.s[i], k.r[i][1], k.w[i][1]} {
			ti %= 3
			if e.tag == 0 {
				if e.c != nil {
					t.Fatalf("%s: table %d slot %d: empty tag with a chunk", what, ti, i)
				}
				continue
			}
			a := ^e.tag << ChunkBits
			var want *chunk
			switch ti {
			case 0:
				want = m.lookup(a)
			case 1:
				want = m.wlookup(a)
			case 2:
				if se := m.shared[a>>ChunkBits]; se != nil {
					want = se.p.Load()
				}
			}
			if cacheIndex(a) != uint64(i) || cacheTag(a) != e.tag || e.c == nil || e.c != want {
				t.Fatalf("%s: table %d slot %d holds chunk %#x -> %p, the full lookup gives %p (slot %d)", what, ti, i, a>>ChunkBits, e.c, want, cacheIndex(a))
			}
		}
	}
}

// Every way a chunk leaves the chunk tables discards the entries of every
// slot and way of every table at the next Sync (the tables are reset as a
// whole; the test pins it).
func TestCacheInvalidateEverySlot(t *testing.T) {
	const lo, hi, sh = 0x100 << ChunkBits, 0x14100 << ChunkBits, 0x7FF80000 << ChunkBits
	for _, tc := range []struct {
		name string
		do   func(m *Memory)
	}{
		{"unmap", func(m *Memory) { m.Unmap(hi) }},
		{"decommit", func(m *Memory) { m.SetCommitted(m.FindRegion(lo), lo+5*ChunkSize, ChunkSize, false) }},
		{"zero", func(m *Memory) { m.Zero(lo+7*ChunkSize, ChunkSize) }},
		{"watch", func(m *Memory) { m.WatchCode(hi + 3*ChunkSize + 0x1000) }},
		{"nofastwrite", func(m *Memory) { m.DisableFastWrite() }},
		{"unmap shared", func(m *Memory) { m.Unmap(sh) }},
		{"map section", func(m *Memory) {
			if _, err := m.MapSection(sh+0x1000000, NewSection(ChunkSize), 0, ChunkSize, PageReadWrite, MemMapped, "s2"); err != nil {
				panic(err)
			}
		}},
	} {
		m := New()
		for _, b := range []uint64{lo, hi} {
			if _, err := m.Map(b, cacheSize*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := m.MapSection(sh, NewSection(cacheSize*ChunkSize), 0, cacheSize*ChunkSize, PageReadWrite, MemMapped, "s"); err != nil {
			t.Fatal(err)
		}
		var k Cache
		k.SetSharedFill(true)
		k.Sync(m)
		for i := range uint64(cacheSize) {
			for _, b := range []uint64{lo, hi} { // both ways of every slot
				a := b + i*ChunkSize + 8
				m.W64(a, i) // materialise
				k.W64(m, a, k.R64(m, a))
			}
			k.R64(m, sh+i*ChunkSize+8)
		}
		full := 0
		for i := range cacheSize {
			if k.r[i][0].tag != 0 && k.w[i][0].tag != 0 && k.r[i][1].tag != 0 && k.w[i][1].tag != 0 && k.s[i].tag != 0 {
				full++
			}
		}
		if full != cacheSize {
			t.Fatalf("%s: only %d slots filled in all three tables", tc.name, full)
		}
		cacheExact(t, m, &k, tc.name+" before")
		tc.do(m)
		k.Sync(m)
		for i := range cacheSize {
			if k.r[i] != ([cacheWays]cacheEntry{}) || k.w[i] != ([cacheWays]cacheEntry{}) || k.s[i] != (cacheEntry{}) {
				t.Fatalf("%s: slot %d survived the Sync: %+v %+v %+v", tc.name, i, k.r[i], k.w[i], k.s[i])
			}
		}
		if !k.shFill {
			t.Fatalf("%s: Sync lost the shared-fill switch", tc.name)
		}
	}
}

// Randomised differential test: a Cache used under its Sync contract over
// map / unmap / decommit / zero / code-watch / section sequences returns
// what the Memory accessors (the full lookup) return, access by access,
// faults included, and its tables never hold anything the full lookup does
// not give. The regions (low, the image range, the DLL range) share slots,
// three and four chunks to a slot, so both ways are filled and replaced.
func TestCacheDifferential(t *testing.T) {
	bases := []uint64{0x91 << ChunkBits, 0x14091 << ChunkBits, 0x7FF80091 << ChunkBits, 0x1091 << ChunkBits,
		0x85 << ChunkBits, 0x14085 << ChunkBits, 0x7FF94091 << ChunkBits}
	const nChunks = 3
	try := func(f func() uint64) (v uint64, fault string) {
		defer func() {
			if r := recover(); r != nil {
				fl, ok := r.(*Fault)
				if !ok {
					panic(r)
				}
				fault = fmt.Sprintf("fault %#x write %v", fl.Addr, fl.Write)
			}
		}()
		return f(), ""
	}
	for seed := range int64(20) {
		r := rand.New(rand.NewSource(seed))
		m := New()
		var k Cache
		k.SetSharedFill(seed&1 == 0)
		k.Sync(m)
		sec := NewSection(nChunks * ChunkSize)
		for step := range 4000 {
			b := bases[r.Intn(len(bases))]
			a := b + uint64(r.Intn(nChunks))*ChunkSize
			switch op := r.Intn(40); {
			case op == 0:
				if m.IsFree(b, nChunks*ChunkSize) {
					if _, err := m.Map(b, nChunks*ChunkSize, PageReadWrite, MemPrivate, "p"); err != nil {
						t.Fatal(err)
					}
				}
			case op == 1:
				if m.IsFree(b, nChunks*ChunkSize) {
					if _, err := m.MapSection(b, sec, 0, nChunks*ChunkSize, PageReadWrite, MemMapped, "s"); err != nil {
						t.Fatal(err)
					}
				}
			case op == 2:
				m.Unmap(b)
			case op == 3:
				if rg := m.FindRegion(a); rg != nil && rg.Section == nil {
					m.SetCommitted(rg, a, ChunkSize, false)
					m.SetCommitted(rg, a, ChunkSize, true)
				}
			case op == 4:
				if m.FindRegion(a) != nil {
					m.Zero(a+uint64(r.Intn(2))*0x1000, uint64(1+r.Intn(ChunkSize)))
				}
			case op == 5:
				if rg := m.FindRegion(a); rg != nil && rg.Section == nil {
					m.WatchCode(a + uint64(r.Intn(16))*PageSize)
				}
			default:
				o := uint64(r.Intn(ChunkSize))
				if r.Intn(4) == 0 {
					o = ChunkSize - uint64(r.Intn(9)) // around the chunk end
				}
				sz, v := 1<<r.Intn(4), r.Uint64()
				if r.Intn(2) == 0 {
					got, gf := try(func() uint64 {
						switch sz {
						case 1:
							return uint64(k.R8(m, a+o))
						case 2:
							return uint64(k.R16(m, a+o))
						case 4:
							return uint64(k.R32(m, a+o))
						}
						return k.R64(m, a+o)
					})
					want, wf := try(func() uint64 { return m.readN(a+o, sz) })
					if got != want || gf != wf {
						t.Fatalf("seed %d step %d: load%d %#x: cache %#x %q, memory %#x %q", seed, step, sz, a+o, got, gf, want, wf)
					}
					if h, ok := k.Hit64(a + o); ok && h != m.R64(a+o) {
						t.Fatalf("seed %d step %d: Hit64 %#x: %#x, memory %#x", seed, step, a+o, h, m.R64(a+o))
					}
				} else {
					_, gf := try(func() uint64 {
						switch sz {
						case 1:
							k.W8(m, a+o, uint8(v))
						case 2:
							k.W16(m, a+o, uint16(v))
						case 4:
							k.W32(m, a+o, uint32(v))
						default:
							k.W64(m, a+o, v)
						}
						return 0
					})
					got, rf := try(func() uint64 { return m.readN(a+o, sz) })
					if gf == "" && (rf != "" || got != v&sizeMask(sz)) {
						t.Fatalf("seed %d step %d: store%d %#x of %#x reads back %#x %q", seed, step, sz, a+o, v&sizeMask(sz), got, rf)
					}
					if _, wf := try(func() uint64 { m.writeN(a+o, sz, v); return 0 }); gf != wf {
						t.Fatalf("seed %d step %d: store%d %#x: cache %q, memory %q", seed, step, sz, a+o, gf, wf)
					}
				}
			}
			k.Sync(m) // the owner's rule after anything that may change the chunk tables
			cacheExact(t, m, &k, fmt.Sprintf("seed %d step %d", seed, step))
		}
	}
}

// FillLoad and FillStore after an access that did not go through way 0 (a
// straddling one): a chunk already in way 0 is not filled again, so the
// slot's other chunk stays; a chunk in neither way is filled as usual.
func TestCacheFillKeepsPair(t *testing.T) {
	m := New()
	const lo, hi = 0x91 << ChunkBits, 0x14091 << ChunkBits
	for _, b := range []uint64{lo, hi} {
		if _, err := m.Map(b, ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
			t.Fatal(err)
		}
		m.W64(b+8, b) // materialise
	}
	var k Cache
	k.Sync(m)
	i := cacheIndex(lo)
	for _, b := range []uint64{lo, hi, hi, lo, hi} {
		k.FillLoad(m, b+ChunkSize-1)
		k.FillStore(m, b+ChunkSize-1)
	}
	for _, s := range [][cacheWays]cacheEntry{k.r[i], k.w[i]} {
		if s[0].tag != cacheTag(hi) || s[1].tag != cacheTag(lo) {
			t.Fatalf("slot %d after the fills: %+v", i, s)
		}
	}
}
