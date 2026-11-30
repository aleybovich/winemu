package cpu_test

// The inline memory lookup of translated code and the Go mem.Cache must use
// the same slot index, tag and ways (mem.CacheIndex, mem.CacheTag,
// mem.CacheWays): Go fills the entries, native code only reads them (K1: two
// entries per slot, so that an image at 0x140000000 and low allocations do
// not evict each other).

import (
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// cacheIdxBases is a spread of chunk addresses: low heap, the pair measured
// in PostgreSQL (chunks 0x91 and 0x14091), stacks below 4 GiB, the image and
// the DLL range, and random 47-bit chunks.
func cacheIdxBases() []uint64 {
	bs := []uint64{0x10000, 0x910000, 0x7FC0000, 0x10910000, 0x7FFE0000, 0x140000000, 0x140910000, 0x1407F0000,
		0x7FF800000000, 0x7FF812340000, 0x7FFFFFFE0000, 0x1000000000, 0x7FF914091 << 12 &^ 0xffff}
	r := rand.New(rand.NewSource(7))
	for range 40 {
		bs = append(bs, (0x10+uint64(r.Int63n(1<<31-0x20)))<<mem.ChunkBits)
	}
	return bs
}

// A chunk whose entries the Go Cache filled is found by the native lookup,
// in way 0, in way 1 (after a chunk of the same slot was filled) and in the
// shared table: a different index, tag or slot size in native code would
// miss and leave through the slow path.
func TestJITCacheIndexAgrees(t *testing.T) {
	x := newExec(t, 4<<20)
	x.SetCountMem(true)
	// mov rax, [rbx+8] ; mov [rbx+0x10], rax
	code := cpu.Cat(hexBytes("48 8b 43 08 48 89 43 10"), cpu.Stop())
	for _, base := range cacheIdxBases() {
		for mode := range 3 {
			shared, way1 := mode == 1, mode == 2
			other := base ^ 1<<28 // a chunk of the same slot
			setup := func(c *cpu.CPU) {
				if way1 {
					if _, err := c.Mem.Map(other, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "o"); err != nil {
						t.Fatalf("map %#x: %v", other, err)
					}
					c.Mem.W64(other, 1)
				}
				var err error
				if shared {
					_, err = c.Mem.MapSection(base, mem.NewSection(mem.ChunkSize), 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "s")
				} else {
					_, err = c.Mem.Map(base, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "p")
				}
				if err != nil {
					t.Fatalf("map %#x: %v", base, err)
				}
				c.Mem.W64(base+0x108, 0x1122334455667788^base)
				c.Mem.W64(base+0x110, 1)
				c.R[3] = base + 0x100
			}
			warm := func(c *cpu.CPU) {
				cpu.WarmLoad(c, cpu.TCode)
				if shared {
					cpu.WarmShared(c, base)
				} else {
					cpu.WarmLoad(c, base)
					cpu.WarmStore(c, base)
				}
				if way1 { // moves base's entries to way 1
					cpu.WarmLoad(c, other)
					cpu.WarmStore(c, other)
				}
			}
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, code, setup, 100, warm, false)
			st := x.Stats()
			loads, stores, sh := st.FastLoads-st0.FastLoads, st.FastStores-st0.FastStores, st.FastShared-st0.FastShared
			ok := loads == 1 && stores == 1 && sh == 0
			if shared {
				ok = loads == 0 && stores == 0 && sh == 2
			}
			if d != "" || res.First.Reason == cpu.ExitSlowPath || !ok {
				t.Errorf("chunk %#x (slot %d) shared %v way1 %v: %+v %s (fast loads %d stores %d shared %d)", base>>mem.ChunkBits, mem.CacheIndex(base), shared, way1,
					res.First, d, loads, stores, sh)
			}
		}
	}
}

// Alternating accesses to the pair that evicted each other on every access
// with one entry per slot stay native after the warm-up: no slow-path exits.
func TestJITCacheAliasPairFast(t *testing.T) {
	x := newExec(t, 4<<20)
	withExecutor(t, x)
	const lo, hi = 0x910000, 0x140910000
	if mem.CacheIndex(lo) != mem.CacheIndex(hi) {
		t.Fatalf("chunks of %#x and %#x do not share a slot: this test wants a pair that does", lo, hi)
	}
	// loop: mov rax, [rbx] ; add rax, 1 ; mov [rsi], rax ; mov rax, [rsi] ; mov [rbx], rax ; jmp loop
	code := hexBytes("48 8b 03 48 83 c0 01 48 89 06 48 8b 06 48 89 03 eb ee")
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(c *cpu.CPU) {
		for _, b := range []uint64{lo, hi} {
			if _, err := c.Mem.Map(b, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "p"); err != nil {
				t.Fatal(err)
			}
			c.Mem.W64(b+0x100, 0)
		}
		c.R[3], c.R[6] = hi+0x100, lo+0x100
	})
	defer cpu.ReleaseCode(c.Mem)
	c.Run(6 * 50) // warm-up: translation and the first fills
	st0 := x.Stats()
	const rounds = 5000
	c.Run(6 * rounds)
	st := x.Stats()
	if got := c.Mem.R64(hi + 0x100); got != 50+rounds {
		t.Fatalf("counter %d after %d rounds", got, 50+rounds)
	}
	if d := st.SlowPath - st0.SlowPath; d != 0 {
		t.Errorf("%d slow-path exits in %d rounds of alternating accesses to chunks %#x and %#x", d, rounds, lo>>mem.ChunkBits, hi>>mem.ChunkBits)
	}
}
