package cpu_test

// Go allocations made while translating a block (jit.Probe), and the proof
// that reusing the translator's scratch state changes no emitted byte.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"
	"runtime"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// translateCorpus decodes n blocks of the fixed-seed generators of the
// translator tests (control transfers, memory forms, register forms); the
// result is the same on every call.
func translateCorpus(t testing.TB, n int) []*cpu.Block {
	t.Helper()
	r := rand.New(rand.NewSource(20))
	var blocks []*cpu.Block
	for i := 0; len(blocks) < n; i++ {
		var code []byte
		switch i % 3 {
		case 0:
			code = genBranchBlock(r)
		case 1:
			for range 1 + r.Intn(12) {
				code = append(code, genMemInstr(r)...)
			}
			code = cpu.Cat(code, cpu.Stop())
		default:
			for range 1 + r.Intn(16) {
				code = append(code, genInstr(r)...)
			}
			code = cpu.Cat(code, cpu.Stop())
		}
		c := cpu.TMachine(t, cpu.EngineBlock, code, nil)
		if b := cpu.DecodeBlock(c); b != nil && b.Len() != 0 {
			blocks = append(blocks, b)
		}
	}
	return blocks
}

func newProbe(t testing.TB, x *jit.Executor) *jit.Probe {
	t.Helper()
	p, err := x.NewProbe(16 << 20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return p
}

// probeCode translates the blocks in the order given and returns a copy of
// each block's code (nil: declined), indexed as blocks.
func probeCode(t testing.TB, p *jit.Probe, blocks []*cpu.Block, order []int) [][]byte {
	t.Helper()
	out := make([][]byte, len(blocks))
	for _, i := range order {
		code, err := p.Translate(blocks[i])
		if err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
		if code != nil {
			out[i] = bytes.Clone(code)
		}
	}
	return out
}

func codeHash(code [][]byte) (sum string, translated, size int) {
	h := sha256.New()
	var n [8]byte
	for _, c := range code {
		binary.LittleEndian.PutUint64(n[:], uint64(len(c)))
		h.Write(n[:])
		h.Write(c)
		if c != nil {
			translated++
			size += len(c)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), translated, size
}

// The emitted code of the corpus, as produced by the translator before it
// reused any scratch state (base-20: a new assembler and new slices per
// block): SHA-256 over every block's length and bytes, without and with the
// access counters.
//
// Re-recorded for J2e5 (MovRI, IncDecR, MulDivR, CmovM, CF of shift records,
// B / AE of setcc and cmov through carry: these change the emitted code of
// the blocks that contain them): the hashes are those of the output that was
// compared block by block, for these five settings, with the code emitted by
// the J2e5 translator in its original structure (new assembler, slices and
// closures per block, as in base-20), and found identical.
//
// Re-recorded for J2e6 (setcc / cmov / jcc of every condition, 16-bit cmov
// r, r, bt*, bit scans, rotates, imul r, m: 584 instead of 539 of the 600
// blocks are translated, and prefixes are longer). In J2e6's own tree
// (base-22), with base-22's supported() and every J2e6 emitter change in
// place, the five hashes recorded for J2e5 were reproduced (the code of the
// forms translated before is byte-identical), and the new output passed this
// test's own comparisons (a fresh translator per block, reverse and shuffled
// order on dirty scratch state) before the hashes were replaced.
//
// Re-recorded deliberately for T1 (one shared write-back tail per block:
// every exit lost its inline write-back and ends in B tail); the comparisons
// below (other orders, a fresh translator) are unchanged. Then:
// re-recorded for the T1+J8a merge on base-23; all execution and decode tests pass; determinism checks pass
// re-recorded for the K1 merge on base-24; all execution, decode and determinism tests pass
// re-recorded for the J2e6 merge on base-25; all execution, decode and determinism tests pass
// (584 of the 600 blocks translated, as in J2e6's own tree)
// goldenTranslate and goldenTranslateCount re-recorded deliberately for J3b
// (dead record stores, internal/jit/deadrec.go: records the block overwrites
// are no longer stored inline; 835,696 and 922,840 bytes) after every
// execution test passed; the three Broken hashes are unchanged (a Broken
// executor defers nothing) and the comparisons below pass unchanged.
// all five re-recorded deliberately for MA1 (probe reuse, internal/jit/reuse.go:
// anchors and reused accesses; effective addresses and RSP updates read pinned
// registers in place, which also changes the Broken executors' code; 820,428
// and 909,000 bytes) after every execution test passed; the comparisons below
// pass unchanged.
// all five re-recorded deliberately for the paged-table probe (emitPaged,
// callPaged, emitPagedSubs, internal/jit/translate.go: out-of-line code
// behind the second-way probe of every lookup; the inline code and the way-1
// hit path are unchanged; 943,832 and 1,039,736 bytes) after the execution
// tests passed; the comparisons below pass unchanged.
// all five re-recorded for the MMX state (FPU.MM and CPU.lock move the offsets
// of the CPU struct; the same sizes, and the earlier code with only these two
// fields added gives the same hashes).
// all five re-recorded deliberately for the executor's lookup helpers (the
// paged-table probe is called through cpu.JITExit.Paged instead of emitted
// per block, and the full path of a reused access calls the complete lookup,
// cpu.JITExit.Lookup; internal/jit/translate.go emitWay, reuse.go emitReuse:
// out-of-line code only, the inline code is unchanged; 874,424 and 1,006,904
// bytes) after the execution tests passed; the comparisons below pass unchanged.
const (
	goldenTranslate       = "cf807a6824fca7fd27767a46a27a8ad79755cbe506614da77d02696906cadce6"
	goldenTranslateCount  = "78124ed022b0cd088eec20f167e69287077c5acd38bfb045176add7bdf4a1f37"
	goldenTranslateFlags  = "20f17f1c38c2f9977972b02117fdbf0df4a381aa52d67be838aded5e9ee9bcb5"
	goldenTranslateResult = "4c648ef0ef421269683a3f18c17a4a9de4000a594983c6bd1429c3a1552a94ba"
	goldenTranslateCond   = "d9e0130070ea9d73bbe0dcd55e9fa9b0ac2c91e800ed57928ff44d8fb0385853"
)

// Emitted bytes are identical to the recorded ones, to those of a fresh
// translator per block, and do not depend on the order of translation (what
// an earlier block left in the scratch state) or on the code's address.
func TestJITTranslateIdentical(t *testing.T) {
	x := newExec(t, 1<<20)
	blocks := translateCorpus(t, 600)
	fwd := make([]int, len(blocks))
	for i := range fwd {
		fwd[i] = i
	}
	rev := make([]int, len(blocks))
	for i := range rev {
		rev[i] = len(blocks) - 1 - i
	}
	shuf := rand.New(rand.NewSource(7)).Perm(len(blocks))
	for _, tc := range []struct {
		count  bool
		broken jit.Broken
		golden string
	}{
		{false, jit.BrokenNone, goldenTranslate}, {true, jit.BrokenNone, goldenTranslateCount},
		// the deliberate bugs of the checker's tests take emitter paths of their own
		{false, jit.BrokenFlags, goldenTranslateFlags}, {false, jit.BrokenResult, goldenTranslateResult}, {true, jit.BrokenCond, goldenTranslateCond},
	} {
		x.SetCountMem(tc.count)
		x.SetBroken(tc.broken)
		p := newProbe(t, x)
		ref := probeCode(t, p, blocks, fwd)
		sum, n, size := codeHash(ref)
		t.Logf("count %v, broken %d: %d of %d blocks translated, %d bytes, sha256 %s", tc.count, tc.broken, n, len(blocks), size, sum)
		if n < len(blocks)/2 {
			t.Fatalf("only %d of %d blocks translated", n, len(blocks))
		}
		if sum != tc.golden {
			t.Errorf("count %v, broken %d: emitted code differs from the recorded one: sha256 %s, want %s", tc.count, tc.broken, sum, tc.golden)
		}
		// the same probe again (scratch state left by the first pass, other
		// addresses), in two other orders
		for name, order := range map[string][]int{"reverse": rev, "shuffled": shuf} {
			got := probeCode(t, p, blocks, order)
			for i := range blocks {
				if !bytes.Equal(got[i], ref[i]) {
					t.Fatalf("count %v, %s order: block %d (%#x) differs from the first pass", tc.count, name, i, blocks[i].IP())
				}
			}
		}
		// a fresh translator per block
		for i, b := range blocks {
			fp, err := x.NewProbe(1 << 16)
			if err != nil {
				t.Fatal(err)
			}
			code, err := fp.Translate(b)
			same := bytes.Equal(code, ref[i])
			if cerr := fp.Close(); err != nil || cerr != nil {
				t.Fatal(err, cerr)
			}
			if !same {
				t.Fatalf("count %v: block %d (%#x) differs from a fresh translator's code", tc.count, i, b.IP())
			}
		}
	}
	x.SetCountMem(false)
	x.SetBroken(jit.BrokenNone)
}

// A translation that fails after its whole code was assembled (the arena is
// full: every piece of scratch state is dirty) leaves nothing behind: the
// same translator then emits, for that block and for the following ones, the
// bytes of a translator that never failed.
func TestJITTranslateAfterFailure(t *testing.T) {
	x := newExec(t, 1<<20)
	blocks := translateCorpus(t, 600)
	order := make([]int, len(blocks))
	for i := range order {
		order[i] = i
	}
	ref := probeCode(t, newProbe(t, x), blocks, order)
	p, err := x.NewProbe(1 << 16)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	}()
	failures := 0
	for i, b := range blocks {
		code, err := p.Translate(b)
		if errors.Is(err, jit.ErrArenaFull) {
			failures++
			if err := p.Reset(); err != nil {
				t.Fatal(err)
			}
			code, err = p.Translate(b)
		}
		if err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
		if !bytes.Equal(code, ref[i]) {
			t.Fatalf("block %d (%#x) differs after %d failed translations", i, b.IP(), failures)
		}
	}
	if failures < 3 {
		t.Fatalf("%d failed translations, want several", failures)
	}
}

// translateAllocs translates the corpus passes times with one probe and
// returns the Go allocations per translated block.
func translateAllocs(t testing.TB, p *jit.Probe, blocks []*cpu.Block, passes int) (allocs, bytesPer float64, translated int) {
	t.Helper()
	pass := func() int {
		n := 0
		if err := p.Reset(); err != nil {
			t.Fatal(err)
		}
		for _, b := range blocks {
			code, err := p.Translate(b)
			if err != nil {
				t.Fatal(err)
			}
			if code != nil {
				n++
			}
		}
		return n
	}
	translated = pass() // warm-up: the scratch state grows to the corpus's largest block
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for range passes {
		pass()
	}
	runtime.ReadMemStats(&m1)
	d := float64(passes * translated)
	return float64(m1.Mallocs-m0.Mallocs) / d, float64(m1.TotalAlloc-m0.TotalAlloc) / d, translated
}

// A smoke test of the allocation budget: translating a block allocates only
// what outlives the translation (its record with the exits, and the arena's
// slot bookkeeping), a handful of objects.
func TestJITTranslateAllocs(t *testing.T) {
	x := newExec(t, 1<<20)
	blocks := translateCorpus(t, 60)
	allocs, size, n := translateAllocs(t, newProbe(t, x), blocks, 3)
	t.Logf("%d blocks: %.2f allocs, %.0f bytes per translated block", n, allocs, size)
	if allocs > 4 {
		t.Errorf("%.2f allocations per translated block, want at most 4", allocs)
	}
}

// BenchmarkJITTranslate reports the cost of translating one block of the
// corpus (go test ./internal/cpu -run '^$' -bench JITTranslate -benchmem
// [-memprofile f -memprofilerate 1]).
func BenchmarkJITTranslate(b *testing.B) {
	if !jit.Available {
		b.Skip("JIT unavailable on this host")
	}
	x, err := jit.NewExecutor(1 << 20)
	if err != nil {
		b.Fatal(err)
	}
	blocks := translateCorpus(b, 600)
	p := newProbe(b, x)
	b.ResetTimer()
	allocs, size, n := translateAllocs(b, p, blocks, b.N)
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64((b.N+1)*n), "ns/block")
	b.ReportMetric(allocs, "allocs/block")
	b.ReportMetric(size, "B/block")
	b.ReportMetric(float64(n), "blocks")
}
