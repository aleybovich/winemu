package cpu_test

// The Go-side records a space keeps per translation and per exit
// (jit.SpaceFootprint) and the heap they retain.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// spaceRetained translates the corpus into the space of one CPU and returns
// the footprint and the Go heap bytes retained by it.
func spaceRetained(t testing.TB, x *jit.Executor, blocks []*cpu.Block) (f jit.SpaceFootprint, retained int64) {
	t.Helper()
	c := cpu.TMachine(t, cpu.EngineJIT, cpu.Stop(), nil)
	x.Translate(c, blocks[0]) // the space, its arena and the translator's scratch state
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for _, b := range blocks[1:] {
		x.Translate(c, b)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m1)
	f = x.SpaceFootprint(c.Mem)
	runtime.KeepAlive(blocks)
	cpu.ReleaseCode(c.Mem)
	return f, int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
}

func TestJITExitRecordFootprint(t *testing.T) {
	x := newExec(t, 16<<20)
	// the space's own records: without the executor's template store (a
	// template per translation, kept by the executor, is no record of the space)
	x.SetReuse(jit.ReuseConfig{Mode: jit.ReuseOff})
	blocks := translateCorpus(t, 600)
	f, retained := spaceRetained(t, x, blocks)
	n := f.Translations
	if n < len(blocks)/2 {
		t.Fatalf("only %d of %d blocks translated", n, len(blocks))
	}
	exits := f.Final + f.Side + f.Bail + f.Slow + f.Budget
	per := func(v int) float64 { return float64(v) / float64(n) }
	t.Logf("%d translations, %d exits (%.2f per block): final %.2f side %.2f bail %.2f slow %.2f budget %.2f; linkable %.2f",
		n, exits, per(exits), per(f.Final), per(f.Side), per(f.Bail), per(f.Slow), per(f.Budget), per(f.Linkable))
	t.Logf("record bytes per block: translation %.0f, exits %.0f, links %.0f, index %.0f", per(f.TranslationBytes), per(f.ExitBytes), per(f.LinkBytes), per(f.IndexBytes))
	t.Logf("retained Go heap: %d bytes, %.0f per block (%d blocks after the first), %.1f per exit", retained, float64(retained)/float64(n-1), n-1, float64(retained)/float64(exits))
	// base-21 retained 965 bytes per block (a 96-byte record and a map entry
	// per exit); the bounds leave room for the allocator's size classes and
	// for the maps the space and the arena keep per translation
	if rec := per(f.ExitBytes + f.LinkBytes + f.IndexBytes); rec > 160 {
		t.Errorf("%.0f bytes of exit, link and index records per block, want at most 160", rec)
	}
	if got := float64(retained) / float64(n-1); got > 600 {
		t.Errorf("%.0f bytes of Go heap retained per block, want at most 600", got)
	}
}

// goldenExitTables is the SHA-256 over the exits of every translation of the
// corpus (address offset, native reason, BlockExit, side / indirect / link
// attributes, link target) as the records of base-21 held them (one 96-byte
// record per exit in a map by address). Re-recorded for the emitters of
// base-22 (their bail-out stubs differ): the value is the one the same hash
// gives on a scratch copy of base-22 with those old records (as
// 55009933e7aa1512... was on base-21).
// re-recorded for the T1+J8a merge on base-23; all execution and decode tests pass; determinism checks pass
// (T1 moved the exit offsets only: with the offsets left out the tables are those of base-23)
// re-recorded for the K1 merge on base-24; all execution, decode and determinism tests pass
// (K1 moved the exit offsets only: with the offsets left out the tables are those of base-24)
// re-recorded for the J2e6 merge on base-25; all execution, decode and determinism tests pass
// (J2e6 translates 584 instead of 539 of the 600 blocks, with longer prefixes: more and different exits)
// re-recorded deliberately for J3b (dead record stores: the exit offsets moved; the same 3870 exits)
// re-recorded deliberately for MA1 (probe reuse: the exits' offsets move with the code)
// re-recorded deliberately for the paged-table probe (out-of-line code before the exits: their offsets move; the same 3870 exits)
// re-recorded deliberately for the executor's lookup helpers (less out-of-line code before the exits: their offsets move; the same 3870 exits)
const goldenExitTables = "3a9cb48870276f630c6b77603cb10a2583e425709554d50bb632653cac5d6086"

// Every exit of every translation of the corpus, looked up from its address
// as ExecBlock does, decodes to what base-21's records held; no other
// address of a translation is an exit.
func TestJITExitTablesIdentical(t *testing.T) {
	x := newExec(t, 16<<20)
	blocks := translateCorpus(t, 600)
	c := cpu.TMachine(t, cpu.EngineJIT, cpu.Stop(), nil)
	defer cpu.ReleaseCode(c.Mem)
	h := sha256.New()
	n, exits := 0, 0
	kinds := map[string]int{}
	for i, b := range blocks {
		if !x.Translate(c, b) {
			continue
		}
		n++
		tab := x.ExitTable(c, b)
		if len(tab) < 2 {
			t.Fatalf("block %d: %d exits", i, len(tab))
		}
		for _, e := range tab {
			exits++
			fmt.Fprintf(h, "%d %+v\n", i, e)
			switch {
			case e.Native == jit.ExitReasonSlow:
				kinds["slow"]++
			case e.Native == jit.ExitReasonBudget:
				kinds["budget"]++
			case e.Side:
				kinds["side"]++
			case e.Ind:
				kinds["ind"]++
			case e.Link:
				kinds["link"]++
			default:
				kinds[e.Exit.Reason.String()]++
			}
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	t.Logf("%d translations, %d exits %v, sha256 %s", n, exits, kinds, sum)
	for _, k := range []string{"slow", "budget", "side", "ind", "link", cpu.ExitUntranslated.String(), cpu.ExitExt.String()} {
		if kinds[k] == 0 {
			t.Errorf("the corpus has no %s exit", k)
		}
	}
	if sum != goldenExitTables {
		t.Errorf("exit tables differ from the recorded ones: sha256 %s, want %s", sum, goldenExitTables)
	}
}
