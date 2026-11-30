package cpu_test

// Persistent translation templates (plan-jit.md I2, internal/jit/tplfile.go)
// with real translations: a cold run writes the file, a warm run of another
// executor installs from it. The file format, its integrity and trust checks
// and the writer are tested in internal/jit/tplfile_test.go.

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// cacheExec is an executor in verify mode (every installed template is
// compared with a fresh translation: any difference panics) with the
// persistent tier of dir.
func cacheExec(t *testing.T, dir string) *jit.Executor {
	t.Helper()
	x := reuseExec(t, 64<<20, jit.ReuseConfig{Mode: jit.ReuseVerify, MaxBytes: jit.CacheReuseBytes})
	if err := x.OpenCache(jit.CacheConfig{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	return x
}

// cacheWorkload runs a fixed set of programs under EngineJIT with x, each
// compared with the reference interpreter slice by slice: the reuse program
// (every kind of exit) at every budget, and random loops of the JIT
// generators' forms (register, memory and branch blocks).
func cacheWorkload(t *testing.T, x *jit.Executor) {
	t.Helper()
	code, _ := reuseProgram()
	allBudgets(t, x, "reuse program", code, func(c *cpu.CPU) {
		c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RSI], c.R[cpu.RDI] = cpu.TData+0x100, 5, cpu.TData+0x200, cpu.TCode+0x2000
	}, 30)
	n := 600
	if testing.Short() || cpu.RaceOn {
		n = 150
	}
	r := rand.New(rand.NewSource(20261129))
	for i := range n {
		kind := i % 3
		code := loopProgram(r, kind)
		setup := fuzzMemSetup(r.Int63(), true)
		if kind == 0 {
			setup = qaSetup(r.Int63(), r.Intn(2) == 0)
		}
		if d := cpu.CompareEngineJIT(t, x, code, setup, cpu.RandBudgets(r)); d != "" {
			t.Fatalf("case %d code % x: %s", i, code, d)
		}
	}
}

// Cold, then warm: the second executor finds the first one's translations in
// the file, installs at least 90 % of its translations from it, every one of
// them identical to a fresh translation (verify mode), and the programs run
// as under the reference engine.
func TestJITCacheColdWarm(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "jit")
	cold := cacheExec(t, dir)
	cacheWorkload(t, cold)
	cs, ci := cold.Stats(), cold.CacheInfo()
	if cs.DiskHits != 0 || cs.DiskRecords != 0 || cs.DiskFailures != 0 || ci.Loaded || cs.TemplatesStored == 0 || cs.DiskMisses != 0 { // no file: nothing to miss
		t.Fatalf("cold run: %+v", cs)
	}
	if err := cold.SaveCache(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(ci.Path)
	if err != nil || fi.Mode() != 0o600 || cold.Stats().DiskWrites != 1 {
		t.Fatalf("file after the cold run: %v, %v", fi, err)
	}
	if err := cold.SaveCache(); err != nil || cold.Stats().DiskWrites != 1 { // nothing new
		t.Fatalf("second save: %v, %d writes", err, cold.Stats().DiskWrites)
	}

	warm := cacheExec(t, dir)
	cacheWorkload(t, warm)
	ws, wi, ri := warm.Stats(), warm.CacheInfo(), warm.ReuseInfo()
	t.Logf("cold: %d translations, %d stored, %d memory hits; file: %d records, %d bytes (hash %v, open %v, write %v)",
		cs.Translated, cs.TemplatesStored, cs.TemplateHits, ws.DiskRecords, ws.DiskBytes, wi.HashTime, wi.OpenTime, cold.CacheInfo().LastSave)
	t.Logf("warm: %d translations, %d from the file, %d from memory, %d translated; %d verified", ws.Translated, ws.DiskHits, ws.TemplateHits-ws.DiskHits,
		ws.Translated-ws.TemplateHits, ri.Verified)
	if ws.Translated != cs.Translated {
		t.Fatalf("the two runs differ: %d and %d translations", cs.Translated, ws.Translated)
	}
	if ws.DiskRecords != cs.TemplatesStored || ws.DiskBytes != uint64(fi.Size()) || ws.DiskFailures != 0 || !wi.Loaded {
		t.Fatalf("warm run: file of %d records for %d templates: %+v", ws.DiskRecords, cs.TemplatesStored, ws)
	}
	if ws.DiskHits*10 < ws.Translated*9 {
		t.Fatalf("warm run: %d of %d translations from the file: fewer than 90 %%", ws.DiskHits, ws.Translated)
	}
	// every hit was checked against a fresh translation (a mismatch panics)
	if ri.Verified != ws.TemplateHits || ri.Unchecked != 0 || ws.TemplateHits < ws.DiskHits {
		t.Fatalf("warm run: %d hits, %d verified, %d unchecked", ws.TemplateHits, ri.Verified, ri.Unchecked)
	}
	// templates of the file do not enter the memory store, and a run without
	// new translations writes nothing
	if ws.TemplatesStored != ws.Translated-ws.TemplateHits {
		t.Fatalf("warm run: %d stored, %d translated", ws.TemplatesStored, ws.Translated-ws.TemplateHits)
	}
	before, err := os.Lstat(wi.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := warm.SaveCache(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Lstat(wi.Path); err != nil || ws.TemplatesStored == 0 && !os.SameFile(before, after) {
		t.Fatalf("the file after the warm run: %v", err)
	}
}

// A damaged file under a real run: the run goes on and computes what the
// reference computes, the file is dropped at the first bad record and
// nothing is installed from it afterwards.
func TestJITCacheDamagedFile(t *testing.T) {
	t.Cleanup(jit.CaptureWarnings(new(discard)))
	dir := filepath.Join(t.TempDir(), "jit")
	cold := cacheExec(t, dir)
	cacheWorkload(t, cold)
	if err := cold.SaveCache(); err != nil {
		t.Fatal(err)
	}
	path := cold.CacheInfo().Path
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// one bit in each of 16 places across the records (the header is 80
	// bytes; the index is the last 24 bytes per record)
	records := len(img) - 80 - 24*int(cold.Stats().TemplatesStored)
	for i := range 16 {
		img[80+records*(2*i+1)/32] ^= 1 << (i % 8)
	}
	if err := os.WriteFile(path, img, 0o600); err != nil {
		t.Fatal(err)
	}
	warm := cacheExec(t, dir)
	if !warm.CacheInfo().Loaded {
		t.Fatal("the damage was to be found by the lookups, not by the open")
	}
	cacheWorkload(t, warm)
	ws, ri := warm.Stats(), warm.ReuseInfo()
	t.Logf("%d translations, %d from the file before the bad record, %d failures", ws.Translated, ws.DiskHits, ws.DiskFailures)
	if ws.DiskFailures != 1 || warm.CacheInfo().Loaded || ws.DiskHits*2 > ws.Translated || ri.Verified != ws.TemplateHits {
		t.Fatalf("damaged file: %+v, %+v", ws, ri)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the damaged file is still there (%v)", err)
	}
	// the run's own translations make the next file (without the blocks it
	// took from the file before the failure and did not translate again)
	if err := warm.SaveCache(); err != nil {
		t.Fatal(err)
	}
	again := cacheExec(t, dir)
	cacheWorkload(t, again)
	if as := again.Stats(); as.DiskFailures != 0 || as.DiskHits*2 < as.Translated || as.DiskRecords != ws.TemplatesStored {
		t.Fatalf("run after the repair: %+v", as)
	}
}

type discard struct{}

func (*discard) Write(p []byte) (int, error) { return len(p), nil }

// Without reuse there is no cache.
func TestJITCacheNeedsReuse(t *testing.T) {
	x := reuseExec(t, 1<<20, jit.ReuseConfig{Mode: jit.ReuseOff})
	dir := filepath.Join(t.TempDir(), "jit")
	if err := x.OpenCache(jit.CacheConfig{Dir: dir}); err == nil {
		t.Fatal("a cache without reuse")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory was made (%v)", err)
	}
	if err := x.SaveCache(); err != nil || x.CacheInfo().Path != "" {
		t.Fatalf("save without a cache: %v", err)
	}
}
