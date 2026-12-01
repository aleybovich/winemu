//go:build unix

package jit

// The ageing of the persistent templates (tplfile.go): a file keeps what
// recent runs used. A run here is a store opened on the directory that looks
// its keys up, translates (makes up) what it misses, and saves at its end.

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ageRun is one open run.
type ageRun struct {
	t      *testing.T
	st     *tplStore
	d      *tplDisk
	misses int
}

func ageOpen(t *testing.T, dir string, maxBytes int64) *ageRun {
	t.Helper()
	st, d, err := tplTestOpen(t, dir, tplTestID(40), maxBytes)
	if err != nil || d.failures.Load() != 0 {
		t.Fatalf("open: %v", err)
	}
	return &ageRun{t: t, st: st, d: d}
}

// use looks up the n templates of tag and stores those it misses.
func (a *ageRun) use(tag string, n int) (misses int) {
	a.t.Helper()
	for i := range n {
		key := ageKey(tag, i)
		h := a.st.hash(key)
		if a.st.get(h, key) != nil {
			continue
		}
		misses++
		code := make([]byte, 4*(8+i%5))
		rand.New(rand.NewSource(int64(h))).Read(code)
		tr := &translation{base: 0x10000, entry: 0x10000, chain: 0x10004, size: len(code)}
		if stored, _ := a.st.put(h, key, code, tr); !stored {
			a.t.Fatalf("%s %d not stored", tag, i)
		}
	}
	a.misses += misses
	return misses
}

func ageKey(tag string, i int) []byte { return fmt.Appendf(nil, "%s/%d", tag, i) }

// has reports whether the mapped file holds all (true) or none (false) of
// the n templates of tag, without marking them hit.
func (a *ageRun) has(tag string, n int) bool {
	a.t.Helper()
	found := 0
	for i := range n {
		if ok, err := a.d.f.Load().has(ageKey(tag, i)); err != nil {
			a.t.Fatal(err)
		} else if ok {
			found++
		}
	}
	if found != 0 && found != n {
		a.t.Fatalf("%d of %d of %s in the file", found, n, tag)
	}
	return found != 0
}

func (a *ageRun) end() (wrote bool) {
	a.t.Helper()
	wrote, err := a.d.save(a.st, time.Now(), false)
	if err != nil {
		a.t.Fatal(err)
	}
	return wrote
}

// mustEnd ends the run and checks that a second save (a normal exit after a
// signal) writes nothing more.
func (a *ageRun) mustEnd(want bool) {
	a.t.Helper()
	if wrote := a.end(); wrote != want {
		a.t.Fatalf("wrote %v, want %v", wrote, want)
	}
	if a.end() {
		a.t.Fatal("a second save of the run wrote again")
	}
}

func ageDir(t *testing.T) string { return filepath.Join(t.TempDir(), "jit") }

// A record goes with the tplMaxAge-th rewrite in a row whose run did not hit
// it; a hit in between starts the count again; a run that does not rewrite
// does not count.
func TestTplFileAgeing(t *testing.T) {
	dir := ageDir(t)
	a := ageOpen(t, dir, 0)
	a.use("used", 100)
	a.use("idle", 40)
	a.use("again", 40)
	a.mustEnd(true)
	for k := 1; k <= 2*tplMaxAge; k++ {
		// a run without anything new in between: no rewrite, no ageing (ages
		// of the records it does not hit included)
		s := ageOpen(t, dir, 0)
		s.use("used", 50)
		s.mustEnd(false)

		a = ageOpen(t, dir, 0)
		if got, want := a.has("idle", 40), k <= tplMaxAge; got != want {
			t.Fatalf("before rewrite %d: idle records present %v, want %v", k, got, want)
		}
		if !a.has("used", 100) || !a.has("again", 40) {
			t.Fatalf("before rewrite %d: records hit are gone", k)
		}
		if n := a.use("used", 100); n != 0 {
			t.Fatalf("rewrite %d: %d misses", k, n)
		}
		if k%(tplMaxAge-1) == 0 { // just in time, every time
			if n := a.use("again", 40); n != 0 {
				t.Fatalf("rewrite %d: %d misses", k, n)
			}
		}
		a.use(fmt.Sprint("new", k), 20)
		a.mustEnd(true)
		aged := uint64(0)
		if k == tplMaxAge {
			aged = 40
		} else if k > tplMaxAge { // the new ones of rewrite k-tplMaxAge, not hit since
			aged = 20
		}
		if got := a.d.aged.Load(); got != aged {
			t.Fatalf("rewrite %d: %d records aged out, want %d", k, got, aged)
		}
	}
}

// Per-run churn (blocks no other run translates) does not grow the file
// without bound: it plateaus at the stable part plus tplMaxAge runs' churn,
// and the stable part is never translated again.
func TestTplFileChurnPlateau(t *testing.T) {
	const stable, churn, runs = 2000, 120, 24
	dir := ageDir(t)
	var sizes []int64
	for k := range runs {
		a := ageOpen(t, dir, 0)
		if n := a.use("stable", stable); n != 0 && k != 0 {
			t.Fatalf("run %d: %d misses of the stable part", k, n)
		}
		a.use(fmt.Sprintf("churn%03d", k), churn)
		a.mustEnd(true)
		fi, err := os.Stat(a.d.path)
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, fi.Size())
		want := stable + churn*min(k+1, tplMaxAge)
		if b := ageOpen(t, dir, 0); b.d.records != want {
			t.Fatalf("after run %d: %d records, want %d", k, b.d.records, want)
		}
	}
	t.Logf("file sizes: %d", sizes)
	for k, s := range sizes {
		if k >= tplMaxAge && s != sizes[tplMaxAge-1] {
			t.Fatalf("run %d: %d bytes, plateau %d", k, s, sizes[tplMaxAge-1])
		}
	}
}

// Two guests that take turns with one cache: each keeps its records as long
// as it runs at least once per tplMaxAge rewrites of the other, also when it
// has nothing new itself (needRewrite), and the file stays bounded.
func TestTplFileAlternatingGuests(t *testing.T) {
	const nA, nB, churn, rounds = 2000, 500, 100, 12
	for _, c := range []struct {
		name                   string
		turnsA, churnB         int
		writesB, missB, tolerB int // in all rounds after the first; tolerB: writesB may be off by
	}{
		// B has churn of its own: both rewrite every run
		{"both churn", 1, churn, rounds - 1, 0, 0},
		// B is stable: it rewrites only to keep its records (ages 1, 2, 3: every third turn)
		{"B stable", 1, 0, (rounds - 1) / (tplMaxAge - 1), 0, 1},
		// three turns of A for one of B: B's records are at the last age every time
		{"B stable, rare", tplMaxAge - 1, 0, rounds - 1, 0, 1},
		// four: B's are gone each time (a guest that rare is not kept)
		{"B too rare", tplMaxAge, 0, rounds - 1, (rounds - 1) * nB, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := ageDir(t)
			writesB, missB := 0, 0
			for k := range rounds {
				for j := range c.turnsA {
					a := ageOpen(t, dir, 0)
					if n := a.use("A", nA); n != 0 && k+j != 0 {
						t.Fatalf("round %d: guest A missed %d", k, n)
					}
					a.use(fmt.Sprintf("a%d.%d", k, j), churn)
					a.mustEnd(true)
				}
				b := ageOpen(t, dir, 0)
				miss := b.use("B", nB)
				if c.churnB != 0 {
					b.use(fmt.Sprint("b", k), c.churnB)
				}
				wrote := b.end()
				if k != 0 {
					missB += miss
					if wrote {
						writesB++
					}
				}
				if bound := nA + nB + tplMaxAge*(churn+c.churnB); b.d.records > bound {
					t.Fatalf("round %d: %d records, bound %d", k, b.d.records, bound)
				}
			}
			if missB != c.missB || writesB < c.writesB-c.tolerB || writesB > c.writesB+c.tolerB {
				t.Fatalf("guest B: %d misses (want %d), %d rewrites (want %d)", missB, c.missB, writesB, c.writesB)
			}
		})
	}
}

// A run that writes more than once ages a record once, and the write at exit
// is not skipped after a checkpoint: what was hit only after it is kept.
func TestTplFileAgeCheckpoint(t *testing.T) {
	dir := ageDir(t)
	a := ageOpen(t, dir, 0)
	a.use("early", 100)
	a.use("late", 100)
	a.use("idle", 100)
	a.mustEnd(true)
	for k := 1; k <= tplMaxAge+2; k++ {
		a = ageOpen(t, dir, 0)
		if !a.has("late", 100) {
			t.Fatalf("run %d: records hit in every run are gone", k)
		}
		if got, want := a.has("idle", 100), k <= tplMaxAge; got != want {
			t.Fatalf("run %d: idle records present %v, want %v", k, got, want)
		}
		now := a.d.lastWrite
		a.use("early", 100)
		for j := range 3 {
			a.use(fmt.Sprintf("new%d.%d", k, j), tplCheckpointMin)
			now = now.Add(tplCheckpointEvery)
			if wrote, err := a.d.save(a.st, now, true); err != nil || !wrote {
				t.Fatalf("run %d: checkpoint %d: %v, %v", k, j, wrote, err)
			}
		}
		if n := a.use("late", 100); n != 0 { // from the mapping, whatever the checkpoints wrote
			t.Fatalf("run %d: %d misses", k, n)
		}
		a.mustEnd(true) // nothing new since the last checkpoint
	}
	// without a mapped file a checkpoint has everything
	b := ageOpen(t, ageDir(t), 0)
	b.use("x", tplCheckpointMin)
	if wrote, err := b.d.save(b.st, b.d.lastWrite.Add(tplCheckpointEvery), true); err != nil || !wrote {
		t.Fatalf("checkpoint: %v, %v", wrote, err)
	}
	b.mustEnd(false)
}

// A run with little new rewrites for its hits only when a hundredth of the
// file is both hit and at the last age.
func TestTplFileEndangered(t *testing.T) {
	for _, c := range []struct {
		hit  int
		want bool
	}{{0, false}, {10, false}, {11, true}, {40, true}} {
		dir := ageDir(t)
		a := ageOpen(t, dir, 0)
		a.use("main", 1000)
		a.use("small", 40)
		a.mustEnd(true)
		for k := range tplMaxAge - 1 {
			a = ageOpen(t, dir, 0)
			a.use("main", 1000)
			a.use(fmt.Sprint("n", k), 20)
			a.mustEnd(true)
		}
		a = ageOpen(t, dir, 0)
		if a.d.records != 1100 { // 1000 + 40 at the last age + 3 * 20
			t.Fatalf("%d records", a.d.records)
		}
		a.use("main", 1000)
		a.use("small", c.hit)
		a.use("few", 5)
		// 11 is a hundredth of 1100
		if got := a.end(); got != c.want {
			t.Fatalf("%d endangered records hit: rewrote %v", c.hit, got)
		}
	}
}

// Over the cap the records not hit for longest go first.
func TestTplFileCapOldestFirst(t *testing.T) {
	dir := ageDir(t)
	for k := range tplMaxAge {
		a := ageOpen(t, dir, 0)
		a.use("used", 100)
		a.use(fmt.Sprint("gen", k), 100)
		a.mustEnd(true)
	}
	a := ageOpen(t, dir, 0)
	a.use("used", 100)
	a.use("gen9", 100)
	// room for the 200 of this run and one and a half generations
	a.d.maxBytes = a.d.bytes * 7 / 10 // of 500 records
	a.mustEnd(true)
	b := ageOpen(t, dir, 0)
	if !b.has("used", 100) || !b.has("gen9", 100) || !b.has("gen3", 100) || b.has("gen0", 100) || b.has("gen1", 100) {
		t.Fatalf("%d records: not the youngest", b.d.records)
	}
}

// A file of the previous format is never opened (another version is another
// identity, so another name); under the same name it is a clean miss: dropped
// and replaced. Ages out of range are refused.
func TestTplFileOldFormat(t *testing.T) {
	quietWarnings(t)
	patch := func(name string, f func(img []byte, indexOff uint64)) {
		dir := ageDir(t)
		a := ageOpen(t, dir, 0)
		a.use("x", 100)
		a.mustEnd(true)
		img, err := os.ReadFile(a.d.path)
		if err != nil {
			t.Fatal(err)
		}
		le := binary.LittleEndian
		f(img, le.Uint64(img[56:]))
		tplFixSums(img, 0)
		if err := os.WriteFile(a.d.path, img, 0o600); err != nil {
			t.Fatal(err)
		}
		st, d, err := tplTestOpen(t, dir, tplTestID(40), 0)
		if err != nil || d.f.Load() != nil || d.failures.Load() != 1 || d.records != 0 {
			t.Fatalf("%s: %v, loaded %v", name, err, d.f.Load() != nil)
		}
		if _, err := os.Lstat(d.path); !os.IsNotExist(err) {
			t.Fatalf("%s: still there (%v)", name, err)
		}
		b := &ageRun{t: t, st: st, d: d}
		if n := b.use("x", 100); n != 100 {
			t.Fatalf("%s: %d misses", name, n)
		}
		b.mustEnd(true)
		if c := ageOpen(t, dir, 0); c.use("x", 100) != 0 {
			t.Fatalf("%s: the new file lacks templates", name)
		}
	}
	patch("version 1", func(img []byte, _ uint64) { binary.LittleEndian.PutUint32(img[8:], 1) })
	patch("version 2", func(img []byte, _ uint64) { binary.LittleEndian.PutUint32(img[8:], 2) }) // the same layout, older template code
	patch("version 3", func(img []byte, _ uint64) { binary.LittleEndian.PutUint32(img[8:], 3) }) // the same layout, the paged probe inside the templates
	patch("age", func(img []byte, at uint64) { binary.LittleEndian.PutUint32(img[at+5*tplIdxSize+16:], tplMaxAge) })
	patch("reserved", func(img []byte, at uint64) { img[at+5*tplIdxSize+20] = 1 })
	if tplFileVersion != 4 {
		t.Fatal("a changed format needs a new version and a new test here")
	}
}
