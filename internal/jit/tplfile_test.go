//go:build unix

package jit

// The persistent tier of the template store (tplfile.go) without a
// translator: the templates here are made up (well-formed records with
// random keys and code), which is all the file format knows of them. The
// tier with real translations: internal/cpu/jit_cache_test.go.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"winemu/internal/cpu"
)

func tplTestID(b byte) (id [32]byte) {
	for i := range id {
		id[i] = b + byte(i)
	}
	return id
}

// tplTestPut stores a made-up template of key number i (keys of different i
// or tag differ) and returns its key.
func tplTestPut(t testing.TB, st *tplStore, r *rand.Rand, tag string, i, codeWords int) []byte {
	t.Helper()
	key := fmt.Appendf(nil, "%s-%d-", tag, i)
	for range r.Intn(40) {
		key = append(key, byte(r.Intn(256)))
	}
	key = fmt.Appendf(key, "/%d", i) // no key is a prefix of another
	words := 4 + r.Intn(codeWords)
	code := make([]byte, 4*words)
	r.Read(code)
	tr := &translation{base: 0x10000, size: len(code)}
	tr.entry, tr.chain = tr.base+uintptr(4*r.Intn(words)), tr.base+uintptr(4*r.Intn(words))
	for w := 0; w < words; w++ {
		if r.Intn(4) != 0 {
			continue
		}
		e := exitRec{off: uint32(4 * w), op: uint16(r.Intn(1 << 16)), retired: uint16(r.Intn(1 << 16)), link: noLink, kind: cpu.OpKind(r.Intn(256)),
			bits: uint8(1+r.Intn(3)) | uint8(r.Intn(int(cpu.ExitBudget)+1))<<exitReasonShift | uint8(r.Intn(2))*exitSide | uint8(r.Intn(2))*exitInd}
		if r.Intn(2) == 0 {
			e.link = uint16(len(tr.links))
			tr.links = append(tr.links, stubLink{t: tr, target: r.Uint64(), off: e.off})
		}
		tr.exits = append(tr.exits, e)
	}
	if stored, _ := st.put(st.hash(key), key, code, tr); !stored {
		t.Fatalf("template %s %d not stored", tag, i)
	}
	return key
}

func tplTestFill(t testing.TB, st *tplStore, seed int64, tag string, n int) (keys [][]byte) {
	t.Helper()
	r := rand.New(rand.NewSource(seed))
	for i := range n {
		keys = append(keys, tplTestPut(t, st, r, tag, i, 120))
	}
	return keys
}

// tplTestOpen returns a new store with the persistent tier of dir attached;
// err: the cache is ignored (the store has no tier).
func tplTestOpen(t testing.TB, dir string, id [32]byte, maxBytes int64) (*tplStore, *tplDisk, error) {
	t.Helper()
	st := newTplStore(ReuseConfig{MaxBytes: CacheReuseBytes})
	d, err := openTplDisk(CacheConfig{Dir: dir, MaxBytes: maxBytes}, id, time.Now())
	if err != nil {
		if d != nil {
			t.Fatal("a tier and an error")
		}
		return st, nil, err
	}
	st.disk.Store(d)
	t.Cleanup(func() {
		if err := d.close(); err != nil {
			t.Error(err)
		}
	})
	return st, d, nil
}

func tplTestSave(t testing.TB, st *tplStore, d *tplDisk) {
	t.Helper()
	if wrote, err := d.save(st, time.Now(), false); err != nil || !wrote {
		t.Fatalf("save: wrote %v, %v", wrote, err)
	}
}

func tplEqual(a, b *template) bool {
	return a != nil && b != nil && bytes.Equal(a.key(), b.key()) && bytes.Equal(a.code(), b.code()) && a.entry == b.entry && a.chain == b.chain &&
		slices.Equal(a.exits, b.exits) && slices.Equal(a.targets, b.targets)
}

// tplTestDir is a cache directory with the file of n made-up templates
// written by a first store (returned with the keys).
func tplTestDir(t testing.TB, id [32]byte, n int) (dir string, first *tplStore, keys [][]byte, path string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "jit")
	st, d, err := tplTestOpen(t, dir, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	keys = tplTestFill(t, st, 1, "a", n)
	tplTestSave(t, st, d)
	return dir, st, keys, d.path
}

// quietWarnings sends the cache warnings of a test to nowhere.
func quietWarnings(t testing.TB) { t.Cleanup(CaptureWarnings(io.Discard)) }

// Round trip: everything a store wrote is found by another store that has
// only the file, with identical bytes and records; a store with new
// templates adds them to the file.
func TestTplFileRoundTrip(t *testing.T) {
	id := tplTestID(1)
	dir, first, keys, path := tplTestDir(t, id, 3000)
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("file: %v, %v", fi, err)
	}
	if di, err := os.Lstat(dir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v, %v", di, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("%d files in the directory", len(ents))
	}
	st, d, err := tplTestOpen(t, dir, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.f.Load() == nil || d.records != len(keys) || d.bytes != fi.Size() || d.failures.Load() != 0 {
		t.Fatalf("opened: %d records, %d bytes, %d failures", d.records, d.bytes, d.failures.Load())
	}
	for i, k := range keys {
		want := first.getMem(first.hash(k), k)
		got := st.get(st.hash(k), k)
		if !tplEqual(want, got) {
			t.Fatalf("template %d: %+v, want %+v", i, got, want)
		}
		if st.getMem(st.hash(k), k) != nil {
			t.Fatal("a template of the file entered the memory store")
		}
	}
	for i := range 100 {
		if k := fmt.Appendf(nil, "unknown-%d", i); st.get(st.hash(k), k) != nil {
			t.Fatal("found a template nobody stored")
		}
		if k := keys[i][:len(keys[i])-1]; st.get(st.hash(k), k) != nil { // a prefix of a key
			t.Fatal("found a template by a prefix of its key")
		}
	}
	if h, m := d.hits.Load(), d.misses.Load(); h != uint64(len(keys)) || m != 200 {
		t.Fatalf("hits %d misses %d", h, m)
	}
	// nothing new: nothing written
	if wrote, err := d.save(st, time.Now(), false); wrote || err != nil {
		t.Fatalf("save with nothing new: %v, %v", wrote, err)
	}
	// a handful of new templates: not worth rewriting 3000 records
	r0 := rand.New(rand.NewSource(77))
	for i := range len(keys)/tplRewriteDiv - 1 {
		tplTestPut(t, st, r0, "few", i, 120)
	}
	if wrote, err := d.save(st, time.Now(), false); wrote || err != nil {
		t.Fatalf("save with %d new templates for %d records: %v, %v", len(keys)/tplRewriteDiv-1, len(keys), wrote, err)
	}
	// new templates, some with keys the file has already (not through the
	// lookup path, which would have found them): the file gets the new keys once
	more := tplTestFill(t, st, 2, "b", 500)
	r := rand.New(rand.NewSource(1))
	for i := range 50 {
		tplTestPut(t, st, r, "a", i, 120) // seed 1, tag "a": the keys of the first store's first templates
	}
	tplTestSave(t, st, d)
	st3, d3, err := tplTestOpen(t, dir, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := len(keys) + len(more) + len(keys)/tplRewriteDiv - 1; d3.records != want || d3.failures.Load() != 0 {
		t.Fatalf("second file: %d records, want %d", d3.records, want)
	}
	for _, k := range append(slices.Clone(keys), more...) {
		want := first.getMem(first.hash(k), k)
		if want == nil {
			want = st.getMem(st.hash(k), k)
		}
		if !tplEqual(want, st3.get(st3.hash(k), k)) {
			t.Fatalf("second file: template %q differs", k)
		}
	}
	// the first mapping is still whole although its file was replaced
	if k := keys[7]; !tplEqual(first.getMem(first.hash(k), k), st.get(st.hash(k), k)) {
		t.Fatal("the mapping of the replaced file changed")
	}
}

// tplTestBroken opens the cache of dir, whose file was damaged, and checks
// the clean failure: no template is handed out, the tier is off, the failure
// is counted once and the file is gone. With late the damage is found by the
// lookup of key 0 only (the open succeeds).
func tplTestBroken(t *testing.T, name, dir, path string, id [32]byte, keys [][]byte, late bool) {
	t.Helper()
	st, d, err := tplTestOpen(t, dir, id, 0)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if loaded := d.f.Load() != nil; loaded != late {
		t.Fatalf("%s: loaded %v", name, loaded)
	}
	for _, k := range keys {
		if st.get(st.hash(k), k) != nil {
			t.Fatalf("%s: a template was handed out", name)
		}
	}
	if d.f.Load() != nil || d.failures.Load() != 1 || d.hits.Load() != 0 {
		t.Fatalf("%s: loaded %v, %d failures, %d hits", name, d.f.Load() != nil, d.failures.Load(), d.hits.Load())
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s: the file is still there (%v)", name, err)
	}
	// the run goes on: what it translates is written to a new, sound file
	fresh := tplTestFill(t, st, 9, "fresh", 20)
	tplTestSave(t, st, d)
	st2, d2, err := tplTestOpen(t, dir, id, 0)
	if err != nil || d2.records != len(fresh) || d2.failures.Load() != 0 {
		t.Fatalf("%s: file written after the failure: %v", name, err)
	}
	for _, k := range fresh {
		if st2.get(st2.hash(k), k) == nil {
			t.Fatalf("%s: template missing in the file written after the failure", name)
		}
	}
}

// recOffOf returns the offset and length of the record of key in the file
// image.
func recOffOf(t testing.TB, img []byte, id [32]byte, key []byte) (off, n uint64) {
	t.Helper()
	f, err := parseTplFile(img, id)
	if err != nil {
		t.Fatal(err)
	}
	h := fnv64(key)
	for i := f.search(h); i < f.nrec && f.idxHash(i) == h; i++ {
		if r, err := f.record(f.idxOff(i), true); err == nil && bytes.Equal(r.key(), key) {
			return f.idxOff(i), uint64(len(r.raw))
		}
	}
	t.Fatalf("no record of key %q", key)
	return 0, 0
}

// A flipped bit anywhere in the header, the index or a record, a truncated
// or extended file and a file of another build each end in a clean failure.
func TestTplFileCorruption(t *testing.T) {
	quietWarnings(t)
	id := tplTestID(2)
	_, _, keys, path := tplTestDir(t, id, 200)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	indexOff := le.Uint64(img[56:])
	off, n := recOffOf(t, img, id, keys[0])
	keyLen, codeLen := uint64(le.Uint32(img[off+8:])), uint64(le.Uint32(img[off+12:]))
	type damage struct {
		name string
		late bool
		f    func(b []byte) []byte
	}
	flip := func(at uint64, bit uint) func(b []byte) []byte {
		return func(b []byte) []byte { b[at] ^= 1 << bit; return b }
	}
	var cases []damage
	for _, at := range []uint64{0, 7, 8, 12, 16, 47, 48, 56, 64, 72, 76, 79} { // every header field
		cases = append(cases, damage{fmt.Sprintf("header byte %d", at), false, flip(at, uint(at%8))})
	}
	for _, at := range []uint64{indexOff, indexOff + 8, indexOff + 16, indexOff + 20, indexOff + tplIdxSize*100 + 3, uint64(len(img)) - 1} {
		cases = append(cases, damage{fmt.Sprintf("index byte %d", at-indexOff), false, flip(at, uint(at%8))})
	}
	for name, at := range map[string]uint64{"length": off, "checksum": off + 5, "key length": off + 8, "code length": off + 12, "entry": off + 16, "chain": off + 20,
		"exit count": off + 24, "target count": off + 28, "key": off + tplRecHdrSize + 2, "key end": off + tplRecHdrSize + keyLen - 1,
		"code": off + tplRecHdrSize + keyLen + codeLen/2, "exits": off + tplRecHdrSize + keyLen + codeLen + 1, "last byte": off + n - 1} {
		cases = append(cases, damage{"record " + name, true, flip(at, uint(at%8))})
	}
	for _, size := range []uint64{0, 1, 79, 80, 81, off + 3, off + n, indexOff - 1, indexOff, indexOff + tplIdxSize, uint64(len(img)) - tplIdxSize, uint64(len(img)) - 1} {
		cases = append(cases, damage{fmt.Sprintf("truncated to %d", size), false, func(b []byte) []byte { return b[:size] }})
	}
	cases = append(cases,
		damage{"extended by a byte", false, func(b []byte) []byte { return append(b, 0) }},
		damage{"extended by an index entry", false, func(b []byte) []byte { return append(b, b[len(b)-tplIdxSize:]...) }},
		damage{"zeroed", false, func(b []byte) []byte { clear(b); return b }})
	for _, c := range cases {
		dir := filepath.Join(t.TempDir(), "jit")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, tplFileName(id))
		if err := os.WriteFile(p, c.f(slices.Clone(img)), 0o600); err != nil {
			t.Fatal(err)
		}
		tplTestBroken(t, c.name, dir, p, id, keys, c.late)
	}
	// the sound image under the name of another identity (a renamed file,
	// or two builds whose identities share their first 8 bytes)
	other := id
	other[31] ^= 1
	if tplFileName(other) != tplFileName(id) {
		t.Fatal("the test needs two identities with one file name")
	}
	dir := filepath.Join(t.TempDir(), "jit")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, tplFileName(other))
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	tplTestBroken(t, "another identity", dir, p, other, keys, false)
}

// Another build has another file name: the file of the first is neither
// read nor touched.
func TestTplFileOtherIdentity(t *testing.T) {
	id := tplTestID(3)
	dir, _, keys, path := tplTestDir(t, id, 50)
	st, d, err := tplTestOpen(t, dir, tplTestID(4), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if st.get(st.hash(k), k) != nil {
			t.Fatal("a template of another build was handed out")
		}
	}
	if d.f.Load() != nil || d.failures.Load() != 0 || d.records != 0 {
		t.Fatalf("loaded %v, %d failures", d.f.Load() != nil, d.failures.Load())
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the other build's file: %v", err)
	}
}

// A file or directory that another user could have written (wrong mode, a
// symbolic link, not a regular file) makes the cache ignored: an error from
// the open, no tier, nothing read, written or deleted.
func TestTplFileTrust(t *testing.T) {
	id := tplTestID(5)
	_, _, keys, src := tplTestDir(t, id, 50)
	img, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	type setup func(t *testing.T, dir, path string)
	chmod := func(p string, m os.FileMode) {
		if err := os.Chmod(p, m); err != nil { // not WriteFile's mode: the umask would take bits away
			t.Fatal(err)
		}
	}
	plain := func(mode os.FileMode) setup {
		return func(t *testing.T, dir, path string) {
			if err := os.WriteFile(path, img, 0o600); err != nil {
				t.Fatal(err)
			}
			chmod(path, mode)
		}
	}
	cases := map[string]setup{
		"file mode 0644": plain(0o644),
		"file mode 0660": plain(0o660),
		"file mode 0400": plain(0o400),
		"file mode 0700": plain(0o700),
		"setuid file":    plain(0o600 | os.ModeSetuid),
		"symbolic link to a sound file": func(t *testing.T, dir, path string) {
			if err := os.Symlink(src, path); err != nil {
				t.Fatal(err)
			}
		},
		"dangling symbolic link": func(t *testing.T, dir, path string) {
			if err := os.Symlink(filepath.Join(dir, "nothing"), path); err != nil {
				t.Fatal(err)
			}
		},
		"directory in the file's place": func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"directory mode 0755": func(t *testing.T, dir, path string) { plain(0o600)(t, dir, path); chmod(dir, 0o755) },
		"directory mode 0750": func(t *testing.T, dir, path string) { plain(0o600)(t, dir, path); chmod(dir, 0o750) },
		"directory mode 0500": func(t *testing.T, dir, path string) {
			plain(0o600)(t, dir, path)
			chmod(dir, 0o500)
			t.Cleanup(func() { os.Chmod(dir, 0o700) }) // for TempDir's removal
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "jit")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tplFileName(id))
			prepare(t, dir, path)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			st, d, err := tplTestOpen(t, dir, id, 0)
			if err == nil || d != nil {
				t.Fatalf("the cache was opened (%v)", err)
			}
			t.Log(err)
			for _, k := range keys {
				if st.get(st.hash(k), k) != nil {
					t.Fatal("a template was handed out")
				}
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Fatalf("the file was touched: %v, %v", after, err)
			}
			if ents, _ := os.ReadDir(dir); len(ents) > 1 {
				t.Fatalf("%d files in the directory", len(ents))
			}
		})
	}
	// the directory itself a symbolic link to a sound directory
	t.Run("directory is a symbolic link", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(filepath.Dir(src), link); err != nil {
			t.Fatal(err)
		}
		if _, d, err := tplTestOpen(t, link, id, 0); err == nil || d != nil {
			t.Fatal("the cache was opened through a linked directory")
		}
	})
}

// tplTestLookupAll looks every key up in a tier holding the image img and
// fails unless every template handed out is the original's; it reports
// whether the tier survived.
func tplTestLookupAll(t *testing.T, what string, img []byte, id [32]byte, keys [][]byte, orig []*template) (alive bool) {
	t.Helper()
	f, err := parseTplFile(img, id)
	d := &tplDisk{path: filepath.Join(t.TempDir(), "none")}
	if err != nil {
		return false
	}
	d.f.Store(f)
	st := newTplStore(ReuseConfig{})
	st.disk.Store(d)
	for i, k := range keys {
		if got := st.get(st.hash(k), k); got != nil && !tplEqual(got, orig[i]) {
			t.Fatalf("%s: key %d: a template that was never stored was handed out", what, i)
		}
	}
	return d.f.Load() != nil
}

// The loader under random damage: it never panics, and it never hands out a
// template that differs from the one stored; after every key was looked up,
// any damage at all has turned the tier off.
func TestTplFileFuzzDamage(t *testing.T) {
	quietWarnings(t)
	id := tplTestID(6)
	_, first, keys, path := tplTestDir(t, id, 60)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	orig := make([]*template, len(keys))
	for i, k := range keys {
		orig[i] = first.getMem(first.hash(k), k)
	}
	if !tplTestLookupAll(t, "sound", img, id, keys, orig) {
		t.Fatal("the sound image failed")
	}
	r := rand.New(rand.NewSource(42))
	n := 6000
	if testing.Short() {
		n = 1000
	}
	for i := range n {
		b := slices.Clone(img)
		switch r.Intn(7) {
		case 0, 1: // bit flips
			for range 1 + r.Intn(4) {
				b[r.Intn(len(b))] ^= 1 << r.Intn(8)
			}
		case 2: // a run of random bytes
			at := r.Intn(len(b))
			r.Read(b[at:min(len(b), at+1+r.Intn(64))])
		case 3: // a 32-bit field set to an extreme
			at := r.Intn(len(b)-4) &^ 3
			binary.LittleEndian.PutUint32(b[at:], []uint32{0, 1, 0x7fffffff, 0x80000000, 0xffffffff, uint32(len(b)), uint32(r.Intn(len(b)))}[r.Intn(7)])
		case 4: // truncated
			b = b[:r.Intn(len(b))]
		case 5: // extended
			b = append(b, make([]byte, 1+r.Intn(64))...)
		case 6: // a piece moved
			at, to := r.Intn(len(b)-32), r.Intn(len(b)-32)
			copy(b[to:to+32], b[at:at+32])
		}
		alive := tplTestLookupAll(t, fmt.Sprintf("case %d", i), b, id, keys, orig)
		if alive != bytes.Equal(b, img) {
			t.Fatalf("case %d: tier alive %v after every lookup, image changed %v", i, alive, !bytes.Equal(b, img))
		}
	}
}

// tplFixSums recomputes the index and header checksums of img and, with rec
// (an offset; 0: none), the checksum of the record there when it lies in the
// file.
func tplFixSums(img []byte, rec uint64) {
	le := binary.LittleEndian
	if rec != 0 && rec+tplRecHdrSize <= uint64(len(img)) {
		if n := uint64(le.Uint32(img[rec:])); n >= tplRecHdrSize && rec+n <= uint64(len(img)) {
			r := img[rec : rec+n]
			le.PutUint32(r[4:], crc32.Update(crc32.Checksum(r[:4], tplCRC), tplCRC, r[8:]))
		}
	}
	if indexOff := le.Uint64(img[56:]); indexOff <= uint64(len(img)) {
		le.PutUint32(img[72:], crc32.Checksum(img[indexOff:], tplCRC))
	}
	le.PutUint32(img[76:], crc32.Checksum(img[:76], tplCRC))
}

// The loader given files whose checksums are RIGHT but whose contents are
// not what a writer produces (a writer bug, a file made by hand): it never
// panics, and every template it hands out is safe for install, exitAt and
// ExecBlock (every offset inside the code, every link index a target, the
// packed reasons in range).
func TestTplFileFuzzStructure(t *testing.T) {
	quietWarnings(t)
	id := tplTestID(7)
	_, _, keys, path := tplTestDir(t, id, 60)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	indexOff := le.Uint64(img[56:])
	r := rand.New(rand.NewSource(43))
	n := 6000
	if testing.Short() {
		n = 1000
	}
	handed, failed := 0, 0
	for i := range n {
		b := slices.Clone(img)
		rec := uint64(0)
		extreme := func() uint32 {
			return []uint32{0, 1, 3, 4, 0xffff, 0x10000, 0x7fffffff, 0xffffffff, uint32(r.Intn(1 << 12))}[r.Intn(9)]
		}
		switch r.Intn(4) {
		case 0: // a field of a record's header
			rec, _ = recOffOf(t, img, id, keys[r.Intn(len(keys))])
			le.PutUint32(b[rec+uint64(4*r.Intn(8)):], extreme())
		case 1: // bytes of a record's body (exit records, targets, code, key)
			var n uint64
			rec, n = recOffOf(t, img, id, keys[r.Intn(len(keys))])
			for range 1 + r.Intn(3) {
				b[rec+tplRecHdrSize+uint64(r.Int63n(int64(n-tplRecHdrSize)))] = byte(extreme())
			}
		case 2: // an index entry: hash, offset or age
			at := indexOff + uint64(r.Intn(len(keys)))*tplIdxSize + uint64(8*r.Intn(3))
			le.PutUint64(b[at:], []uint64{0, 80, 81, 88, indexOff - 32, indexOff - 8, indexOff, uint64(len(b)), 1 << 40, ^uint64(0), uint64(r.Intn(len(b))) &^ 7}[r.Intn(11)])
		case 3: // a header field
			le.PutUint64(b[48+8*r.Intn(3):], []uint64{0, 1, 80, 88, indexOff + tplIdxSize, uint64(len(b)), 1 << 40, ^uint64(0), uint64(r.Intn(len(b)))}[r.Intn(9)])
		}
		tplFixSums(b, rec)
		f, err := parseTplFile(b, id)
		if err != nil {
			failed++
			continue
		}
		d := &tplDisk{path: filepath.Join(t.TempDir(), "none")}
		d.f.Store(f)
		for _, k := range keys {
			tpl := d.get(k)
			if tpl == nil {
				continue
			}
			handed++
			code := tpl.code()
			if len(code) == 0 || int(tpl.entry) >= len(code) || int(tpl.chain) >= len(code) || !bytes.Equal(tpl.key(), k) {
				t.Fatalf("case %d: entry %d chain %d of %d bytes of code", i, tpl.entry, tpl.chain, len(code))
			}
			links := make([]bool, len(tpl.targets)) // as install fills translation.links
			for j := range tpl.exits {
				e := &tpl.exits[j]
				if int(e.off) >= len(code) || j > 0 && e.off <= tpl.exits[j-1].off || e.native() == ExitReasonNone || e.exit().Reason > cpu.ExitBudget {
					t.Fatalf("case %d: exit %d: %+v", i, j, *e)
				}
				if e.link != noLink {
					links[e.link] = true
				}
			}
		}
		if d.f.Load() == nil {
			failed++
		}
	}
	t.Logf("%d cases: %d rejected, %d templates handed out", n, failed, handed)
	if failed < n/4 || handed == 0 {
		t.Fatalf("the cases do not exercise the checks: %d rejected, %d handed out", failed, handed)
	}
}

// Two writers at once (two instances with the same identity) leave one
// sound file: the one of whoever renamed last, whole.
func TestTplFileConcurrentWriters(t *testing.T) {
	id := tplTestID(8)
	dir := filepath.Join(t.TempDir(), "jit")
	type inst struct {
		st   *tplStore
		d    *tplDisk
		keys [][]byte
	}
	var is [2]inst
	for i := range is {
		st, d, err := tplTestOpen(t, dir, id, 0)
		if err != nil {
			t.Fatal(err)
		}
		is[i] = inst{st: st, d: d}
	}
	for round := range 15 {
		var wg sync.WaitGroup
		for i := range is {
			in := &is[i]
			r := rand.New(rand.NewSource(int64(100*round + i)))
			for j := range 300 {
				in.keys = append(in.keys, tplTestPut(t, in.st, r, fmt.Sprintf("w%d", i), 300*round+j, 60))
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if wrote, err := in.d.save(in.st, time.Now(), false); err != nil || !wrote {
					t.Errorf("writer %d: wrote %v, %v", i, wrote, err)
				}
			}()
		}
		wg.Wait()
		ents, err := os.ReadDir(dir)
		if err != nil || len(ents) != 1 || ents[0].Name() != tplFileName(id) {
			t.Fatalf("round %d: directory holds %v (%v)", round, ents, err)
		}
		st, d, err := tplTestOpen(t, dir, id, 0)
		if err != nil || d.f.Load() == nil || d.failures.Load() != 0 {
			t.Fatalf("round %d: the file is not sound: %v", round, err)
		}
		found := [2]int{}
		for i := range is {
			for _, k := range is[i].keys {
				if tpl := st.get(st.hash(k), k); tpl != nil {
					found[i]++
					if !tplEqual(tpl, is[i].st.getMem(is[i].st.hash(k), k)) {
						t.Fatalf("round %d: a template of writer %d differs", round, i)
					}
				}
			}
		}
		// the two started without a file, so the file is one writer's memory store
		if !(found[0] == len(is[0].keys) && found[1] == 0 || found[1] == len(is[1].keys) && found[0] == 0) || d.records != found[0]+found[1] {
			t.Fatalf("round %d: %d and %d templates of the two writers found in a file of %d records", round, found[0], found[1], d.records)
		}
	}
}

// Over the cap the records not handed out in this run go first: everything
// hit and everything translated in this run is in the new file.
func TestTplFileCapKeepsHits(t *testing.T) {
	id := tplTestID(9)
	dir, _, keys, path := tplTestDir(t, id, 2000)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	maxBytes := fi.Size() / 2
	st, d, err := tplTestOpen(t, dir, id, maxBytes)
	if err != nil || d.records != len(keys) {
		t.Fatalf("open: %v", err)
	}
	r := rand.New(rand.NewSource(5))
	hit := map[int]bool{}
	for len(hit) < len(keys)/5 {
		i := r.Intn(len(keys))
		if hit[i] {
			continue
		}
		hit[i] = true
		if st.get(st.hash(keys[i]), keys[i]) == nil {
			t.Fatal("miss")
		}
	}
	fresh := tplTestFill(t, st, 6, "fresh", 100)
	tplTestSave(t, st, d)
	fi, err = os.Stat(path)
	if err != nil || fi.Size() > maxBytes || fi.Size() < maxBytes*9/10 {
		t.Fatalf("file of %d bytes under a cap of %d (%v)", fi.Size(), maxBytes, err)
	}
	st2, d2, err := tplTestOpen(t, dir, id, maxBytes)
	if err != nil || d2.failures.Load() != 0 {
		t.Fatalf("reopen: %v", err)
	}
	kept := 0
	for i, k := range keys {
		found := st2.get(st2.hash(k), k) != nil
		if hit[i] && !found {
			t.Fatalf("record %d was hit and is gone", i)
		}
		if !hit[i] && found {
			kept++
		}
	}
	for _, k := range fresh {
		if st2.get(st2.hash(k), k) == nil {
			t.Fatal("a template of this run is gone")
		}
	}
	if d2.records != len(hit)+len(fresh)+kept || kept == 0 || kept >= len(keys)-len(hit) {
		t.Fatalf("%d records: %d hit, %d new, %d others kept of %d", d2.records, len(hit), len(fresh), kept, len(keys)-len(hit))
	}
	// a cap below the hit records: still a sound file within the cap
	st3, d3, err := tplTestOpen(t, dir, id, 4096)
	if err != nil {
		t.Fatal(err)
	}
	tplTestFill(t, st3, 7, "tiny", 60)
	tplTestSave(t, st3, d3)
	if fi, err = os.Stat(path); err != nil || fi.Size() > 4096 {
		t.Fatalf("file of %d bytes under a cap of 4096 (%v)", fi.Size(), err)
	}
	if _, d4, err := tplTestOpen(t, dir, id, 0); err != nil || d4.f.Load() == nil || d4.failures.Load() != 0 {
		t.Fatalf("the tiny file is not sound: %v", err)
	}
}

// A record that fails its checksum when the file is rewritten is left out
// (and the failure handled as any other); the sound ones are kept.
func TestTplFileRewriteDropsBadRecord(t *testing.T) {
	quietWarnings(t)
	id := tplTestID(10)
	dir, _, keys, path := tplTestDir(t, id, 100)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	off, n := recOffOf(t, img, id, keys[3])
	img[off+n/2] ^= 0x10
	if err := os.WriteFile(path, img, 0o600); err != nil {
		t.Fatal(err)
	}
	st, d, err := tplTestOpen(t, dir, id, 0)
	if err != nil || d.f.Load() == nil {
		t.Fatalf("open: %v", err)
	}
	fresh := tplTestFill(t, st, 8, "fresh", 5)
	tplTestSave(t, st, d)
	if d.f.Load() != nil || d.failures.Load() != 1 {
		t.Fatalf("after the rewrite: loaded %v, %d failures", d.f.Load() != nil, d.failures.Load())
	}
	st2, d2, err := tplTestOpen(t, dir, id, 0)
	if err != nil || d2.records != len(keys)-1+len(fresh) || d2.failures.Load() != 0 {
		t.Fatalf("rewritten file: %v", err)
	}
	for i, k := range keys {
		if found := st2.get(st2.hash(k), k) != nil; found != (i != 3) {
			t.Fatalf("record %d: found %v", i, found)
		}
	}
}

// The periodic checkpoint writes only tplCheckpointEvery after the last
// write (or the open) and only with tplCheckpointMin templates stored since.
func TestTplFileCheckpoint(t *testing.T) {
	id := tplTestID(11)
	dir := filepath.Join(t.TempDir(), "jit")
	st := newTplStore(ReuseConfig{MaxBytes: CacheReuseBytes})
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) // the injected clock
	d, err := openTplDisk(CacheConfig{Dir: dir}, id, t0)
	if err != nil {
		t.Fatal(err)
	}
	st.disk.Store(d)
	r := rand.New(rand.NewSource(1))
	stored := 0
	add := func(n int) {
		for range n {
			tplTestPut(t, st, r, "c", stored, 8)
			stored++
		}
	}
	step := func(what string, at time.Duration, want bool) {
		t.Helper()
		wrote, err := d.save(st, t0.Add(at), true)
		if err != nil || wrote != want {
			t.Fatalf("%s: wrote %v (%v), want %v", what, wrote, err, want)
		}
	}
	step("nothing stored", 10*time.Minute, false)
	add(tplCheckpointMin - 1)
	step("one template short, long after the open", 10*time.Minute, false)
	add(1)
	step("enough templates, too early", tplCheckpointEvery-time.Nanosecond, false)
	step("enough templates, in time", tplCheckpointEvery, true)
	step("right after a write", tplCheckpointEvery, false)
	add(tplCheckpointMin)
	step("enough new templates, too early after the write", 2*tplCheckpointEvery-time.Nanosecond, false)
	add(3)
	step("enough new templates, in time", 2*tplCheckpointEvery, true)
	add(10)
	step("a few new templates, much later", time.Hour, false)
	if d.writes.Load() != 2 {
		t.Fatalf("%d writes", d.writes.Load())
	}
	// the write at exit takes what the checkpoints left
	if wrote, err := d.save(st, t0.Add(time.Hour), false); err != nil || !wrote {
		t.Fatalf("final write: %v, %v", wrote, err)
	}
	if _, d2, err := tplTestOpen(t, dir, id, 0); err != nil || d2.records != stored {
		t.Fatalf("final file: %d records, want %d (%v)", d2.records, stored, err)
	}
}

// At open, the files of other identities not modified for 30 days and
// writers' temporary files older than a day are deleted; nothing else is.
func TestTplFileSweep(t *testing.T) {
	id := tplTestID(12)
	dir, _, _, own := tplTestDir(t, id, 5)
	now := time.Now()
	type file struct {
		name string
		age  time.Duration
		gone bool
	}
	files := []file{
		{"0123456789abcdef.tpl", 31 * 24 * time.Hour, true},
		{"0123456789abcdee.tpl", 29 * 24 * time.Hour, false},
		{"0123456789abcdef.tpl.tmp-123-4", 25 * time.Hour, true},
		{"0123456789abcdef.tpl.tmp-123-5", time.Hour, false},
		{"0123456789abcdeg.tpl", 90 * 24 * time.Hour, false}, // not our naming
		{"0123456789abcde.tpl", 90 * 24 * time.Hour, false},
		{"0123456789abcdef.tpl.bak", 90 * 24 * time.Hour, false},
		{"notes.txt", 90 * 24 * time.Hour, false},
	}
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-f.age), now.Add(-f.age)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "fedcba9876543210.tpl"), 0o700); err != nil { // a directory with a file's name
		t.Fatal(err)
	}
	old := now.Add(-100 * 24 * time.Hour)
	if err := os.Chtimes(own, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, "fedcba9876543210.tpl"), old, old); err != nil {
		t.Fatal(err)
	}
	if _, d, err := tplTestOpen(t, dir, id, 0); err != nil || d.f.Load() == nil {
		t.Fatalf("open: %v", err)
	}
	for _, f := range files {
		if _, err := os.Lstat(filepath.Join(dir, f.name)); os.IsNotExist(err) != f.gone {
			t.Errorf("%s (age %v): gone %v, want %v", f.name, f.age, os.IsNotExist(err), f.gone)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "fedcba9876543210.tpl")); err != nil {
		t.Errorf("the directory: %v", err)
	}
	fi, err := os.Lstat(own)
	if err != nil || now.Sub(fi.ModTime()) > time.Hour {
		t.Errorf("the file in use: %v, modified %v: want it kept and touched", err, fi.ModTime())
	}
}

// The costs at the scale of the measured workload (123.6k translations per
// start; plan-jit.md): hashing the executable, writing, opening, and a
// lookup with its checksum and decoding.
func TestTplFileCosts(t *testing.T) {
	if testing.Short() {
		t.Skip("writes about 70 MiB")
	}
	const n = 123_600
	id := tplTestID(13)
	dir := filepath.Join(t.TempDir(), "jit")
	st, d, err := tplTestOpen(t, dir, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(1))
	keys := make([][]byte, n)
	for i := range keys {
		keys[i] = tplTestPut(t, st, r, "k", i, 240) // about 500 bytes of code on average
	}
	t0 := time.Now()
	tplTestSave(t, st, d)
	write := time.Since(t0)
	fi, err := os.Stat(d.path)
	if err != nil {
		t.Fatal(err)
	}
	st2, d2, err := tplTestOpen(t, dir, id, 0)
	if err != nil || d2.records != n {
		t.Fatalf("open: %v", err)
	}
	t0 = time.Now()
	for _, k := range keys {
		if st2.get(st2.hash(k), k) == nil {
			t.Fatal("miss")
		}
	}
	first := time.Since(t0)
	t0 = time.Now()
	for _, k := range keys {
		if st2.get(st2.hash(k), k) == nil {
			t.Fatal("miss")
		}
	}
	lookup := time.Since(t0)
	f := d2.f.Load()
	t0 = time.Now()
	sum := uint32(0)
	for i := range f.nrec {
		raw := f.data[f.idxOff(i):]
		raw = raw[:binary.LittleEndian.Uint32(raw)]
		sum += crc32.Update(crc32.Checksum(raw[:4], tplCRC), tplCRC, raw[8:])
	}
	crc := time.Since(t0)
	// a rewrite that copies the mapped file (every record checked) and adds a little
	tplTestFill(t, st2, 2, "new", 2000)
	t0 = time.Now()
	tplTestSave(t, st2, d2)
	rewrite := time.Since(t0)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ei, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	t0 = time.Now()
	lay := cpu.JITLayout
	if _, err := cacheIdentity(exe, ExitLayout{}, &lay); err != nil {
		t.Fatal(err)
	}
	hash := time.Since(t0)
	t.Logf("%d records, file %.1f MiB (%.0f bytes per record); write %v; open (map, header, index) %v; rewrite %v", n, float64(fi.Size())/(1<<20),
		float64(fi.Size())/n, write, d2.openTime, rewrite)
	t.Logf("lookup with checksum and decoding: %v per record first pass (page faults), %v second; checksum alone %v per record (sum %#x)",
		first/n, lookup/n, crc/n, sum)
	t.Logf("identity: SHA-256 of the %.1f MiB test executable in %v", float64(ei.Size())/(1<<20), hash)
}
