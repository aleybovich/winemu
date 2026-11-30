package win

import (
	"bytes"
	"math/rand"
	"os"
	"strings"
	"testing"
	"unicode"

	"winemu/internal/mem"
)

// QA of descriptor reuse (fdcache.go): cases where a parked descriptor would
// answer differently from a fresh open(2), or outlive what close(2) releases.

// parkedFor counts the parked descriptors of host's current file.
func parkedFor(host string) int {
	st, err := os.Stat(host)
	n := 0
	hostFdc.mu.Lock()
	defer hostFdc.mu.Unlock()
	for _, en := range hostFdc.ents {
		if en.host == host || err == nil && os.SameFile(st, en.openSt) {
			n++
		}
	}
	return n
}

// A file created read-only by an open that asked for write access: the
// creating open(2) is not permission-checked, a later one is.
func TestReopenOfFileCreatedReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses permission checks")
	}
	h := newTestEmu(t)
	path := tempFilePath(t, h, "created-ro.txt")
	for _, disp := range []uint64{dispOpenAlways, 1 /*CREATE_NEW*/} {
		fh := openPath(h, path, accRW, disp, attrReadonly)
		if fh == invalidHandle {
			t.Fatalf("create (disp %d): err %d", disp, h.lastError())
		}
		writeStr(t, h, fh, "x")
		closeH(t, h, fh)
		for _, d2 := range []uint64{dispOpenExist, dispOpenAlways} {
			if fh = openPath(h, path, accRW, d2, 0x80); fh != invalidHandle || h.lastError() != errAccessDenied {
				t.Fatalf("disp %d then %d: read-only file opened for writing: h %#x err %d", disp, d2, fh, h.lastError())
			}
		}
		fh = openPath(h, path, genericRead, dispOpenExist, 0x80)
		if got := readAll(t, h, fh, 8); got != "x" {
			t.Fatalf("read %q", got)
		}
		closeH(t, h, fh)
		host := h.E.fs.toHost(path)
		os.Chmod(host, 0o644)
		if err := os.Remove(host); err != nil {
			t.Fatal(err)
		}
	}
}

// Deleting or replacing a file releases its parked descriptors (close(2)
// would have released the inode), whichever process parked them.
func TestParkedDescriptorDroppedOnDeleteAndReplace(t *testing.T) {
	h := newTestEmu(t)
	h2 := newTestEmu(t, func(o *Options) { o.Prefix = h.E.Opt.Prefix })
	park := func(name string) (string, string) {
		t.Helper()
		fh, host := openTestFile(t, h, name, []byte("data"), accRW)
		closeH(t, h, fh)
		if parkedFor(host) != 1 {
			t.Fatalf("%s: parked = %d, want 1", name, parkedFor(host))
		}
		return h.E.fs.toWin(host), host
	}
	gone := func(what string, f *os.File) {
		t.Helper()
		if _, err := f.Stat(); err == nil {
			t.Fatalf("%s: parked descriptor still open", what)
		}
	}
	parkedFile := func(host string) *os.File {
		hostFdc.mu.Lock()
		defer hostFdc.mu.Unlock()
		for _, en := range hostFdc.ents {
			if en.host == host {
				return en.f
			}
		}
		t.Fatalf("no parked descriptor for %s", host)
		return nil
	}

	path, host := park("del1.txt")
	f := parkedFile(host)
	if h2.call(dK32, "DeleteFileW", h2.wstr(path)) != 1 { // another process deletes
		t.Fatalf("DeleteFileW: err %d", h2.lastError())
	}
	gone("DeleteFile", f)

	path, host = park("del2.txt")
	f = parkedFile(host)
	if h.call(dUcrt, "_unlink", h.astr(path)) != 0 {
		t.Fatalf("_unlink failed")
	}
	gone("_unlink", f)

	// MoveFileEx(REPLACE_EXISTING) over a parked destination
	path, host = park("dst.txt")
	f = parkedFile(host)
	src := tempFilePath(t, h, "src.txt")
	if err := os.WriteFile(h.E.fs.toHost(src), []byte("moved"), 0o644); err != nil {
		t.Fatal(err)
	}
	if h.call(dK32, "MoveFileExW", h.wstr(src), h.wstr(path), 1) != 1 {
		t.Fatalf("MoveFileExW: err %d", h.lastError())
	}
	gone("MoveFileEx", f)
	fh := openPath(h, path, accRW, dispOpenExist, 0x80)
	if got := readAll(t, h, fh, 16); got != "moved" {
		t.Fatalf("after move: %q", got)
	}
	closeH(t, h, fh)

	// delete-on-close through a second handle
	path, host = park("del3.txt")
	f = parkedFile(host)
	fh = openPath(h, path, genericRead, dispOpenExist, 0x04000080)
	closeH(t, h, fh)
	gone("delete-on-close", f)
	if fh = openPath(h, path, accRW, dispOpenExist, 0x80); fh != invalidHandle || h.lastError() != errFileNotFound {
		t.Fatalf("deleted file opened: h %#x err %d", fh, h.lastError())
	}

	// written by another program while parked (inode change time moved): not reused
	path, host = park("touched.txt")
	f = parkedFile(host)
	if err := os.WriteFile(host, []byte("DATA2"), 0o644); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	gone("host write", f)
	if got := readAll(t, h, fh, 16); got != "DATA2" {
		t.Fatalf("after host write: %q", got)
	}
	closeH(t, h, fh)

	// replaced behind the emulator's back: the stale descriptor goes at the next open
	path, host = park("stale.txt")
	f = parkedFile(host)
	if err := os.WriteFile(host+".n", []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(host+".n", host); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	gone("host replace", f)
	if got := readAll(t, h, fh, 16); got != "new" {
		t.Fatalf("after replace: %q", got)
	}
	closeH(t, h, fh)
}

// Delete-on-close set on an ordinary handle after the open: the last close
// removes the file and parks nothing.
func TestDispositionDeleteNotParked(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "disp.txt", []byte("data"), accRW)
	closeH(t, h, fh)
	path := h.E.fs.toWin(host)
	fh = openPath(h, path, accRW|accessDelete, dispOpenExist, 0x80) // reuses the parked descriptor
	info := h.alloc(8)
	h.write(info, []byte{1})
	if h.call(dK32, "SetFileInformationByHandle", fh, 4 /*FileDispositionInfo*/, info, 1) != 1 {
		t.Fatalf("SetFileInformationByHandle: err %d", h.lastError())
	}
	closeH(t, h, fh)
	if _, err := os.Stat(host); !os.IsNotExist(err) {
		t.Fatalf("file still exists after delete-on-close: %v", err)
	}
	hostFdc.mu.Lock()
	defer hostFdc.mu.Unlock()
	for _, en := range hostFdc.ents {
		if en.host == host {
			t.Fatalf("descriptor of the deleted file parked")
		}
	}
}

// The bound is on the host process: many processes closing many distinct
// files never park more than fdCacheMax descriptors between them.
func TestFdCacheBoundAcrossProcesses(t *testing.T) {
	if fdCacheMax <= 0 {
		t.Skip("descriptor reuse disabled by the descriptor limit")
	}
	type opened struct {
		h    *testEmu
		path string
	}
	var all []opened
	for p := range 4 {
		h := newTestEmu(t)
		for i := range fdCacheMax/2 + 5 {
			name := "p" + string(rune('0'+p)) + "_" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".txt"
			fh, host := openTestFile(t, h, name, []byte(name), accRW)
			closeH(t, h, fh)
			all = append(all, opened{h, h.E.fs.toWin(host)})
		}
		n := parked(h)
		if n > fdCacheMax {
			t.Fatalf("after process %d: %d descriptors parked, bound %d", p, n, fdCacheMax)
		}
	}
	for _, o := range all { // every file still reopens with its own content at offset 0
		fh := openPath(o.h, o.path, accRW, dispOpenExist, 0x80)
		if fh == invalidHandle {
			t.Fatalf("reopen %s: err %d", o.path, o.h.lastError())
		}
		if got := readAll(t, o.h, fh, 64); !strings.HasSuffix(o.path, got) || got == "" {
			t.Fatalf("reopen %s: read %q", o.path, got)
		}
		closeH(t, o.h, fh)
	}
}

// Append-only handles, a hard link, and a handle of another process: each
// reopen behaves as a fresh open.
func TestReopenAppendHardLinkAndOtherProcess(t *testing.T) {
	h := newTestEmu(t)
	h2 := newTestEmu(t, func(o *Options) { o.Prefix = h.E.Opt.Prefix })
	fh, host := openTestFile(t, h, "app.txt", []byte("12345"), accRW)
	closeH(t, h, fh)
	path := h.E.fs.toWin(host)
	for _, s := range []string{"ab", "cd"} { // FILE_APPEND_DATA only
		fh = openPath(h, path, fileAppendData, dispOpenExist, 0x80)
		if fh == invalidHandle {
			t.Fatalf("append open: err %d", h.lastError())
		}
		writeStr(t, h, fh, s)
		closeH(t, h, fh)
	}
	if b, _ := os.ReadFile(host); string(b) != "12345abcd" {
		t.Fatalf("after appends: %q", b)
	}
	// a hard link is another path: position 0, same content
	if err := os.Link(host, host+".lnk"); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path+".lnk", accRW, dispOpenExist, 0x80)
	if p := filePos(t, h, fh); p != 0 {
		t.Fatalf("hard link position %d", p)
	}
	if got := readAll(t, h, fh, 3); got != "123" {
		t.Fatalf("hard link read %q", got)
	}
	// another process opens the path while this handle is mid-file, then both close and reopen
	f2 := openPath(h2, path+".lnk", accRW, dispOpenExist, 0x80)
	if got := readAll(t, h2, f2, 64); got != "12345abcd" {
		t.Fatalf("other process read %q", got)
	}
	writeStr(t, h2, f2, "Z")
	closeH(t, h2, f2)
	closeH(t, h, fh)
	for _, e := range []*testEmu{h, h2, h} {
		fh = openPath(e, path+".lnk", accRW, dispOpenExist, 0x80)
		if p := filePos(t, e, fh); p != 0 {
			t.Fatalf("position after reopen %d", p)
		}
		if got := readAll(t, e, fh, 64); got != "12345abcdZ" {
			t.Fatalf("reopen read %q", got)
		}
		closeH(t, e, fh)
	}
	// read-only attribute set while parked: a write open is refused
	if os.Geteuid() != 0 {
		if h.call(dK32, "SetFileAttributesW", h.wstr(path), attrReadonly) != 1 {
			t.Fatalf("SetFileAttributesW: err %d", h.lastError())
		}
		if fh = openPath(h, path, accRW, dispOpenExist, 0x80); fh != invalidHandle || h.lastError() != errAccessDenied {
			t.Fatalf("read-only file opened for writing: h %#x err %d", fh, h.lastError())
		}
		os.Chmod(host, 0o644)
	}
}

// strcmp/strncmp against the previous implementation (copy both strings
// out, bytes.Compare) on random strings at random chunk offsets.
func TestStrcmpMatchesCopyingCompare(t *testing.T) {
	h := newTestEmu(t)
	r, err := h.E.Mem.Alloc(4*mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "strcmp qa")
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(7))
	alpha := []byte{1, 'a', 'b', 0x7f, 0x80, 0xff}
	lens := []int{0, 1, 2, 255, 256, 257, 511, 512, 513, 700}
	for i := range 3000 {
		la, lb := lens[rng.Intn(len(lens))], lens[rng.Intn(len(lens))]
		sa, sb := make([]byte, la+1), make([]byte, lb+1)
		common := byte('q')
		for j := range la {
			sa[j] = common
		}
		for j := range lb {
			sb[j] = common
		}
		if la > 0 && rng.Intn(2) == 0 { // one differing byte after an equal prefix
			sa[rng.Intn(la)] = alpha[rng.Intn(len(alpha))]
		}
		if lb > 0 && rng.Intn(2) == 0 {
			sb[rng.Intn(lb)] = alpha[rng.Intn(len(alpha))]
		}
		a := r.Base + mem.ChunkSize - uint64(rng.Intn(300))
		b := r.Base + 3*mem.ChunkSize - uint64(rng.Intn(300))
		if i%50 == 0 {
			b = a // the same pointer twice
			sb = sa
		}
		h.write(b, sb)
		h.write(a, sa)
		m := h.E.Mem
		if got, want := h.call(dUcrt, "strcmp", a, b), sign(bytes.Compare(m.CStrBytes(a), m.CStrBytes(b))); got != want {
			t.Fatalf("strcmp(%q, %q) = %#x, want %#x", sa, sb, got, want)
		}
		for _, n := range []uint64{0, 1, uint64(la), uint64(la) + 1, uint64(lb), uint64(max(lb, 1)) - 1, 256, 1 << 20, ^uint64(0)} {
			k := int(min(n, 1<<31))
			if got, want := h.call(dUcrt, "strncmp", a, b, n), sign(bytes.Compare(m.CStrN(a, k), m.CStrN(b, k))); got != want {
				t.Fatalf("strncmp(%q, %q, %d) = %#x, want %#x", sa, sb, n, got, want)
			}
		}
	}
}

// missingInCIDir relies on U+017F and U+212A being the only non-ASCII
// characters strings.EqualFold relates to an ASCII one.
func TestASCIIFoldOrbits(t *testing.T) {
	for c := rune(0); c < 0x80; c++ {
		for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
			if f >= 0x80 && !(f == 0x17f && c|0x20 == 's') && !(f == 0x212a && c|0x20 == 'k') {
				t.Errorf("%q folds to %q", c, f)
			}
		}
	}
}
