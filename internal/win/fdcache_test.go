package win

import (
	"os"
	"testing"
)

// Reopening a closed regular file (fdcache.go): every reopen must behave as
// a fresh open(2) — contents, position 0, access checks, replaced files,
// truncation, delete-on-close. The behavioural checks hold with or without
// the cache; the white-box ones check that it is actually used.

const (
	accRW          = genericRead | genericWrite
	dispOpenExist  = 3
	dispOpenAlways = 4
	dispTruncate   = 5
	dispCreateAlw  = 2
)

func openPath(h *testEmu, path string, access, disp, flags uint64) uint64 {
	return h.call(dK32, "CreateFileW", h.wstr(path), access, 7, 0, disp, flags, 0)
}

func readAll(t *testing.T, h *testEmu, fh uint64, n int) string {
	t.Helper()
	buf, got := h.alloc(n+1), h.alloc(4)
	if h.call(dK32, "ReadFile", fh, buf, uint64(n), got, 0) != 1 {
		t.Fatalf("ReadFile: err %d", h.lastError())
	}
	return string(h.read(buf, int(h.r32(got))))
}

func writeStr(t *testing.T, h *testEmu, fh uint64, s string) {
	t.Helper()
	buf, got := h.alloc(len(s)+1), h.alloc(4)
	h.write(buf, []byte(s))
	if h.call(dK32, "WriteFile", fh, buf, uint64(len(s)), got, 0) != 1 || h.r32(got) != uint32(len(s)) {
		t.Fatalf("WriteFile: err %d", h.lastError())
	}
}

func closeH(t *testing.T, h *testEmu, fh uint64) {
	t.Helper()
	if h.call(dK32, "CloseHandle", fh) != 1 {
		t.Fatalf("CloseHandle: err %d", h.lastError())
	}
}

func parked(*testEmu) int {
	hostFdc.mu.Lock()
	defer hostFdc.mu.Unlock()
	return len(hostFdc.ents)
}

func TestReopenReusesDescriptorAtOffsetZero(t *testing.T) {
	h := newTestEmu(t)
	hostFdc.drop()
	fh, host := openTestFile(t, h, "reuse.bin", []byte("hello world"), accRW)
	if got := readAll(t, h, fh, 5); got != "hello" {
		t.Fatalf("read %q", got)
	}
	writeStr(t, h, fh, "!")
	closeH(t, h, fh)
	if parked(h) != 1 {
		t.Fatalf("parked = %d, want 1", parked(h))
	}
	path := h.E.fs.toWin(host)
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	if fh == invalidHandle {
		t.Fatalf("reopen: err %d", h.lastError())
	}
	if parked(h) != 0 {
		t.Fatalf("descriptor not reused")
	}
	if p := filePos(t, h, fh); p != 0 {
		t.Fatalf("position after reopen = %d", p)
	}
	if got := readAll(t, h, fh, 64); got != "hello!world" {
		t.Fatalf("read %q", got)
	}
	// OPEN_ALWAYS on the existing file: reused, ERROR_ALREADY_EXISTS
	closeH(t, h, fh)
	fh = openPath(h, path, accRW, dispOpenAlways, 0x80)
	if fh == invalidHandle || h.lastError() != errAlreadyExists || parked(h) != 0 {
		t.Fatalf("OPEN_ALWAYS: h %#x err %d parked %d", fh, h.lastError(), parked(h))
	}
	closeH(t, h, fh)
	// different access: a new descriptor, the parked one stays
	fh = openPath(h, path, genericRead, dispOpenExist, 0x80)
	if fh == invalidHandle || parked(h) != 1 {
		t.Fatalf("read-only reopen: h %#x parked %d", fh, parked(h))
	}
	if got := readAll(t, h, fh, 64); got != "hello!world" {
		t.Fatalf("read %q", got)
	}
	closeH(t, h, fh)
}

func TestReopenSeesReplacedFile(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "replaced.txt", []byte("old"), accRW)
	closeH(t, h, fh)
	path := h.E.fs.toWin(host)
	// replaced by rename (new inode at the same path)
	if err := os.WriteFile(host+".new", []byte("new content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(host+".new", host); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	if got := readAll(t, h, fh, 64); got != "new content" {
		t.Fatalf("after rename: %q", got)
	}
	closeH(t, h, fh)
	// deleted: OPEN_EXISTING fails although a descriptor is parked
	if h.call(dK32, "DeleteFileW", h.wstr(path)) != 1 {
		t.Fatalf("DeleteFileW: err %d", h.lastError())
	}
	if fh = openPath(h, path, accRW, dispOpenExist, 0x80); fh != invalidHandle || h.lastError() != errFileNotFound {
		t.Fatalf("deleted file opened: h %#x err %d", fh, h.lastError())
	}
	// written by someone else in between: same inode, new data visible
	if err := os.WriteFile(host, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	closeH(t, h, fh)
	if err := os.WriteFile(host, []byte("xyz123"), 0o644); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	if got := readAll(t, h, fh, 64); got != "xyz123" {
		t.Fatalf("after external write: %q", got)
	}
	closeH(t, h, fh)
}

func TestReopenHonoursPermissionChange(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses permission checks")
	}
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "perm.txt", []byte("data"), accRW)
	closeH(t, h, fh)
	if err := os.Chmod(host, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(host, 0o644)
	path := h.E.fs.toWin(host)
	if fh = openPath(h, path, accRW, dispOpenExist, 0x80); fh != invalidHandle || h.lastError() != errAccessDenied {
		t.Fatalf("read-only file opened for writing: h %#x err %d", fh, h.lastError())
	}
	// chmod while open, back before the reopen: the open-time mode is what counts
	if err := os.Chmod(host, 0o644); err != nil {
		t.Fatal(err)
	}
	fh = openPath(h, path, accRW, dispOpenExist, 0x80)
	if err := os.Chmod(host, 0o444); err != nil {
		t.Fatal(err)
	}
	closeH(t, h, fh)
	if fh = openPath(h, path, accRW, dispOpenExist, 0x80); fh != invalidHandle || h.lastError() != errAccessDenied {
		t.Fatalf("chmod while open: h %#x err %d", fh, h.lastError())
	}
}

func TestReopenTruncateAndDeleteOnClose(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "trunc.txt", []byte("0123456789"), accRW)
	closeH(t, h, fh)
	path := h.E.fs.toWin(host)
	fh = openPath(h, path, accRW, dispTruncate, 0x80)
	if fh == invalidHandle {
		t.Fatalf("TRUNCATE_EXISTING: err %d", h.lastError())
	}
	if got := readAll(t, h, fh, 64); got != "" {
		t.Fatalf("after TRUNCATE_EXISTING: %q", got)
	}
	writeStr(t, h, fh, "ab")
	closeH(t, h, fh)
	fh = openPath(h, path, accRW, dispCreateAlw, 0x80)
	if fh == invalidHandle || h.lastError() != errAlreadyExists {
		t.Fatalf("CREATE_ALWAYS: h %#x err %d", fh, h.lastError())
	}
	if got := readAll(t, h, fh, 64); got != "" {
		t.Fatalf("after CREATE_ALWAYS: %q", got)
	}
	closeH(t, h, fh)
	n := parked(h)
	fh = openPath(h, path, accRW, dispOpenExist, 0x04000080) // FILE_FLAG_DELETE_ON_CLOSE
	closeH(t, h, fh)
	if _, err := os.Stat(host); !os.IsNotExist(err) {
		t.Fatalf("delete-on-close file still exists: %v", err)
	}
	if parked(h) > n {
		t.Fatalf("delete-on-close descriptor parked")
	}
}

func TestFdCacheBoundAndDrop(t *testing.T) {
	h := newTestEmu(t)
	var hs []uint64
	for i := range fdCacheMax + 3 {
		fh, _ := openTestFile(t, h, "bound"+string(rune('a'+i%26))+string(rune('a'+i/26))+".txt", []byte("x"), accRW)
		hs = append(hs, fh)
	}
	for _, fh := range hs {
		closeH(t, h, fh)
	}
	if parked(h) != fdCacheMax {
		t.Fatalf("parked = %d, want %d", parked(h), fdCacheMax)
	}
	f := hostFdc.ents[0].f
	if !hostFdc.drop() || parked(h) != 0 {
		t.Fatalf("drop left %d", parked(h))
	}
	if _, err := f.Stat(); err == nil {
		t.Fatalf("parked descriptor not closed")
	}
}
