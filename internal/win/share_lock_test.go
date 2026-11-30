package win

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// createFileT is CreateFileW; it returns invalidHandle on failure.
func (h *testEmu) createFileT(path string, access, share, disp, flags uint64) uint64 {
	h.t.Helper()
	return h.call(dK32, "CreateFileW", h.wstr(path), access, share, 0, disp, flags, 0)
}

func (h *testEmu) closeT(fh uint64) {
	h.t.Helper()
	if h.call(dK32, "CloseHandle", fh) != 1 {
		h.t.Fatalf("CloseHandle: %d", h.lastError())
	}
}

// Every combination of access and share mode of two opens.
func TestShareModes(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "s.txt")
	if err := os.WriteFile(host, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := h.E.fs.toWin(host)
	accesses := []uint64{genericRead, genericWrite, accessDelete, genericRead | genericWrite, genericAll, 0x80 /* FILE_READ_ATTRIBUTES */}
	need := func(a uint64) (share uint64) { // what the other open must share
		if a&(genericRead|genericAll) != 0 {
			share |= fileShareRead
		}
		if a&(genericWrite|genericAll) != 0 {
			share |= fileShareWrite
		}
		if a&(accessDelete|genericAll) != 0 {
			share |= fileShareDelete
		}
		return
	}
	for _, a1 := range accesses {
		for s1 := uint64(0); s1 <= fileShareAll; s1++ {
			f1 := h.createFileT(p, a1, s1, 3, 0)
			if f1 == invalidHandle {
				t.Fatalf("first open %#x: %d", a1, h.lastError())
			}
			for _, a2 := range accesses {
				for s2 := uint64(0); s2 <= fileShareAll; s2++ {
					ok := need(a1) == 0 || need(a2) == 0 || need(a2)&^s1 == 0 && need(a1)&^s2 == 0
					f2 := h.createFileT(p, a2, s2, 3, 0)
					if (f2 != invalidHandle) != ok || !ok && h.lastError() != errSharing {
						t.Fatalf("open %#x share %d over %#x share %d = %#x (error %d), want ok %v", a2, s2, a1, s1, f2, h.lastError(), ok)
					}
					if f2 != invalidHandle {
						h.closeT(f2)
					}
				}
			}
			h.closeT(f1)
		}
	}
	if n := len(h.E.k.files.m); n != 0 {
		t.Fatalf("%d files still registered", n)
	}
}

func TestShareEffects(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "s.txt")
	os.WriteFile(host, []byte("content"), 0o644)
	p := h.E.fs.toWin(host)
	f := h.createFileT(p, genericRead, fileShareRead, 3, 0)
	// a refused CREATE_ALWAYS does not truncate
	if h.createFileT(p, genericWrite, fileShareAll, 2, 0) != invalidHandle || h.lastError() != errSharing {
		t.Fatal("truncating open")
	}
	if b, _ := os.ReadFile(host); string(b) != "content" {
		t.Fatalf("truncated: %q", b)
	}
	if h.call(dK32, "DeleteFileW", h.wstr(p)) != 0 || h.lastError() != errSharing {
		t.Fatalf("DeleteFile: %d", h.lastError())
	}
	if h.call(dK32, "MoveFileExW", h.wstr(p), h.wstr(p+"2"), 1) != 0 || h.lastError() != errSharing {
		t.Fatalf("MoveFile: %d", h.lastError())
	}
	os.WriteFile(host+"3", nil, 0o644)
	if h.call(dK32, "CopyFileW", h.wstr(p+"3"), h.wstr(p), 0) != 0 || h.lastError() != errSharing {
		t.Fatalf("CopyFile over a file that is not shared for writing: %d", h.lastError())
	}
	if h.call(dK32, "CopyFileW", h.wstr(p), h.wstr(p+"4"), 0) != 1 {
		t.Fatalf("CopyFile of a file shared for reading: %d", h.lastError())
	}
	if h.call(dK32, "MoveFileExW", h.wstr(p+"3"), h.wstr(p), 1) != 0 || h.lastError() != errAccessDenied {
		t.Fatalf("MoveFile over an open file: %d", h.lastError())
	}
	// the CRT opens with read and write sharing: no deletion while open
	u := dUcrt
	fp := h.call(u, "fopen", h.astr(p+"3"), h.astr("r"))
	if fp == 0 || int32(h.call(u, "remove", h.astr(p+"3"))) != -1 {
		t.Fatal("remove of an open file")
	}
	// fopen_s does not share writing
	pp := h.alloc(8)
	if h.call(u, "fopen_s", pp, h.astr(p+"3"), h.astr("w")) == 0 {
		t.Fatal("fopen_s(w) of an open file")
	}
	h.call(u, "fclose", fp)
	if h.call(u, "fopen_s", pp, h.astr(p+"3"), h.astr("w")) != 0 || h.call(u, "fopen", h.astr(p+"3"), h.astr("r")) != 0 {
		t.Fatal("fopen_s(w) is exclusive")
	}
	h.call(u, "fclose", h.r64(pp))
	// _sopen with _SH_DENYRW
	fd := h.call(u, "_sopen", h.astr(p+"3"), 0, shDenyRW, 0)
	if int32(fd) < 0 || int32(h.call(u, "_open", h.astr(p+"3"), 0, 0)) != -1 {
		t.Fatal("_SH_DENYRW")
	}
	h.call(u, "_close", fd)
	// a mapping keeps the file, not the open
	w := h.createFileT(p+"3", genericRead|genericWrite, 0, 3, 0)
	m := h.call(dK32, "CreateFileMappingW", w, 0, 4, 0, 4096, 0)
	if m == 0 {
		t.Fatalf("mapping: %d", h.lastError())
	}
	h.closeT(w)
	if w = h.createFileT(p+"3", genericRead, 0, 3, 0); w == invalidHandle {
		t.Fatalf("open after the handle was closed: %d", h.lastError())
	}
	h.closeT(w)
	h.closeT(m)
	// delete sharing: the name goes at once
	h.closeT(f)
	f = h.createFileT(p, genericRead, fileShareAll, 3, 0)
	if h.call(dK32, "DeleteFileW", h.wstr(p)) != 1 {
		t.Fatalf("DeleteFile with FILE_SHARE_DELETE: %d", h.lastError())
	}
	// a link to the file is the same file
	os.WriteFile(host, []byte("y"), 0o644)
	os.Link(host, host+"l")
	g := h.createFileT(p, genericWrite, 0, 3, 0)
	if h.createFileT(p+"l", genericRead, fileShareAll, 3, 0) != invalidHandle || h.lastError() != errSharing {
		t.Fatal("hard link")
	}
	h.closeT(g)
	h.closeT(f)
}

func TestByteRangeLocks(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "l.bin")
	os.WriteFile(host, make([]byte, 100), 0o644)
	p := h.E.fs.toWin(host)
	open := func(flags uint64) uint64 { return h.createFileT(p, genericRead|genericWrite, fileShareAll, 3, flags) }
	a, b := open(0), open(0)
	lock := func(f, off, n, flags uint64) uint32 {
		ov := h.alloc(32)
		h.w32(ov+16, uint32(off))
		if h.call(dK32, "LockFileEx", f, flags|1, 0, n, 0, ov) == 1 {
			return 0
		}
		return h.lastError()
	}
	unlock := func(f, off, n uint64) uint32 {
		if h.call(dK32, "UnlockFile", f, off, 0, n, 0) == 1 {
			return 0
		}
		return h.lastError()
	}
	want := func(what string, got, code uint32) {
		t.Helper()
		if got != code {
			t.Fatalf("%s = %d, want %d", what, got, code)
		}
	}
	const excl = 2
	want("exclusive", lock(a, 10, 10, excl), 0)
	want("overlap", lock(b, 19, 5, excl), errLockViolation)
	want("shared over exclusive", lock(b, 15, 1, 0), errLockViolation)
	want("neighbour", lock(b, 20, 5, excl), 0)
	want("same handle, exclusive twice", lock(a, 12, 1, excl), errLockViolation)
	want("own shared over exclusive", lock(a, 10, 10, 0), 0)
	// I/O against the locks
	buf, n, ov := h.alloc(64), h.alloc(4), h.alloc(32)
	rw := func(api string, f, off, cnt uint64) uint32 {
		h.w64(ov, 0)
		h.w32(ov+16, uint32(off))
		h.w64(ov+24, 0)
		if h.call(dK32, api, f, buf, cnt, n, ov) == 1 {
			return 0
		}
		return h.lastError()
	}
	want("read by another handle", rw("ReadFile", b, 5, 10), errLockViolation)
	want("read before the lock", rw("ReadFile", b, 5, 5), 0)
	want("read by the owner", rw("ReadFile", a, 10, 10), 0)
	want("write by another handle", rw("WriteFile", b, 18, 1), errLockViolation)
	want("write by the owner", rw("WriteFile", a, 12, 2), 0) // the exclusive lock is the owner's
	want("unlock the wrong range", unlock(a, 10, 9), errNotLocked)
	want("unlock by another handle", unlock(b, 10, 10), errNotLocked)
	want("unlock exclusive", unlock(a, 10, 10), 0)
	want("read under a shared lock", rw("ReadFile", b, 12, 2), 0)
	want("write under another's shared lock", rw("WriteFile", b, 12, 2), errLockViolation)
	want("write under an own shared lock", rw("WriteFile", a, 12, 2), errLockViolation)
	want("second shared lock", lock(b, 12, 2, 0), 0)
	want("unlock shared", unlock(a, 10, 10), 0)
	want("unlock again", unlock(a, 10, 10), errNotLocked)
	// locks beyond the end of the file and at 64-bit offsets
	if h.call(dK32, "LockFile", a, 0, 0x7FFFFFFF, 1, 0) != 1 {
		t.Fatal("lock at a 64-bit offset")
	}
	if h.call(dK32, "LockFile", b, 0, 0xFFFFFFFF, 0, 2) != 0 || h.lastError() != errInvalidLockRange {
		t.Fatalf("wrapping range: %d", h.lastError())
	}
	// closing the handle releases its locks
	h.closeT(b)
	want("after close", lock(a, 20, 5, excl), 0)
	if h.call(dK32, "LockFileEx", a, 1, 0, 1, 0, 0) != 0 || h.lastError() != errInvalidParameter {
		t.Fatal("LockFileEx without OVERLAPPED")
	}
	// overlapped: pends until the range is free, or is cancelled
	o := open(fileFlagOverlapped)
	ev := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	ov2 := h.alloc(32)
	h.w32(ov2+16, 20)
	h.w64(ov2+24, ev)
	if h.call(dK32, "LockFileEx", o, excl, 0, 1, 0, ov2) != 0 || h.lastError() != errIOPending {
		t.Fatalf("overlapped LockFileEx: %d", h.lastError())
	}
	if r := h.call(dK32, "WaitForSingleObject", ev, 20); r != waitTimeout {
		t.Fatalf("granted early: %d", r)
	}
	want("unlock", unlock(a, 20, 5), 0)
	if r := h.call(dK32, "WaitForSingleObject", ev, 2000); r != 0 || h.call(dK32, "GetOverlappedResult", o, ov2, n, 0) != 1 {
		t.Fatalf("not granted: %d, %d", r, h.lastError())
	}
	want("the pending lock was granted", lock(a, 20, 1, 0), errLockViolation)
	ov3 := h.alloc(32)
	h.w32(ov3+16, 20)
	if h.call(dK32, "LockFileEx", o, excl, 0, 1, 0, ov3) != 0 || h.lastError() != errIOPending {
		t.Fatal("second pending lock")
	}
	if h.call(dK32, "CancelIoEx", o, ov3) != 1 || h.call(dK32, "GetOverlappedResult", o, ov3, n, 1) != 0 || h.lastError() != errOperationAborted {
		t.Fatalf("cancelled lock: %d", h.lastError())
	}
	// _locking
	fd := h.call(dUcrt, "_open", h.astr(p), 2, 0)
	if h.call(dUcrt, "_locking", fd, 2, 5) != 0 || int32(h.call(dUcrt, "_locking", fd, 2, 5)) != -1 || h.call(dUcrt, "_locking", fd, 0, 5) != 0 {
		t.Fatal("_locking")
	}
	// CRT reads run into locks too
	fd2 := h.call(dUcrt, "_open", h.astr(p), 2, 0)
	h.call(dUcrt, "_lseek", fd, 40, 0)
	h.call(dUcrt, "_lseek", fd2, 40, 0)
	if h.call(dUcrt, "_locking", fd, 2, 5) != 0 || int32(h.call(dUcrt, "_read", fd2, buf, 5)) != -1 || h.call(dUcrt, "_read", fd, buf, 5) != 5 {
		t.Fatal("_read of a locked range")
	}
}

// A blocking LockFileEx waits for another thread's lock on its own handle.
func TestLockFileBlocks(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "l.bin")
	os.WriteFile(host, make([]byte, 10), 0o644)
	p := h.E.fs.toWin(host)
	a := h.createFileT(p, genericRead|genericWrite, fileShareAll, 3, 0)
	b := h.createFileT(p, genericRead|genericWrite, fileShareAll, 3, 0)
	if h.call(dK32, "LockFile", a, 0, 0, 10, 0) != 1 {
		t.Fatal("lock")
	}
	unlocker := h.E.stub("test", "unlocker", func(e *Emu) uint64 {
		if !e.inWait() {
			e.sleep(50)
			return 0
		}
		e.endWait()
		e.unlockFile(e.Arg(0), 0, 10)
		return 0
	})
	if h.call(dK32, "CreateThread", 0, 0, unlocker, a, 0, 0) == 0 {
		t.Fatal("thread")
	}
	start := time.Now()
	ov := h.alloc(32)
	if h.call(dK32, "LockFileEx", b, 2, 0, 10, 0, ov) != 1 || time.Since(start) < 40*time.Millisecond {
		t.Fatalf("LockFileEx: %d after %v", h.lastError(), time.Since(start))
	}
}
