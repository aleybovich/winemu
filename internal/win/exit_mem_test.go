package win

import (
	"runtime"
	"testing"
	"weak"

	"winemu/internal/mem"
)

// An exited process needs only its identity and exit status: an open process
// handle in another process (and the emulator object behind it) must not
// keep the guest memory of the exited process reachable.
func TestExitedProcessFreesAddressSpace(t *testing.T) {
	h := newTestEmu(t)
	b := sibling(t, h)
	hb := procHandle(h, b)
	r, err := b.E.Mem.Alloc(1<<20, mem.PageReadWrite, mem.MemPrivate, "payload")
	if err != nil {
		t.Fatal(err)
	}
	b.E.Mem.W64(r.Base, 0x1122334455667788)
	w := weak.Make(b.E.Mem.CodeChunk(r.Base))
	buf, got := h.alloc(8), h.alloc(8)
	if h.call(dK32, "ReadProcessMemory", hb, r.Base, buf, 8, got) != 1 || h.r64(buf) != 0x1122334455667788 {
		t.Fatalf("ReadProcessMemory(live): err %d", h.lastError())
	}
	base := r.Base
	r = nil

	b.E.endProcess(7)
	runtime.GC()
	runtime.GC()
	if w.Value() != nil {
		t.Fatal("the exited process's guest memory is still reachable")
	}
	if f := b.E.Mem.Footprint(); f.Chunks != 0 || len(b.E.Mem.Regions()) != 0 || b.E.Mem.Code != nil {
		t.Fatalf("address space not released: %+v, %d regions, code %v", f, len(b.E.Mem.Regions()), b.E.Mem.Code)
	}
	// the process object lives on behind the handle
	code := h.alloc(4)
	if h.call(dK32, "GetExitCodeProcess", hb, code) != 1 || h.r32(code) != 7 {
		t.Fatalf("exit code %d", h.r32(code))
	}
	if h.call(dK32, "WaitForSingleObject", hb, 0) != 0 {
		t.Fatal("exited process not signaled")
	}
	if h.call(dK32, "ReadProcessMemory", hb, base, buf, 8, got) != 0 || h.lastError() != errPartialCopy {
		t.Fatalf("ReadProcessMemory(exited): err %d", h.lastError())
	}
	runtime.KeepAlive(b)
}
