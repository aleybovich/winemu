package win

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type watchTest struct {
	*testEmu
	dir    string
	fh     uint64
	buf    uint64
	n, ov  uint64
	event  uint64
	filter uint64
	sub    uint64
}

func newWatchTest(t *testing.T, filter uint64, sub uint64) *watchTest {
	h := newTestEmu(t)
	dir := filepath.Join(h.dir, "watched")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "old.txt"), []byte("1"), 0o644)
	w := &watchTest{testEmu: h, dir: dir, buf: h.alloc(8192), n: h.alloc(4), ov: h.alloc(32), filter: filter, sub: sub}
	w.event = h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	w.h64()
	w.fh = h.createFileT(h.E.fs.toWin(dir), 1, fileShareAll, 3, fileFlagBackup|fileFlagOverlapped)
	if w.fh == invalidHandle {
		t.Fatalf("open directory: %d", h.lastError())
	}
	return w
}

func (w *watchTest) h64() { w.w64(w.ov+24, w.event) }

func (w *watchTest) start() {
	w.t.Helper()
	w.call(dK32, "ResetEvent", w.event)
	if w.call(dK32, "ReadDirectoryChangesW", w.fh, w.buf, 8192, w.sub, w.filter, w.n, w.ov, 0) != 1 {
		w.t.Fatalf("ReadDirectoryChangesW: %d", w.lastError())
	}
}

// records decodes n bytes of notifications.
func (w *watchTest) records(n uint32) (out []string) {
	if n == 0 {
		return nil
	}
	for a := w.buf; ; a += uint64(w.r32(a)) {
		out = append(out, fmt.Sprintf("%d %s", w.r32(a+4), w.readWStrN(a+12, int(w.r32(a+8)/2))))
		if w.r32(a) == 0 {
			return
		}
	}
}

// collect gathers notifications until all of want were seen, restarting the
// call each time.
func (w *watchTest) collect(want ...string) []string {
	w.t.Helper()
	missing := map[string]bool{}
	for _, s := range want {
		missing[s] = true
	}
	var got []string
	deadline := time.Now().Add(8 * time.Second)
	for len(missing) > 0 {
		if time.Now().After(deadline) {
			w.t.Fatalf("got %q, missing %v", got, missing)
		}
		if w.call(dK32, "WaitForSingleObject", w.event, 2000) != 0 {
			continue
		}
		if w.call(dK32, "GetOverlappedResult", w.fh, w.ov, w.n, 0) != 1 {
			w.t.Fatalf("result: %d", w.lastError())
		}
		for _, r := range w.records(w.r32(w.n)) {
			got = append(got, r)
			delete(missing, r)
		}
		w.start()
	}
	return got
}

func TestReadDirectoryChanges(t *testing.T) {
	w := newWatchTest(t, notifyFileName|notifyDirName|notifyLastWrite|notifySize|notifyAttributes, 1)
	w.start()
	p := func(n string) string { return filepath.Join(w.dir, n) }
	os.WriteFile(p("new.txt"), []byte("x"), 0o644)
	w.collect("1 new.txt")
	time.Sleep(20 * time.Millisecond)
	f, _ := os.OpenFile(p("old.txt"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("more")
	f.Close()
	w.collect("3 old.txt")
	os.Rename(p("new.txt"), p("renamed.txt"))
	got := w.collect("4 new.txt", "5 renamed.txt")
	for i, r := range got {
		if r == "4 new.txt" && (i+1 == len(got) || got[i+1] != "5 renamed.txt") {
			t.Fatalf("rename pair: %q", got)
		}
	}
	os.WriteFile(p("sub/inner.txt"), nil, 0o644)
	w.collect(`1 sub\inner.txt`)
	os.MkdirAll(p("fresh/deep"), 0o755)
	os.WriteFile(p("fresh/deep/f.txt"), []byte("y"), 0o644)
	w.collect("1 fresh", `1 fresh\deep`, `1 fresh\deep\f.txt`)
	time.Sleep(20 * time.Millisecond)
	os.WriteFile(p("fresh/deep/f.txt"), []byte("yy"), 0o644)
	w.collect(`3 fresh\deep\f.txt`)
	os.Chmod(p("old.txt"), 0o444)
	w.collect("3 old.txt")
	os.RemoveAll(p("fresh"))
	w.collect(`2 fresh\deep\f.txt`, `2 fresh\deep`, "2 fresh")
	// changes between two calls are kept
	w.call(dK32, "CancelIoEx", w.fh, w.ov)
	os.Remove(p("renamed.txt"))
	time.Sleep(100 * time.Millisecond)
	w.start()
	w.collect("2 renamed.txt")
}

func TestReadDirectoryChangesFilter(t *testing.T) {
	w := newWatchTest(t, notifyDirName, 0)
	w.start()
	p := func(n string) string { return filepath.Join(w.dir, n) }
	os.WriteFile(p("file.txt"), nil, 0o644)
	os.Mkdir(p("sub/below"), 0o755)
	time.Sleep(50 * time.Millisecond)
	os.Mkdir(p("d"), 0o755)
	if got := w.collect("1 d"); len(got) != 1 {
		t.Fatalf("got %q, want only the directory", got)
	}
	h := w.testEmu
	// arguments
	if h.call(dK32, "ReadDirectoryChangesW", w.fh, w.buf, 8192, 0, 0, w.n, w.ov, 0) != 0 || h.lastError() != errInvalidParameter {
		t.Fatalf("no filter: %d", h.lastError())
	}
	if h.call(dK32, "ReadDirectoryChangesW", 0x7777, w.buf, 8192, 0, 1, w.n, w.ov, 0) != 0 || h.lastError() != errInvalidHandle {
		t.Fatalf("bad handle: %d", h.lastError())
	}
	f := h.createFileT(h.E.fs.toWin(p("file.txt")), genericRead, 7, 3, fileFlagOverlapped)
	if h.call(dK32, "ReadDirectoryChangesW", f, w.buf, 8192, 0, 1, w.n, w.ov, 0) != 0 || h.lastError() != errInvalidParameter {
		t.Fatalf("a file: %d", h.lastError())
	}
	// cancellation and close end a pending call
	if h.call(dK32, "CancelIo", w.fh) != 1 || h.call(dK32, "GetOverlappedResult", w.fh, w.ov, w.n, 1) != 0 || h.lastError() != errOperationAborted {
		t.Fatalf("cancel: %d", h.lastError())
	}
	w.start()
	dw := h.E.fileObj(w.fh).watch
	h.closeT(w.fh)
	select {
	case <-dw.quit:
	default:
		t.Fatal("closing the handle did not end the watch")
	}
	if r := h.call(dK32, "WaitForSingleObject", w.event, 2000); r != 0 || uint32(h.r64(w.ov)) != statusNotifyCleanup {
		t.Fatalf("close: wait %d, status %#x", r, h.r64(w.ov))
	}
}

func TestReadDirectoryChangesOverflow(t *testing.T) {
	w := newWatchTest(t, notifyFileName, 0)
	h := w.testEmu
	// the first call sets the buffer size: 64 bytes
	if h.call(dK32, "ReadDirectoryChangesW", w.fh, w.buf, 64, 0, 1, w.n, w.ov, 0) != 1 {
		t.Fatal(h.lastError())
	}
	h.call(dK32, "CancelIo", w.fh)
	for i := range 20 {
		os.WriteFile(filepath.Join(w.dir, fmt.Sprintf("a-rather-long-name-%d", i)), nil, 0o644)
	}
	time.Sleep(150 * time.Millisecond)
	w.start()
	if h.call(dK32, "GetOverlappedResult", w.fh, w.ov, w.n, 1) != 1 || h.r32(w.n) != 0 || uint32(h.r64(w.ov)) != statusNotifyEnumDir {
		t.Fatalf("overflow: n %d status %#x error %d", h.r32(w.n), h.r64(w.ov), h.lastError())
	}
	// later changes are reported again
	w.start()
	os.WriteFile(filepath.Join(w.dir, "z"), nil, 0o644)
	w.collect("1 z")
}

func TestReadDirectoryChangesCompletion(t *testing.T) {
	// a completion port
	w := newWatchTest(t, notifyFileName, 0)
	h := w.testEmu
	port := h.call(dK32, "CreateIoCompletionPort", w.fh, 0, 55, 0)
	w.start()
	os.WriteFile(filepath.Join(w.dir, "one"), nil, 0o644)
	key, pov := h.alloc(8), h.alloc(8)
	if h.call(dK32, "GetQueuedCompletionStatus", port, w.n, key, pov, 5000) != 1 || h.r64(key) != 55 || h.r64(pov) != w.ov ||
		strings.Join(w.records(h.r32(w.n)), ",") != "1 one" {
		t.Fatalf("packet: n %d key %d, error %d", h.r32(w.n), h.r64(key), h.lastError())
	}
	// a completion routine
	w = newWatchTest(t, notifyFileName, 0)
	h = w.testEmu
	var got [3]uint64
	cr := h.E.stub("test", "dirdone", func(e *Emu) uint64 { got = [3]uint64{e.Arg(0), e.Arg(1), e.Arg(2)}; return 0 })
	if h.call(dK32, "ReadDirectoryChangesW", w.fh, w.buf, 8192, 0, 1, 0, w.ov, cr) != 1 {
		t.Fatal(h.lastError())
	}
	os.WriteFile(filepath.Join(w.dir, "two"), nil, 0o644)
	if r := h.call(dK32, "SleepEx", 5000, 1); r != waitIOCompletion || got[0] != 0 || got[2] != w.ov || strings.Join(w.records(uint32(got[1])), ",") != "1 two" {
		t.Fatalf("routine: %#x %v", r, got)
	}
	// a synchronous handle blocks only its thread
	s := h.createFileT(h.E.fs.toWin(w.dir), 1, 7, 3, fileFlagBackup)
	mk := h.E.stub("test", "maker", func(e *Emu) uint64 {
		if !e.inWait() {
			e.sleep(50)
			return 0
		}
		e.endWait()
		os.WriteFile(filepath.Join(w.dir, "three"), nil, 0o644)
		return 0
	})
	h.call(dK32, "CreateThread", 0, 0, mk, 0, 0, 0)
	if h.call(dK32, "ReadDirectoryChangesW", s, w.buf, 8192, 0, 1, w.n, 0, 0) != 1 || strings.Join(w.records(h.r32(w.n)), ",") != "1 three" {
		t.Fatalf("synchronous: %q error %d", w.records(h.r32(w.n)), h.lastError())
	}
	h.closeT(s)
}

func TestFindChangeNotification(t *testing.T) {
	h := newTestEmu(t)
	dir := filepath.Join(h.dir, "n")
	os.Mkdir(dir, 0o755)
	c := h.call(dK32, "FindFirstChangeNotificationW", h.wstr(h.E.fs.toWin(dir)), 0, notifyFileName)
	if c == invalidHandle {
		t.Fatal(h.lastError())
	}
	if r := h.call(dK32, "WaitForSingleObject", c, 30); r != waitTimeout {
		t.Fatalf("signalled early: %d", r)
	}
	os.WriteFile(filepath.Join(dir, "a"), nil, 0o644)
	if r := h.call(dK32, "WaitForSingleObject", c, 5000); r != 0 {
		t.Fatalf("not signalled: %d", r)
	}
	if h.call(dK32, "FindNextChangeNotification", c) != 1 || h.call(dK32, "WaitForSingleObject", c, 30) != waitTimeout {
		t.Fatal("still signalled")
	}
	os.Remove(filepath.Join(dir, "a"))
	if r := h.call(dK32, "WaitForSingleObject", c, 5000); r != 0 {
		t.Fatalf("not signalled again: %d", r)
	}
	if h.call(dK32, "FindCloseChangeNotification", c) != 1 || h.call(dK32, "FindNextChangeNotification", c) != 0 || h.lastError() != errInvalidHandle {
		t.Fatal("close")
	}
	if h.call(dK32, "FindFirstChangeNotificationW", h.wstr(`C:\nope`), 0, 1) != invalidHandle || h.lastError() != errFileNotFound {
		t.Fatalf("missing directory: %d", h.lastError())
	}
}
