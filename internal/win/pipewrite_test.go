package win

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
)

// Blocking writes to anonymous pipes.

const pwBig = 1 << 20

// pwPipe is a pipe of 16 bytes with a thread that writes pwBig bytes to it.
func pwPipe(h *testEmu) (r, w, th, res, n uint64) {
	h.t.Helper()
	rw := h.alloc(16)
	if h.call(dK32, "CreatePipe", rw, rw+8, 0, 16) != 1 {
		h.t.Fatal("CreatePipe")
	}
	r, w, n = h.r64(rw), h.r64(rw+8), h.alloc(8)
	buf := h.call(dK32, "VirtualAlloc", 0, pwBig, 0x3000, 4)
	h.write(buf, bytes.Repeat([]byte("0123456789abcdef"), pwBig/16))
	th, res = h.guestThread("WriteFile", w, buf, pwBig, n, 0)
	return
}

func (h *testEmu) pwWaits(th uint64, want bool) {
	h.t.Helper()
	h.call(dK32, "Sleep", 20)
	if got := h.call(dK32, "WaitForSingleObject", th, 0) == 258; got != want {
		h.t.Fatalf("the writer waits: %v, want %v", got, want)
	}
}

func (h *testEmu) pwAvail(r uint64) uint32 {
	a := h.alloc(4)
	if h.call(dK32, "PeekNamedPipe", r, 0, 0, 0, a, 0) != 1 {
		h.t.Fatalf("PeekNamedPipe: %d", h.lastError())
	}
	return h.r32(a)
}

// read reads all of n bytes.
func (h *testEmu) pwRead(r uint64, n int) []byte {
	h.t.Helper()
	buf, got := h.call(dK32, "VirtualAlloc", 0, uint64(n), 0x3000, 4), h.alloc(4)
	if h.call(dK32, "ReadFile", r, buf, uint64(n), got, 0) != 1 || h.r32(got) != uint32(n) {
		h.t.Fatalf("ReadFile of %d: %d, error %d", n, h.r32(got), h.lastError())
	}
	return h.read(buf, n)
}

// A write waits until no more of it than the size of the pipe is unread; the
// other threads run meanwhile. A later write waits for its own data.
func TestPipeWriteBlocks(t *testing.T) {
	h := newTestEmu(t)
	r, w, th, res, n := pwPipe(h)
	h.pwWaits(th, true)
	th2, res2 := h.guestThread("WriteFile", w, h.astr("the second write to the pipe"), 28, h.alloc(8), 0)
	if a := h.pwAvail(r); a != pwBig+28 {
		t.Fatalf("available %d", a)
	}
	h.pwRead(r, pwBig-17)
	h.pwWaits(th, true)
	if b := h.pwRead(r, 1); b[0] != 'f' { // 16 bytes are left
		t.Fatalf("read %q", b)
	}
	h.pwWaits(th, false)
	if h.r64(res) != 1 || h.r32(n) != pwBig {
		t.Fatalf("WriteFile = %d, %d bytes, error %d", h.r64(res), h.r32(n), h.r64(res+8))
	}
	h.pwRead(r, 16+11)
	h.pwWaits(th2, true)
	h.pwRead(r, 1)
	h.pwWaits(th2, false)
	if h.r64(res2) != 1 {
		t.Fatalf("second write: error %d", h.r64(res2+8))
	}
	if b := h.pwRead(r, 16); string(b) != " write to the pipe"[2:] {
		t.Fatalf("read %q", b)
	}
	// what fits does not wait
	if h.call(dK32, "WriteFile", w, h.astr("0123456789abcdef"), 16, n, 0) != 1 || h.r32(n) != 16 {
		t.Fatal("a write that fits")
	}
	if h.call(dK32, "WriteFile", w, h.astr(""), 0, n, 0) != 1 || h.r32(n) != 0 {
		t.Fatal("an empty write")
	}
}

// The end of the last reader, CancelSynchronousIo and CancelIoEx end the wait.
func TestPipeWriteEnds(t *testing.T) {
	h := newTestEmu(t)
	result := func(th, res, n uint64, code uint64) {
		t.Helper()
		h.pwWaits(th, false)
		if h.r64(res) != 0 || h.r64(res+8) != code || h.r32(n) != 0 {
			t.Fatalf("WriteFile = %d, %d bytes, error %d, want error %d", h.r64(res), h.r32(n), h.r64(res+8), code)
		}
	}
	r, _, th, res, n := pwPipe(h)
	h.pwRead(r, 100)
	h.pwWaits(th, true)
	h.call(dK32, "CloseHandle", r)
	result(th, res, n, errBrokenPipe)
	for _, cancel := range []string{"CancelSynchronousIo", "CancelIoEx"} {
		r, w, th, res, n := pwPipe(h)
		h.pwRead(r, 100)
		th2, res2 := h.guestThread("WriteFile", w, h.astr("the second write to the pipe"), 28, h.alloc(8), 0)
		if cancel == "CancelSynchronousIo" {
			h.call(dK32, cancel, th)
			h.pwWaits(th, false)
			h.pwWaits(th2, true)
			result(th, res, n, errOperationAborted)
			if b := h.pwRead(r, 28); string(b) != "the second write to the pipe" {
				t.Fatalf("after the cancelled write: %q", b)
			}
			h.pwWaits(th2, false)
			if h.r64(res2) != 1 {
				t.Fatal("second write")
			}
		} else {
			h.call(dK32, cancel, w, 0)
			result(th, res, n, errOperationAborted)
			h.pwWaits(th2, false)
		}
		if a := h.pwAvail(r); a != 0 {
			t.Fatalf("%s: %d bytes left", cancel, a)
		}
	}
	// PIPE_NOWAIT
	r, w, th, _, n := pwPipe(h)
	h.call(dK32, "CancelSynchronousIo", th)
	mode := h.alloc(4)
	h.w32(mode, pipeNowait)
	if h.call(dK32, "SetNamedPipeHandleState", w, mode, 0, 0) != 1 || h.call(dK32, "WriteFile", w, h.alloc(64), 64, n, 0) != 1 || h.r32(n) != 64 {
		t.Fatalf("PIPE_NOWAIT write: %d bytes, error %d", h.r32(n), h.lastError())
	}
	h.pwRead(r, 64)
}

// The reader can be another process; a waiting writer is woken by it, and is
// no deadlock as long as that process runs.
func TestPipeWriteOtherProcess(t *testing.T) {
	h := newTestEmu(t)
	r, _, th, res, _ := pwPipe(h)
	b := sibling(t, h)
	b.E.proc.markStarted()
	br := b.E.handles.add(h.E.handles.get(r))
	done := make(chan bool)
	go func() {
		time.Sleep(50 * time.Millisecond)
		b.pwRead(br, pwBig-100)
		time.Sleep(50 * time.Millisecond)
		b.pwRead(br, 100)
		close(done)
	}()
	start := time.Now()
	if h.call(dK32, "WaitForSingleObject", th, 10000) != 0 || h.r64(res) != 1 {
		t.Fatalf("the writer: %d, error %d", h.r64(res), h.r64(res+8))
	}
	if d := time.Since(start); d < 60*time.Millisecond || d > 5*time.Second {
		t.Errorf("after %v", d)
	}
	<-done
}

// A pool callback may wait in a write.
func TestPipeWriteInPool(t *testing.T) {
	h := newTestEmu(t)
	rw, n := h.alloc(16), h.alloc(8)
	h.call(dK32, "CreatePipe", rw, rw+8, 0, 16)
	buf := h.alloc(100)
	wf, _ := h.E.GetExport(h.k32(), "WriteFile", 0, false)
	imm := func(op string, v uint64) []byte { return binary.LittleEndian.AppendUint64([]byte(op), v) }
	code := slices.Concat([]byte{0x48, 0x83, 0xEC, 0x58}, imm("\x48\xB9", h.r64(rw+8)), imm("\x48\xBA", buf), imm("\x49\xB8", 100),
		imm("\x49\xB9", n), []byte{0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0}, imm("\x48\xB8", wf), []byte{0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x58, 0xC3})
	cb := h.call(dK32, "VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
	h.write(cb, code)
	ev := h.call(dK32, "CreateEventW", 0, 0, 0, 0)
	set, _ := h.E.GetExport(h.k32(), "SetEvent", 0, false)
	for range 3 {
		h.w32(n, 0)
		h.call(dK32, "QueueUserWorkItem", cb, 0, 0)
		h.call(dK32, "Sleep", 20)
		if a := h.pwAvail(h.r64(rw)); a != 100 || h.r32(n) != 0 {
			t.Fatalf("%d bytes, written %d", a, h.r32(n))
		}
		h.pwRead(h.r64(rw), 100)
		h.call(dK32, "QueueUserWorkItem", set, ev, 0)
		if h.call(dK32, "WaitForSingleObject", ev, 5000) != 0 || h.r32(n) != 100 {
			t.Fatalf("written %d", h.r32(n))
		}
	}
}

// crtPipe is a pipe of 16 bytes (_pipe, or CreatePipe); its write end is the
// file descriptor fd and the stream f.
func crtPipe(h *testEmu, kernel bool) (r uint64, fd, f uint64) {
	h.t.Helper()
	var w uint64
	if kernel {
		rw := h.alloc(16)
		h.call(dK32, "CreatePipe", rw, rw+8, 0, 16)
		r, w = h.r64(rw), h.r64(rw+8)
		fd = h.call(dUcrt, "_open_osfhandle", w, 0x8000)
	} else {
		fds := h.alloc(8)
		h.call(dUcrt, "_pipe", fds, 16, 0x8000)
		r, fd = h.call(dUcrt, "_get_osfhandle", uint64(h.r32(fds))), uint64(h.r32(fds+4))
	}
	if f = h.call(dUcrt, "_fdopen", fd, h.astr("wb")); f == 0 {
		h.t.Fatal("_fdopen")
	}
	return r, fd, f
}

// The C runtime's writes wait too, after the call: every byte is written once
// and the result is that of the write. The other threads run meanwhile.
func TestPipeWriteCRT(t *testing.T) {
	const n = 10000
	data := strings.Repeat("0123456789", n/10)
	for _, c := range []struct {
		name string
		call func(h *testEmu, fd, f, p uint64) (fn string, args []uint64, want uint64)
	}{
		{"_write", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) { return "_write", []uint64{fd, p, n}, n }},
		{"fwrite", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) {
			return "fwrite", []uint64{p, 10, n / 10, f}, n / 10
		}},
		{"fputs", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) { return "fputs", []uint64{p, f}, 0 }},
		{"fflush", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) {
			h.call(dUcrt, "fwrite", p, 1, 5000, f)
			return "fflush", []uint64{f}, 0
		}},
		{"fflush all", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) {
			h.call(dUcrt, "fwrite", p, 1, 5000, f)
			return "fflush", []uint64{0}, 0
		}},
		{"fprintf", func(h *testEmu, fd, f, p uint64) (string, []uint64, uint64) {
			return "fprintf", []uint64{f, h.astr("%s"), p}, n
		}},
	} {
		for _, kernel := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				h := newTestEmu(t)
				r, fd, f := crtPipe(h, kernel)
				dll := dUcrt
				if c.name == "fprintf" {
					dll = dMsvc
				}
				fn, args, want := c.call(h, fd, f, h.astr(data))
				th, res := h.guestThreadAt(procAddr(h, dll, fn), args...)
				h.pwWaits(th, true)
				total := int(h.pwAvail(r))
				if total < 5000 {
					t.Fatalf("%d bytes", total)
				}
				got := h.pwRead(r, total-17)
				h.pwWaits(th, true)
				got = append(got, h.pwRead(r, 1)...)
				h.pwWaits(th, false)
				if uint32(h.r64(res)) != uint32(want) {
					t.Fatalf("result %d, want %d", h.r64(res), want)
				}
				if got = append(got, h.pwRead(r, 16)...); string(got) != data[:total] || h.pwAvail(r) != 0 {
					t.Fatal("wrong data")
				}
				// what fits does not wait
				if h.call(dUcrt, "_write", fd, h.astr("0123456789abcdef"), 16) != 16 {
					t.Fatal("a write that fits")
				}
				h.pwRead(r, 16)
			})
		}
	}
}

// The end of the reader ends the wait, a pool callback may wait, and the
// flushes winemu does of its own accord (as before input) do not.
func TestPipeWriteCRTEnds(t *testing.T) {
	h := newTestEmu(t)
	r, fd, f := crtPipe(h, true)
	p := h.astr(strings.Repeat("x", 6000))
	th, res := h.guestThreadAt(procAddr(h, dUcrt, "_write"), fd, p, 6000)
	h.pwWaits(th, true)
	h.call(dK32, "CloseHandle", r)
	h.pwWaits(th, false)
	if h.r64(res) != 6000 {
		t.Fatalf("result %d", h.r64(res))
	}
	if r := h.call(dUcrt, "_write", fd, p, 10); uint32(r) != 0xFFFFFFFF {
		t.Fatalf("no reader: %d", r)
	}

	r, fd, f = crtPipe(h, false)
	done := h.call(dK32, "CreateEventW", 0, 0, 0, 0)
	out := h.alloc(8)
	h.call(dK32, "QueueUserWorkItem", callThen(h, procAddr(h, dUcrt, "_write"), out, procAddr(h, dK32, "SetEvent"), done, fd, p, 6000), 0, 0)
	if h.call(dK32, "WaitForSingleObject", done, 50) != 258 {
		t.Fatal("the callback does not wait")
	}
	h.pwRead(r, 6000)
	if h.call(dK32, "WaitForSingleObject", done, 5000) != 0 || h.r64(out) != 6000 {
		t.Fatal("the callback")
	}

	h.call(dUcrt, "fwrite", p, 1, 6000, f)
	h.E.crt.flushAll()
	if a := h.pwAvail(r); a != 6000 || h.E.Cur.wrote != nil {
		t.Fatalf("%d bytes, %v", a, h.E.Cur.wrote)
	}
}

// The thread that ends the process does not wait for a reader (the others,
// which stand still, would go on), and its data is in the pipe.
func TestPipeWriteAtExit(t *testing.T) {
	for _, crt := range []bool{false, true} {
		m := newModTest(t)
		m.dll("d", testPE{exports: which(1)})
		m.mustLoad("d")
		r, fd, _ := crtPipe(m.h, true)
		p := m.h.astr(strings.Repeat("x", 6000))
		obj := m.h.E.handles.get(r).(*fileObj)
		m.main["d"] = func(reason uint64) uint64 {
			if reason == dllProcessDetach {
				if crt {
					m.h.call(dUcrt, "_write", fd, p, 6000)
				} else {
					m.call("WriteFile", m.h.call(dUcrt, "_get_osfhandle", fd), p, 6000, m.h.alloc(8), 0)
				}
				if n, _ := obj.pipe.state(); n != 6000 {
					t.Errorf("%d bytes", n)
				}
				m.log = append(m.log, "written")
			}
			return 1
		}
		if _, ended, code := m.h.tryCall(dK32, "ExitProcess", 2); !ended || code != 2 {
			t.Fatalf("%v %d", ended, code)
		}
		m.wantLog("+d -d! written")
	}
}
