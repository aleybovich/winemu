//go:build darwin || linux

package win

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"winemu/internal/ptytest"
)

// conTest is a test process whose standard input (and console) is a pseudo
// terminal.
type conTest struct {
	*testEmu
	m, tty *os.File
	buf, n uint64
}

func newConTest(t *testing.T) *conTest {
	t.Helper()
	m, tty := ptytest.Open(t)
	ptytest.SetSize(t, tty, 100, 40)
	h := newTestEmu(t, func(o *Options) { o.Stdin = tty })
	t.Cleanup(h.E.k.restoreTerminal)
	return &conTest{testEmu: h, m: m, tty: tty, buf: h.alloc(8192), n: h.alloc(4)}
}

func (c *conTest) typeIn(s string) {
	c.t.Helper()
	if _, err := c.m.WriteString(s); err != nil {
		c.t.Fatal(err)
	}
}

// waitInput waits until the terminal has n bytes to read.
func (c *conTest) waitInput(n int) {
	c.t.Helper()
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		if k, _ := hostPending(c.tty); k >= n {
			return
		}
		if time.Now().After(end) {
			c.t.Fatalf("the terminal did not get %d bytes", n)
		}
	}
}

func (c *conTest) mode() uint32 {
	c.t.Helper()
	if c.call(dK32, "GetConsoleMode", stdInputHandle, c.n) != 1 {
		c.t.Fatalf("GetConsoleMode: %d", c.lastError())
	}
	return c.r32(c.n)
}

func (c *conTest) setMode(m uint64) {
	c.t.Helper()
	if c.call(dK32, "SetConsoleMode", stdInputHandle, m) != 1 {
		c.t.Fatalf("SetConsoleMode(%#x): %d", m, c.lastError())
	}
}

func (c *conTest) records() (recs []inRec) {
	for i := range uint64(c.r32(c.n)) {
		recs = append(recs, inRec(c.read(c.buf+20*i, 20)))
	}
	return recs
}

func (c *conTest) readInput(n uint64) string {
	c.t.Helper()
	if c.call(dK32, "ReadConsoleInputW", stdInputHandle, c.buf, n, c.n) != 1 {
		c.t.Fatalf("ReadConsoleInput: %d", c.lastError())
	}
	return describe(c.records())
}

func (c *conTest) peek(n uint64) string {
	c.t.Helper()
	if c.call(dK32, "PeekConsoleInputW", stdInputHandle, c.buf, n, c.n) != 1 {
		c.t.Fatalf("PeekConsoleInput: %d", c.lastError())
	}
	return describe(c.records())
}

func (c *conTest) count() uint32 {
	c.t.Helper()
	if c.call(dK32, "GetNumberOfConsoleInputEvents", stdInputHandle, c.n) != 1 {
		c.t.Fatalf("GetNumberOfConsoleInputEvents: %d", c.lastError())
	}
	return c.r32(c.n)
}

func (c *conTest) readW(n uint64) string {
	c.t.Helper()
	if c.call(dK32, "ReadConsoleW", stdInputHandle, c.buf, n, c.n, 0) != 1 {
		c.t.Fatalf("ReadConsoleW: %d", c.lastError())
	}
	return c.readWStrN(c.buf, int(c.r32(c.n)))
}

func (c *conTest) readF(n uint64) string {
	c.t.Helper()
	if c.call(dK32, "ReadFile", stdInputHandle, c.buf, n, c.n, 0) != 1 {
		c.t.Fatalf("ReadFile: %d", c.lastError())
	}
	return string(c.read(c.buf, int(c.r32(c.n))))
}

const (
	aDown, aUp   = "d41/1e/0061/0", "u41/1e/0061/0"
	upDown, upUp = "d26/48/0000/100", "u26/48/0000/100"
)

func TestConsoleInputRecords(t *testing.T) {
	c := newConTest(t)
	if got := c.peek(4); got != "" || c.count() != 0 {
		t.Fatalf("empty buffer: %q", got)
	}
	if canon, echo, sig := ptytest.Local(t, c.tty); canon || echo || !sig {
		t.Fatalf("terminal after an event function: canon %v echo %v isig %v", canon, echo, sig)
	}
	c.typeIn("a\x1b[A")
	c.waitInput(4)
	if got := c.peek(2); got != aDown+" "+aUp {
		t.Fatalf("peek %q", got)
	}
	if n := c.count(); n != 4 {
		t.Fatalf("%d records", n)
	}
	if got := c.readInput(1); got != aDown {
		t.Fatalf("read %q", got)
	}
	if got := c.readInput(10); got != aUp+" "+upDown+" "+upUp {
		t.Fatalf("read %q", got)
	}
	// a lone Esc is decided after a moment, Alt+x at once
	c.typeIn("\x1b")
	start := time.Now()
	if got := c.readInput(10); got != "d1b/01/001b/0 u1b/01/001b/0" || time.Since(start) < escWait/2 {
		t.Fatalf("esc %q after %v", got, time.Since(start))
	}
	c.typeIn("\x1bx")
	if got := c.readInput(10); got != "d58/2d/0078/2 u58/2d/0078/2" {
		t.Fatalf("alt %q", got)
	}
	c.typeIn("😀")
	if got := c.readInput(10); got != "d00/00/d83d/0 u00/00/d83d/0 d00/00/de00/0 u00/00/de00/0" {
		t.Fatalf("surrogates %q", got)
	}
	// ReadConsoleInputEx: no wait, no remove
	if c.call(dK32, "ReadConsoleInputExW", stdInputHandle, c.buf, 4, c.n, 2) != 1 || c.r32(c.n) != 0 {
		t.Fatal("CONSOLE_READ_NOWAIT on an empty buffer")
	}
	// WriteConsoleInput: records come after what was typed
	c.typeIn("a")
	c.waitInput(1)
	rec := keyRec(conKey{vk: 0x42, scan: 0x30, ch: 'b'}, 'b', true)
	c.write(c.buf, rec[:])
	if c.call(dK32, "WriteConsoleInputW", stdInputHandle, c.buf, 1, c.n) != 1 || c.r32(c.n) != 1 {
		t.Fatalf("WriteConsoleInput: %d", c.lastError())
	}
	if got := c.readInput(10); got != aDown+" "+aUp+" d42/30/0062/0" {
		t.Fatalf("read %q", got)
	}
	// flush
	c.typeIn("xyz")
	c.waitInput(3)
	c.peek(2)
	if c.call(dK32, "FlushConsoleInputBuffer", stdInputHandle) != 1 || c.count() != 0 {
		t.Fatal("FlushConsoleInputBuffer")
	}
	// not the console input
	for _, f := range []string{"PeekConsoleInputW", "ReadConsoleInputW", "WriteConsoleInputW", "GetNumberOfConsoleInputEvents", "FlushConsoleInputBuffer"} {
		c.setLastError(0)
		if c.call(dK32, f, stdOutputHandle, c.buf, 1, c.n) != 0 || c.lastError() != errInvalidHandle {
			t.Errorf("%s on the output: err %d", f, c.lastError())
		}
	}
}

func TestConsoleModes(t *testing.T) {
	c := newConTest(t)
	want := func(canon, echo, sig bool) {
		t.Helper()
		if cn, ec, sg := ptytest.Local(t, c.tty); cn != canon || ec != echo || sg != sig {
			t.Fatalf("canon %v echo %v isig %v", cn, ec, sg)
		}
	}
	if m := c.mode(); m != 0x1F7 {
		t.Fatalf("mode %#x", m)
	}
	c.setMode(0x3) // no echo
	want(true, false, true)
	c.setMode(0x1) // no line input
	want(false, false, true)
	c.typeIn("ab\x1b[Ac")
	c.waitInput(6)
	if got := c.readW(10); got != "abc" { // the arrow key is no character
		t.Fatalf("raw ReadConsole %q", got)
	}
	c.typeIn("x\r")
	c.waitInput(2)
	if got := c.readF(10); got != "x\r" {
		t.Fatalf("raw ReadFile %q", got)
	}
	c.setMode(0) // Ctrl+C is input
	want(false, false, false)
	c.typeIn("\x03")
	if got := c.readInput(2); got != "d43/2e/0003/8 u43/2e/0003/8" {
		t.Fatalf("ctrl+c %q", got)
	}
	c.setMode(enableVTInput)
	c.typeIn("\x1b[A")
	c.waitInput(3)
	if got := c.readW(10); got != "\x1b[A" {
		t.Fatalf("virtual terminal input %q", got)
	}
	// echo without line input: an error, but the mode is set
	if c.call(dK32, "SetConsoleMode", stdInputHandle, 0x4) != 0 || c.lastError() != errInvalidParameter || c.mode() != 4 {
		t.Fatalf("mode %#x err %d", c.mode(), c.lastError())
	}
	c.setMode(0x1F7)
	want(true, true, true)
	c.setMode(0)
	c.E.k.restoreTerminal()
	want(true, true, true)
}

func TestConsoleLines(t *testing.T) {
	c := newConTest(t)
	c.typeIn("hello\nsecond\n")
	c.waitInput(6)
	if got := c.readW(100); got != "hello\r\n" {
		t.Fatalf("line %q", got)
	}
	// a short buffer: the rest of the line stays for the next call
	for _, want := range []string{"sec", "ond", "\r", "\n"} {
		n := uint64(len(want))
		if want == "\r" {
			n = 1
		}
		if got := c.readW(n); got != want {
			t.Fatalf("part %q, want %q", got, want)
		}
	}
	c.typeIn("a😀b\n")
	for _, want := range []uint16{'a', 0xD83D, 0xDE00, 'b', '\r', '\n'} {
		c.call(dK32, "ReadConsoleW", stdInputHandle, c.buf, 1, c.n, 0)
		if c.r32(c.n) != 1 || c.r16(c.buf) != want {
			t.Fatalf("unit %#x (%d), want %#x", c.r16(c.buf), c.r32(c.n), want)
		}
	}
	c.typeIn("file\n")
	if got := c.readF(100); got != "file\r\n" {
		t.Fatalf("ReadFile %q", got)
	}
	c.typeIn("12345\n")
	if a, b, d := c.readF(3), c.readF(3), c.readF(3); a != "123" || b != "45\r" || d != "\n" {
		t.Fatalf("ReadFile parts %q %q %q", a, b, d)
	}
	c.typeIn("\x04") // Ctrl+D: end of file
	if got := c.readF(10); got != "" {
		t.Fatalf("end of file %q", got)
	}
	c.typeIn("\x04")
	if got := c.readW(10); got != "" {
		t.Fatalf("end of file %q", got)
	}
	c.typeIn("\x16\x1a\n") // ^V^Z: Ctrl+Z as a character
	if got := c.readF(10); got != "" {
		t.Fatalf("Ctrl+Z %q", got)
	}
	// the line editor of the host works
	c.typeIn("abx\x7fc\n")
	if got := c.readW(100); got != "abc\r\n" {
		t.Fatalf("edited %q", got)
	}
}

// Keys typed while the terminal was raw belong to the next line read, in
// order.
func TestConsoleTypeAhead(t *testing.T) {
	c := newConTest(t)
	c.peek(1) // raw
	c.typeIn("ab")
	c.waitInput(2)
	c.peek(2) // a is in the event queue, b in the terminal
	c.typeIn("cd\r")
	c.waitInput(3)
	if got := c.readW(100); got != "abcd\r\n" {
		t.Fatalf("line %q", got)
	}
	c.peek(1)
	c.typeIn("1x\x7f\x1b[A2") // edited; the arrow key is no character
	c.waitInput(7)
	c.peek(4)
	go func() {
		time.Sleep(50 * time.Millisecond)
		c.m.WriteString("34\n")
	}()
	if got := c.readF(100); got != "1234\r\n" {
		t.Fatalf("line %q", got)
	}
	// raw text reads take the peeked keys too
	c.setMode(1)
	c.typeIn("xy")
	c.waitInput(2)
	c.peek(10)
	if got := c.readW(10); got != "xy" {
		t.Fatalf("raw %q", got)
	}
}

func TestConsoleGetch(t *testing.T) {
	c := newConTest(t)
	if c.call(dUcrt, "_kbhit") != 0 {
		t.Fatal("_kbhit without input")
	}
	c.typeIn("\x1b[Aq\r\x1bOPé")
	c.waitInput(10)
	if c.call(dUcrt, "_kbhit") != 1 {
		t.Fatal("_kbhit")
	}
	c.call(dUcrt, "_ungetch", '!')
	for _, want := range []uint64{'!', 0xE0, 72, 'q', '\r', 0, 59, 0xC3, 0xA9} {
		if got := c.call(dUcrt, "_getch"); got != want {
			t.Fatalf("_getch %#x, want %#x", got, want)
		}
	}
	c.typeIn("é")
	if got := c.call(dUcrt, "_getwch"); got != 'é' {
		t.Fatalf("_getwch %#x", got)
	}
}

func TestConsoleWait(t *testing.T) {
	c := newConTest(t)
	if r := c.call(dK32, "WaitForSingleObject", stdInputHandle, 30); r != waitTimeout {
		t.Fatalf("wait without input: %#x", r)
	}
	time.AfterFunc(50*time.Millisecond, func() { c.m.WriteString("a") }) // no Enter
	if r := c.call(dK32, "WaitForSingleObject", stdInputHandle, 3000); r != 0 {
		t.Fatalf("wait: %#x", r)
	}
	if got := c.readInput(10); got != aDown+" "+aUp {
		t.Fatalf("read %q", got)
	}
	if r := c.call(dK32, "WaitForSingleObject", stdInputHandle, 0); r != waitTimeout {
		t.Fatalf("wait after the read: %#x", r)
	}
	// one thread waits for long: never a deadlock (which takes 2 s)
	time.AfterFunc(2600*time.Millisecond, func() { c.m.WriteString("b") })
	if r := c.call(dK32, "WaitForSingleObject", stdInputHandle, infinite); r != 0 {
		t.Fatalf("long wait: %#x", r)
	}
}

func TestConsoleResize(t *testing.T) {
	c := newConTest(t)
	if c.E.con.in.resized(); c.count() != 0 {
		t.Fatal("a resize record without ENABLE_WINDOW_INPUT")
	}
	c.setMode(enableWindowInput)
	ptytest.SetSize(t, c.tty, 90, 30)
	c.E.con.in.resized()
	ptytest.SetSize(t, c.tty, 91, 31)
	time.AfterFunc(30*time.Millisecond, c.E.con.in.resized)
	time.Sleep(60 * time.Millisecond)
	if got := c.readInput(10); got != "size91x31" {
		t.Fatalf("records %q", got)
	}
	// the host signal does it
	ptytest.SetSize(t, c.tty, 92, 32)
	syscall.Kill(os.Getpid(), syscall.SIGWINCH)
	if got := c.readInput(10); got != "size92x32" {
		t.Fatalf("records %q", got)
	}
}

// ticker starts a guest thread that counts while others wait; stop ends it.
func (h *testEmu) ticker() (ticks func() int, stop func()) {
	n, end := 0, false
	body := h.E.stub("test", "ticker", func(e *Emu) uint64 {
		if e.inWait() {
			e.endWait()
			n++
		}
		if !end {
			e.block(func() bool { return false }, 5)
		}
		return 0
	})
	th := h.call(dK32, "CreateThread", 0, 0, body, 0, 0, 0)
	return func() int { return n }, func() {
		end = true
		h.call(dK32, "WaitForSingleObject", th, 1000)
	}
}

// Every blocking read of a terminal, pipe or FIFO leaves the other threads
// of the process running.
func TestHostReadBlocksOnlyTheThread(t *testing.T) {
	type setup struct {
		h    *testEmu
		w    *os.File
		buf  uint64
		n    uint64
		read func(t *testing.T) string
	}
	pipe := func(t *testing.T, call func(s *setup) string) *setup {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pr.Close(); pw.Close() })
		h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
		s := &setup{h: h, w: pw, buf: h.alloc(64), n: h.alloc(4)}
		s.read = func(*testing.T) string { return call(s) }
		return s
	}
	tty := func(t *testing.T, call func(s *setup) string) *setup {
		c := newConTest(t)
		s := &setup{h: c.testEmu, w: c.m, buf: c.buf, n: c.n}
		s.read = func(*testing.T) string { return call(s) }
		return s
	}
	readFile := func(s *setup) string {
		s.h.call(dK32, "ReadFile", stdInputHandle, s.buf, 64, s.n, 0)
		return string(s.h.read(s.buf, int(s.h.r32(s.n))))
	}
	readConsole := func(s *setup) string {
		s.h.call(dK32, "ReadConsoleA", stdInputHandle, s.buf, 64, s.n, 0)
		return string(s.h.read(s.buf, int(s.h.r32(s.n))))
	}
	fgets := func(s *setup) string {
		s.h.call(dUcrt, "fgets", s.buf, 64, s.h.call(dUcrt, "__acrt_iob_func", 0))
		return s.h.readAStr(s.buf)
	}
	getch := func(s *setup) string { return string(rune(s.h.call(dUcrt, "_getch"))) }
	readInput := func(s *setup) string {
		s.h.call(dK32, "ReadConsoleInputW", stdInputHandle, s.buf, 1, s.n)
		return string(rune(s.h.r16(s.buf + 14)))
	}
	ntRead := func(s *setup) string {
		s.h.call(dNt, "NtReadFile", stdInputHandle, 0, 0, 0, s.n, s.buf, 64, 0, 0)
		return string(s.h.read(s.buf, int(s.h.r64(s.n+8))))
	}
	for _, c := range []struct {
		name string
		mk   func(*testing.T, func(*setup) string) *setup
		call func(s *setup) string
		want string
	}{
		{"pipe ReadFile", pipe, readFile, "hi\n"}, {"pipe ReadConsole", pipe, readConsole, "hi\r\n"}, {"pipe fgets", pipe, fgets, "hi\n"},
		{"pipe _getch", pipe, getch, "h"}, {"pipe NtReadFile", pipe, ntRead, "hi\n"},
		{"tty ReadFile", tty, readFile, "hi\r\n"}, {"tty ReadConsole", tty, readConsole, "hi\r\n"}, {"tty fgets", tty, fgets, "hi\n"},
		{"tty _getch", tty, getch, "h"}, {"tty ReadConsoleInput", tty, readInput, "h"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := c.mk(t, c.call)
			if c.name == "pipe NtReadFile" {
				s.n = s.h.alloc(16)
			}
			ticks, stop := s.h.ticker()
			time.AfterFunc(300*time.Millisecond, func() { s.w.WriteString("hi\n") })
			if got := s.read(t); got != c.want {
				t.Errorf("read %q, want %q", got, c.want)
			}
			if n := ticks(); n < 10 {
				t.Errorf("the other thread ran %d times meanwhile", n)
			}
			stop()
		})
	}
}

// A read that waits for the host is no deadlock (which takes 2 s).
func TestHostReadIsNoDeadlock(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
	time.AfterFunc(2600*time.Millisecond, func() { pw.WriteString("late") })
	n := h.alloc(4)
	if r, exited, _ := h.tryCall(dK32, "ReadFile", stdInputHandle, h.alloc(8), 8, n, 0); exited || r != 1 || h.r32(n) != 4 {
		t.Fatalf("ReadFile %d, %d bytes, exited %v", r, h.r32(n), exited)
	}
}

// Nothing is read ahead: what a read did not ask for is still in the pipe.
func TestHostReadTakesNoMore(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
	b := sibling(t, h)
	buf, n := h.alloc(64), h.alloc(4)
	bbuf, bn := b.alloc(64), b.alloc(4)
	pw.WriteString("line one\nline two\nthree four five six")
	if h.call(dK32, "ReadConsoleA", stdInputHandle, buf, 64, n, 0); string(h.read(buf, int(h.r32(n)))) != "line one\r\n" {
		t.Fatalf("ReadConsole %q", h.read(buf, int(h.r32(n))))
	}
	// another process of the session continues
	if b.call(dK32, "ReadFile", stdInputHandle, bbuf, 9, bn, 0); string(b.read(bbuf, int(b.r32(bn)))) != "line two\n" {
		t.Fatalf("ReadFile %q", b.read(bbuf, int(b.r32(bn))))
	}
	if got := h.call(dUcrt, "_getch"); got != 't' {
		t.Fatalf("_getch %q", rune(got))
	}
	if h.call(dK32, "PeekNamedPipe", stdInputHandle, 0, 0, 0, n, 0) != 1 || h.r32(n) != 18 {
		t.Fatalf("PeekNamedPipe: %d bytes", h.r32(n))
	}
	rest := make([]byte, 64)
	k, _ := pr.Read(rest) // the host shell
	if string(rest[:k]) != "hree four five six" {
		t.Fatalf("left for the host: %q", rest[:k])
	}
	pw.Close()
	if h.call(dK32, "PeekNamedPipe", stdInputHandle, 0, 0, 0, n, 0) != 0 || h.lastError() != errBrokenPipe {
		t.Fatalf("PeekNamedPipe at the end: err %d", h.lastError())
	}
	if r := h.call(dK32, "ReadFile", stdInputHandle, buf, 64, n, 0); r != 1 || h.r32(n) != 0 {
		t.Fatalf("ReadFile at the end: %d, %d bytes", r, h.r32(n))
	}
}

// guestThread starts a guest thread that calls the kernel32 function name
// with args and stores its result and last error in the two words returned.
// (A stub cannot do that: CallGuest would not return before the thread's call
// does.)
func (h *testEmu) guestThread(name string, args ...uint64) (th, res uint64) {
	h.t.Helper()
	return h.guestThreadAt(procAddr(h, dK32, name), args...)
}

// guestThreadAt is guestThread for the function fn.
func (h *testEmu) guestThreadAt(fn uint64, args ...uint64) (th, res uint64) {
	h.t.Helper()
	imm := func(op string, v uint64) []byte { return binary.LittleEndian.AppendUint64([]byte(op), v) }
	res = h.alloc(16)
	code := []byte{0x48, 0x83, 0xEC, 0x58} // sub rsp, 58h
	for i, v := range args {
		if i < 4 {
			code = append(code, imm([]string{"\x48\xB9", "\x48\xBA", "\x49\xB8", "\x49\xB9"}[i], v)...)
		} else {
			code = append(append(code, imm("\x48\xB8", v)...), 0x48, 0x89, 0x44, 0x24, byte(8*i)) // mov [rsp+8*i], rax
		}
	}
	store := func(a uint64) { code = append(append(code, imm("\x48\xB9", a)...), 0x48, 0x89, 0x01) } // mov [a], rax
	code = append(append(code, imm("\x48\xB8", fn)...), 0xFF, 0xD0)
	store(res)
	code = append(append(code, imm("\x48\xB8", procAddr(h, dK32, "GetLastError"))...), 0xFF, 0xD0)
	store(res + 8)
	code = append(code, 0x48, 0x83, 0xC4, 0x58, 0xC3)
	p := h.call(dK32, "VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
	h.write(p, code)
	th = h.call(dK32, "CreateThread", 0, 0, p, 0, 0, 0)
	h.call(dK32, "Sleep", 50)
	return th, res
}

func (h *testEmu) k32() *Module {
	m, err := h.E.LoadDLL(dK32)
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

func TestCancelHostRead(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
	buf, n := h.alloc(64), h.alloc(4)
	reader := func(fh uint64) (th, res uint64) {
		t.Helper()
		th, res = h.guestThread("ReadFile", fh, buf, 64, n, 0)
		if h.call(dK32, "WaitForSingleObject", th, 0) != waitTimeout {
			t.Fatal("the read did not wait")
		}
		return th, res
	}
	aborted := func(th, res uint64) {
		t.Helper()
		if h.call(dK32, "WaitForSingleObject", th, 2000) != 0 || h.r32(res) != 0 || h.r32(res+8) != errOperationAborted {
			t.Fatalf("cancelled read: %d, err %d", h.r32(res), h.r32(res+8))
		}
	}
	for i, cancel := range []func(th uint64) uint64{
		func(th uint64) uint64 { return h.call(dK32, "CancelSynchronousIo", th) },
		func(th uint64) uint64 { return h.call(dK32, "CancelIoEx", stdInputHandle, 0) },
		func(th uint64) uint64 { return h.call(dNt, "NtCancelSynchronousIoFile", th, 0, h.alloc(16)) ^ 1 },
	} {
		th, res := reader(stdInputHandle)
		if cancel(th) != 1 {
			t.Fatalf("cancel %d: err %d", i, h.lastError())
		}
		aborted(th, res)
		if h.call(dK32, "CancelSynchronousIo", th) != 0 || h.lastError() != errNotFound {
			t.Fatalf("nothing to cancel: err %d", h.lastError())
		}
	}
	if h.call(dK32, "CancelIoEx", stdInputHandle, 0) != 0 || h.lastError() != errNotFound {
		t.Fatalf("nothing to cancel: err %d", h.lastError())
	}
	if h.call(dK32, "CancelSynchronousIo", 0x1234) != 0 || h.lastError() != errInvalidHandle {
		t.Fatalf("bad handle: err %d", h.lastError())
	}
	// a terminated reader consumes nothing
	th, _ := reader(stdInputHandle)
	h.call(dK32, "TerminateThread", th, 1)
	pw.WriteString("for the host")
	h.call(dK32, "Sleep", 100)
	rest := make([]byte, 64)
	pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	if k, err := pr.Read(rest); string(rest[:k]) != "for the host" {
		t.Fatalf("left for the host: %q, %v", rest[:k], err)
	}
	pr.SetReadDeadline(time.Time{})
	pw.WriteString("kept")
	if h.call(dK32, "ReadFile", stdInputHandle, buf, 64, n, 0) != 1 || string(h.read(buf, int(h.r32(n)))) != "kept" {
		t.Fatalf("read after a terminated reader: %q", h.read(buf, int(h.r32(n))))
	}
	// the same for a guest pipe, a named pipe and a lock
	p := h.alloc(16)
	h.call(dK32, "CreatePipe", p, p+8, 0, 0)
	th, res := reader(h.r64(p))
	h.call(dK32, "CancelSynchronousIo", th)
	aborted(th, res)
	th, res = reader(h.r64(p))
	h.call(dK32, "CancelIoEx", h.r64(p), 0)
	aborted(th, res)
	h.call(dK32, "WriteFile", h.r64(p+8), h.astr("xy"), 2, n, 0)
	if h.call(dK32, "ReadFile", h.r64(p), buf, 64, n, 0) != 1 || h.r32(n) != 2 {
		t.Fatal("the pipe after the cancelled read")
	}
	np := h.call(dK32, "CreateNamedPipeW", h.wstr(`\\.\pipe\cancel`), 3, 0, 1, 64, 64, 0, 0)
	th, res = h.guestThread("ConnectNamedPipe", np, 0)
	if h.call(dK32, "CancelSynchronousIo", th) != 1 {
		t.Fatalf("ConnectNamedPipe is not cancelled: %d", h.lastError())
	}
	aborted(th, res)
	path := tempFilePath(t, h, "locked")
	os.WriteFile(h.E.fs.toHost(path), []byte("0123456789"), 0o644)
	l1, l2 := h.createFileT(path, genericRead|genericWrite, 3, 3, 0), h.createFileT(path, genericRead|genericWrite, 3, 3, 0)
	ov, ov2 := h.alloc(32), h.alloc(32)
	h.call(dK32, "LockFileEx", l1, 2, 0, 5, 0, ov)
	th, res = h.guestThread("LockFileEx", l2, 2, 0, 5, 0, ov2)
	if h.call(dK32, "CancelIoEx", l2, ov2+32) != 0 || h.call(dK32, "CancelIoEx", l2, ov2) != 1 {
		t.Fatalf("LockFileEx is not cancelled: %d", h.lastError())
	}
	aborted(th, res)
}

// A CRT call that runs out of input in the middle keeps what it has read.
func TestCRTReadsResume(t *testing.T) {
	for name, c := range map[string]struct {
		chunks []string
		call   func(h *testEmu, in, buf uint64) string
		want   string
	}{
		"fgets":  {[]string{"he", "llo", "\r", "\nx"}, func(h *testEmu, in, buf uint64) string { h.call(dUcrt, "fgets", buf, 64, in); return h.readAStr(buf) }, "hello\n"},
		"gets_s": {[]string{"ab", "c\r\n"}, func(h *testEmu, in, buf uint64) string { h.call(dUcrt, "gets_s", buf, 64); return h.readAStr(buf) }, "abc"},
		"fgetws": {[]string{"a\xc3", "\xa9", "b\n"}, func(h *testEmu, in, buf uint64) string { h.call(dUcrt, "fgetws", buf, 64, in); return h.readWStr(buf) }, "aéb\n"},
		"fgetwc": {[]string{"\xe2", "\x82", "\xac"}, func(h *testEmu, in, buf uint64) string { return string(rune(h.call(dUcrt, "fgetwc", in))) }, "€"},
		"fread": {[]string{"123", "45", "6789"}, func(h *testEmu, in, buf uint64) string {
			k := h.call(dUcrt, "fread", buf, 1, 8, in)
			return string(h.read(buf, int(k)))
		}, "12345678"},
		"fread_s": {[]string{"123", "45", "6789"}, func(h *testEmu, in, buf uint64) string {
			k := h.call(dUcrt, "fread_s", buf, 64, 2, 4, in)
			return string(h.read(buf, int(2*k)))
		}, "12345678"},
		"_read": {[]string{"raw"}, func(h *testEmu, in, buf uint64) string {
			k := h.call(dUcrt, "_read", 0, buf, 64)
			return string(h.read(buf, int(k)))
		}, "raw"},
		"getchar": {[]string{"g"}, func(h *testEmu, in, buf uint64) string { return string(rune(h.call(dUcrt, "getchar"))) }, "g"},
		"scanf": {[]string{"12", "34 ", "ab", "c\n"}, func(h *testEmu, in, buf uint64) string {
			h.call(dMsvc, "fscanf", in, h.astr("%d %s"), buf, buf+8)
			return string(rune('0'+h.r32(buf)%10)) + h.readAStr(buf+8)
		}, "4abc"},
	} {
		t.Run(name, func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pr.Close()
			defer pw.Close()
			h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
			ticks, stop := h.ticker()
			in, buf := h.call(dUcrt, "__acrt_iob_func", 0), h.alloc(256)
			go func() {
				for _, s := range c.chunks {
					time.Sleep(40 * time.Millisecond)
					pw.WriteString(s)
				}
			}()
			if got := c.call(h, in, buf); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if ticks() < 3 {
				t.Errorf("the other thread ran %d times", ticks())
			}
			stop()
		})
	}
}

// A console line read ends without data when Ctrl+C is pressed, a raw read
// goes on.
func TestConsoleReadInterrupted(t *testing.T) {
	c := newConTest(t)
	time.AfterFunc(50*time.Millisecond, c.E.con.in.abortLines)
	c.setLastError(0)
	if c.call(dK32, "ReadConsoleW", stdInputHandle, c.buf, 64, c.n, 0) != 1 || c.r32(c.n) != 0 || c.lastError() != errOperationAborted {
		t.Fatalf("interrupted read: %d, err %d", c.r32(c.n), c.lastError())
	}
	time.AfterFunc(50*time.Millisecond, c.E.con.in.abortLines)
	if c.call(dK32, "ReadFile", stdInputHandle, c.buf, 64, c.n, 0) != 1 || c.r32(c.n) != 0 || c.lastError() != errOperationAborted {
		t.Fatalf("interrupted ReadFile: %d, err %d", c.r32(c.n), c.lastError())
	}
	c.setMode(1)
	time.AfterFunc(50*time.Millisecond, c.E.con.in.abortLines)
	time.AfterFunc(100*time.Millisecond, func() { c.m.WriteString("k") })
	if got := c.readW(10); got != "k" {
		t.Fatalf("raw read %q", got)
	}
}

// The null device is no console.
func TestNullDeviceIsNoConsole(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := newTestEmu(t, func(o *Options) { o.Stdin = f })
	n := h.alloc(4)
	if h.call(dK32, "GetConsoleMode", stdInputHandle, n) != 0 || h.lastError() != errInvalidHandle {
		t.Errorf("GetConsoleMode: err %d", h.lastError())
	}
	if h.call(dK32, "GetFileType", stdInputHandle) != fileChar {
		t.Error("GetFileType")
	}
	if r := h.call(dK32, "ReadFile", stdInputHandle, h.alloc(8), 8, n, 0); r != 1 || h.r32(n) != 0 {
		t.Errorf("ReadFile: %d", r)
	}
}

// CreateFile and ReadFile on a host FIFO keep only their thread waiting.
func TestHostFIFO(t *testing.T) {
	h := newTestEmu(t)
	path := tempFilePath(t, h, "fifo")
	host := h.E.fs.toHost(path)
	if err := syscall.Mkfifo(host, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	ticks, stop := h.ticker()
	go func() {
		time.Sleep(200 * time.Millisecond)
		w, err := os.OpenFile(host, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer w.Close()
		time.Sleep(200 * time.Millisecond)
		w.WriteString("data")
		time.Sleep(50 * time.Millisecond)
	}()
	fh := h.createFileT(path, genericRead, 3, 3, 0)
	if fh == invalidHandle {
		t.Fatalf("CreateFile: %d", h.lastError())
	}
	opened := ticks()
	buf, n := h.alloc(64), h.alloc(4)
	if h.call(dK32, "ReadFile", fh, buf, 64, n, 0) != 1 || string(h.read(buf, int(h.r32(n)))) != "data" {
		t.Fatalf("ReadFile %q", h.read(buf, int(h.r32(n))))
	}
	if opened < 8 || ticks()-opened < 8 {
		t.Errorf("the other thread ran %d times during the open, %d during the read", opened, ticks()-opened)
	}
	if h.call(dK32, "ReadFile", fh, buf, 64, n, 0) != 1 || h.r32(n) != 0 {
		t.Errorf("end of the FIFO: %d bytes", h.r32(n))
	}
	h.closeT(fh)
	// cancelled while it waits for a writer
	th, res := h.guestThread("CreateFileW", h.wstr(path), genericRead, 3, 0, 3, 0, 0)
	if h.call(dK32, "CancelSynchronousIo", th) != 1 || h.call(dK32, "WaitForSingleObject", th, 2000) != 0 ||
		h.r64(res) != invalidHandle || h.r32(res+8) != errOperationAborted {
		t.Errorf("cancelled open: %#x, err %d", h.r64(res), h.r32(res+8))
	}
	if w, err := os.OpenFile(host, os.O_WRONLY, 0); err == nil { // lets the open end
		w.Close()
	}
	stop()
}

// Pipe data of any size arrives complete and in order.
func TestHostReadBulk(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	h := newTestEmu(t, func(o *Options) { o.Stdin = pr })
	data := make([]byte, 1<<20)
	for i := 0; i+4 <= len(data); i += 4 {
		binary.LittleEndian.PutUint32(data[i:], uint32(i))
	}
	go func() { pw.Write(data); pw.Close() }()
	buf, n := h.alloc(100000), h.alloc(4)
	var got []byte
	for size := uint64(1); ; size = size*7%99991 + 1 {
		if h.call(dK32, "ReadFile", stdInputHandle, buf, size, n, 0) != 1 {
			t.Fatalf("ReadFile: %d", h.lastError())
		}
		if h.r32(n) == 0 {
			break
		}
		got = append(got, h.read(buf, int(h.r32(n)))...)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("%d bytes, first difference differs from %d", len(got), len(data))
	}
	if strings.Contains(h.stderr(), "deadlock") {
		t.Fatal(h.stderr())
	}
}
