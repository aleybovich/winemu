//go:build darwin || linux

package win

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Host descriptors at or above FD_SETSIZE (1024) - a guest with many open
// files and sockets - must be polled like any other descriptor.

const highFdBase = 3000 // well above FD_SETSIZE

// highFd duplicates fd to a descriptor number >= highFdBase (closed with the
// test). It skips the test when the descriptor limit does not allow it.
func highFd(t *testing.T, fd int) int {
	t.Helper()
	hi := dupHigh(t, fd)
	t.Cleanup(func() { syscall.Close(hi) })
	return hi
}

// dupHigh is highFd for a descriptor the caller closes.
func dupHigh(t *testing.T, fd int) int {
	t.Helper()
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Skipf("getrlimit: %v", err)
	}
	if need := uint64(highFdBase + 64); lim.Cur < need {
		if lim.Max < need {
			t.Skipf("RLIMIT_NOFILE hard limit %d < %d: cannot create a descriptor >= %d", lim.Max, need, highFdBase)
		}
		lim.Cur = need
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			t.Skipf("cannot raise RLIMIT_NOFILE to %d: %v", need, err)
		}
	}
	n, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD, highFdBase)
	if e != 0 {
		t.Skipf("fcntl(F_DUPFD, %d): %v", highFdBase, e)
	}
	hi := int(n)
	if hi < highFdBase {
		t.Fatalf("F_DUPFD returned %d, want >= %d", hi, highFdBase)
	}
	syscall.CloseOnExec(hi)
	return hi
}

// rawConnFd returns a non-blocking duplicate of c's descriptor.
func rawConnFd(t *testing.T, c interface{ File() (*os.File, error) }) int {
	t.Helper()
	f, err := c.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	fd := int(f.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	return fd
}

// eventually polls cond for up to 2 s.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within 2s", what)
		}
	}
}

// fdPoll reports the real state of a high descriptor (and of a low one in
// the same call) instead of "always ready".
func TestFdPollHighFd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lowL := rawConnFd(t, l.(*net.TCPListener))
	hiL := highFd(t, lowL)

	rd, wr := fdPoll([]int{hiL, lowL})
	if rd[0] || wr[0] || rd[1] || wr[1] {
		t.Fatalf("idle listener: rd=%v wr=%v, want all false", rd, wr)
	}
	if fdReady(hiL, false) || fdReady(hiL, true) {
		t.Fatal("idle listener (high fd) reported ready")
	}

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	eventually(t, "pending connection readable on the high fd", func() bool { return fdReady(hiL, false) })
	rd, wr = fdPoll([]int{hiL, lowL})
	if !rd[0] || !rd[1] || wr[0] || wr[1] {
		t.Fatalf("pending connection: rd=%v wr=%v, want rd both, wr none", rd, wr)
	}
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	hiC := highFd(t, rawConnFd(t, c.(*net.TCPConn)))
	rd, wr = fdPoll([]int{hiC, hiL})
	if rd[0] || !wr[0] || rd[1] || wr[1] {
		t.Fatalf("idle connection + idle listener: rd=%v wr=%v, want only wr[0]", rd, wr)
	}
	if _, err := peer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "data readable on the high fd", func() bool { return fdReady(hiC, false) })
	var b [4]byte
	if n, err := syscall.Read(hiC, b[:]); n != 1 || err != nil {
		t.Fatalf("read = %d, %v", n, err)
	}
	if fdReady(hiC, false) {
		t.Fatal("drained connection still readable")
	}
	peer.Close()
	eventually(t, "peer close readable on the high fd", func() bool { return fdReady(hiC, false) })
}

// Descriptors select cannot examine are reported ready, so that the caller
// retries the host call and sees its error: negative, closed, and (high)
// never opened ones. Other descriptors of a call without a closed one keep
// their real state.
func TestFdPollBadFd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hiL := highFd(t, rawConnFd(t, l.(*net.TCPListener)))

	rd, wr := fdPoll([]int{-1, hiL})
	if !rd[0] || !wr[0] || rd[1] || wr[1] {
		t.Fatalf("negative fd + idle listener: rd=%v wr=%v, want only [0] ready", rd, wr)
	}

	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p[1])
	defer syscall.Close(p[0])
	closed := dupHigh(t, p[0])
	syscall.Close(closed)
	rd, wr = fdPoll([]int{closed})
	if !rd[0] || !wr[0] {
		t.Fatalf("closed high fd: rd=%v wr=%v, want ready", rd, wr)
	}
}

// The readiness poller blocks on high descriptors (wake-up pipe included)
// and fires only when one becomes ready.
func TestPollerWaitHighFd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hiL := highFd(t, rawConnFd(t, l.(*net.TCPListener)))
	var pipe [2]int
	if err := syscall.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pipe[0])
	defer syscall.Close(pipe[1])
	if err := syscall.SetNonblock(pipe[0], true); err != nil {
		t.Fatal(err)
	}
	p := &netPoller{k: &Kernel{}, wakeR: highFd(t, pipe[0]), wakeW: pipe[1]}
	set := []pollFd{{hiL, false}}
	wait := func() chan struct{} {
		done := make(chan struct{})
		go func() { p.wait(set); close(done) }()
		return done
	}
	finished := func(done chan struct{}, d time.Duration) bool {
		select {
		case <-done:
			return true
		case <-time.After(d):
			return false
		}
	}

	// nothing ready: the wait blocks until the pipe interrupts it, no fire
	done := wait()
	if finished(done, 100*time.Millisecond) {
		t.Fatalf("wait on an idle high fd returned at once (fired=%v)", p.fired.Load())
	}
	if _, err := syscall.Write(p.wakeW, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if !finished(done, 2*time.Second) {
		t.Fatal("wake-up pipe on a high fd did not interrupt the wait")
	}
	if p.fired.Load() {
		t.Fatal("interrupted wait fired")
	}

	// the socket becomes ready: the wait ends and fires
	done = wait()
	if finished(done, 50*time.Millisecond) {
		t.Fatal("second wait returned at once")
	}
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !finished(done, 2*time.Second) {
		_, _ = syscall.Write(p.wakeW, []byte{1})
		<-done
		t.Fatal("pending connection on a high fd did not end the wait")
	}
	if !p.fired.Load() {
		t.Fatal("ready high fd did not fire")
	}
}

// inputReady (console input, PeekNamedPipe on host pipes) works on a high
// descriptor.
func TestInputReadyHighFd(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	hi := os.NewFile(uintptr(dupHigh(t, int(r.Fd()))), "high pipe")
	defer hi.Close()
	if inputReady(hi) {
		t.Fatal("empty pipe reported ready")
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if !inputReady(hi) {
		t.Fatal("pipe with data not reported ready")
	}
}
