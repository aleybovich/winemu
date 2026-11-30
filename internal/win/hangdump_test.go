package win

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHangDumpFormat(t *testing.T) {
	mu := &mutexObj{}
	s := &hangSnap{
		Reason: "SIGQUIT",
		When:   time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC),
		Procs: []hdProc{
			{PID: 100, Parent: 0, Image: `C:\pg\postgres.exe`, Flags: []string{"every thread waits without a timeout"},
				Threads: []hdThread{
					{TID: 104, Name: "main", State: "blocked in kernel32.dll!WaitForMultipleObjects, no timeout",
						RIP: 0x7ff600000010, RIPSym: "kernel32.dll!WaitForMultipleObjects", RSP: 0x14fe00, ICount: 12345,
						Waits: []string{"waits for any of 2:", "handle 0x104: event, auto-reset, not signaled",
							"handle 0x108: mutex owned by tid 108 of pid 100 (recursion 1)"},
						Stack: []hdFrame{{Off: 0, Addr: 0x140001234, Sym: "postgres.exe+0x1234"}, {Off: 0x48, Addr: 0x180002000, Sym: "libpq.dll+0x2000"}},
						Calls: []string{"kernel32.dll!SetEvent", "kernel32.dll!WaitForMultipleObjects"}},
					{TID: 108, State: "runnable (guest code)", RIP: 0x140005000, RIPSym: "postgres.exe+0x5000", RSP: 0x24fe00, ICount: 7},
					{TID: 112, State: "exited (code 0x3)", Exited: true},
				},
				Refs: []hdWaitRef{{Key: mu, Desc: "mutex owned by tid 108 of pid 100 (recursion 1)", Waiter: "pid 100 tid 104 (handle 0x108)"}}},
			{PID: 200, Parent: 100, Note: "busy: did not reach a scheduling point within 1s"},
			{PID: 300, Parent: 100, Image: `C:\pg\postgres.exe`,
				Threads: []hdThread{{TID: 304, State: "sleeping in kernel32.dll!Sleep, timeout in 20ms", RIP: 0x10, RSP: 0x20}},
				Refs:    []hdWaitRef{{Key: mu, Desc: "mutex owned by tid 108 of pid 100 (recursion 1)", Waiter: "pid 300 tid 304 (handle 0x20c)"}}},
		},
		Goroutines: []byte("goroutine 1 [running]:\nmain.main()"),
	}
	var b bytes.Buffer
	s.format(&b)
	want := `=== winemu hang dump: SIGQUIT, 2026-01-02T03:04:05.006Z, 3 guest process(es) ===
process pid 100 (parent 0) image C:\pg\postgres.exe: 3 thread(s), 2 live; every thread waits without a timeout
  thread tid 104 "main": blocked in kernel32.dll!WaitForMultipleObjects, no timeout
    rip 0x7ff600000010 kernel32.dll!WaitForMultipleObjects  rsp 0x14fe00  instructions 12345
    wait: waits for any of 2:
    wait: handle 0x104: event, auto-reset, not signaled
    wait: handle 0x108: mutex owned by tid 108 of pid 100 (recursion 1)
    stack (values that point into a module):
      [rsp+0x0] 0x140001234 postgres.exe+0x1234
      [rsp+0x48] 0x180002000 libpq.dll+0x2000
    last API calls (oldest first): kernel32.dll!SetEvent, kernel32.dll!WaitForMultipleObjects
  thread tid 108: runnable (guest code)
    rip 0x140005000 postgres.exe+0x5000  rsp 0x24fe00  instructions 7
  thread tid 112: exited (code 0x3)
process pid 200 (parent 100)
  busy: did not reach a scheduling point within 1s
process pid 300 (parent 100) image C:\pg\postgres.exe: 1 thread(s), 1 live
  thread tid 304: sleeping in kernel32.dll!Sleep, timeout in 20ms
    rip 0x10  rsp 0x20  instructions 0
waited objects:
  mutex owned by tid 108 of pid 100 (recursion 1)
    waited on by pid 100 tid 104 (handle 0x108), pid 300 tid 304 (handle 0x20c)
goroutines (host):
goroutine 1 [running]:
main.main()
=== end of winemu hang dump ===
`
	if got := b.String(); got != want {
		t.Fatalf("format:\n%s\nwant:\n%s", got, want)
	}

	b.Reset()
	(&hangSnap{Reason: "x", When: s.When, Incomplete: "stuck"}).format(&b)
	if got := b.String(); !strings.Contains(got, "\nINCOMPLETE: stuck\n") || !strings.HasSuffix(got, "=== end of winemu hang dump ===\n") {
		t.Fatalf("incomplete dump:\n%s", got)
	}
}

func TestHangObjDescriptions(t *testing.T) {
	h := newTestEmu(t)
	k, main := h.E.k, h.E.Cur
	gone := &Thread{ID: 0x77, emu: h.E}
	gone.gone.Store(true)
	for _, c := range []struct {
		o    any
		want string
	}{
		{&eventObj{manual: true, set: true, name: "ev"}, `event "ev", manual-reset, signaled`},
		{&eventObj{}, "event, auto-reset, not signaled"},
		{&mutexObj{}, "mutex, not owned"},
		{&mutexObj{owner: main, count: 2}, "mutex owned by tid " + uitoa(main.ID) + " of pid " + uitoa(h.E.proc.pid) + " (recursion 2)"},
		{&mutexObj{owner: gone, count: 1, name: "m"}, `mutex "m" owned by tid 119 of pid ` + uitoa(h.E.proc.pid) + " (recursion 1), owner exited (abandoned)"},
		{&semObj{count: 0, max: 5}, "semaphore, count 0 of 5"},
		{&timerObj{}, "waitable timer, not signaled, not armed"},
		{&threadObj{t: gone}, "thread tid 119 of pid " + uitoa(h.E.proc.pid) + ", exited"},
		{&processObj{p: h.E.proc}, "process pid " + uitoa(h.E.proc.pid) + ", not exited"},
		{&processObj{self: true}, "process (the owner of the handle)"},
		{&iocpObj{k: k, q: make([]iocpPacket, 2)}, "I/O completion port, 2 packet(s) queued"},
		{&fileObj{kind: filePipe, pipeW: true}, "pipe, write end"},
		{&fileObj{kind: fileDisk, win: `C:\a.txt`}, `file "C:\\a.txt"`},
		{&regKeyObj{}, "regKey"},
	} {
		if got := k.hangObj(c.o); got != c.want {
			t.Errorf("hangObj(%T) = %q, want %q", c.o, got, c.want)
		}
	}
}

func uitoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v /= 10 {
		b = append([]byte{byte('0' + v%10)}, b...)
	}
	return string(b)
}

// hangFind returns the thread tid of process pid in s.
func hangFind(s *hangSnap, pid, tid uint32) *hdThread {
	for i := range s.Procs {
		if s.Procs[i].PID != pid {
			continue
		}
		for j := range s.Procs[i].Threads {
			if s.Procs[i].Threads[j].TID == tid {
				return &s.Procs[i].Threads[j]
			}
		}
	}
	return nil
}

// A dump taken from another goroutine while the guest thread is blocked in
// a wait shows the call, the waited objects with their handles, and the
// mutex owner; the wait itself is not disturbed.
func TestHangSnapshotBlockedWait(t *testing.T) {
	h := newTestEmu(t)
	e := h.E
	e.proc.markStarted()
	pid, tid := e.proc.pid, e.Cur.ID
	ev := h.call(dK32, "CreateEventW", 0, 0, 0, h.wstr("hd-ev"))
	mx := h.call(dK32, "CreateMutexW", 0, 1, 0) // owned by this thread
	arr := h.alloc(16)
	h.w64(arr, ev)
	h.w64(arr+8, mx)

	// As in a real run, the process's goroutine holds the run lock from here
	// on; the dumper gets in at scheduler boundaries and while it idles.
	e.lockRun()
	res := make(chan *hangSnap, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			s := e.k.hangSnapshot("test", time.Second, 5*time.Second)
			th := hangFind(s, pid, tid)
			if th != nil && strings.HasPrefix(th.State, "blocked in ") || time.Now().After(deadline) {
				res <- s
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	r := h.call(dK32, "WaitForMultipleObjects", 2, arr, 1, 400)
	e.unlockRun()
	if r != waitTimeout {
		t.Fatalf("wait = %#x, want WAIT_TIMEOUT", r)
	}
	s := <-res
	th := hangFind(s, pid, tid)
	if th == nil {
		t.Fatalf("thread not in the dump: %+v", s)
	}
	var b bytes.Buffer
	s.format(&b)
	out := b.String()
	if !strings.HasPrefix(th.State, "blocked in kernel32!WaitForMultipleObjects, timeout in ") ||
		!strings.Contains(th.State, "inside 1 guest callback(s)") { // the harness calls the API through CallGuest
		t.Fatalf("state = %q\n%s", th.State, out)
	}
	if th.RIPSym != "kernel32.dll!WaitForMultipleObjects" || th.RSP == 0 {
		t.Fatalf("rip %#x %q rsp %#x\n%s", th.RIP, th.RIPSym, th.RSP, out)
	}
	owner := "mutex owned by tid " + uitoa(tid) + " of pid " + uitoa(pid) + " (recursion 1)"
	for _, want := range []string{
		"wait: waits for all of 2:",
		"wait: handle " + hx(ev) + `: event "hd-ev", auto-reset, not signaled`,
		"wait: handle " + hx(mx) + ": " + owner,
		"waited objects:\n",
		"  " + owner + "\n    waited on by pid " + uitoa(pid) + " tid " + uitoa(tid) + " (handle " + hx(mx) + ")",
		"last API calls (oldest first): ",
		"kernel32!CreateEventW, kernel32!CreateMutexW, kernel32!WaitForMultipleObjects\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dump lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("dump:\n%s", out)
	}
	if n := e.proc.xp.pauseReq.Load(); n != 0 {
		t.Fatalf("pauseReq = %d after the dumps", n)
	}
	if !bytes.Contains(e.k.hangDump("full"), []byte("goroutines (host):\ngoroutine ")) {
		t.Fatal("no goroutine stacks in the full dump")
	}
}

func hx(v uint64) string {
	const d = "0123456789abcdef"
	s := ""
	for ; v > 0; v >>= 4 {
		s = string(d[v&15]) + s
	}
	return "0x" + s
}

// Blocked in EnterCriticalSection: the owner comes from the section itself.
func TestHangCritSecAndStack(t *testing.T) {
	h := newTestEmu(t)
	e := h.E
	cs := h.alloc(40)
	h.call(dK32, "InitializeCriticalSection", cs)
	if got := e.hangCritSec(cs); got != "critical section "+hx(cs)+", not owned" {
		t.Fatalf("free: %q", got)
	}
	h.call(dK32, "EnterCriticalSection", cs)
	h.call(dK32, "EnterCriticalSection", cs)
	if got, want := e.hangCritSec(cs), "critical section "+hx(cs)+" owned by tid "+uitoa(e.Cur.ID)+" (recursion 2)"; got != want {
		t.Fatalf("owned: %q, want %q", got, want)
	}
	h.w64(cs+16, 0x9990)
	if got := e.hangCritSec(cs); !strings.HasSuffix(got, "owned by tid 39312 (recursion 2), no such thread") {
		t.Fatalf("stray owner: %q", got)
	}
	if got := e.hangCritSec(0x10); got != "critical section 0x10 (unreadable)" {
		t.Fatalf("bad pointer: %q", got)
	}

	// stack scan: module addresses are picked out of the stack, in order
	th := e.Cur
	m := e.modByName["kernel32.dll"]
	if m == nil {
		t.Fatal("kernel32 not loaded")
	}
	sp := th.CPU.R[4]
	h.w64(sp, 0x1234)        // not code
	h.w64(sp+8, m.Base+0x40) // candidate
	h.w64(sp+16, m.Base)     // an image base is data, not a return address
	fr := e.hangStack(th)
	if len(fr) == 0 || fr[0].Off != 8 || fr[0].Addr != m.Base+0x40 || fr[0].Sym == "" {
		t.Fatalf("stack = %+v", fr)
	}
	for _, f := range fr {
		if f.Off == 0 || f.Off == 16 {
			t.Fatalf("non-code slot reported: %+v", f)
		}
	}
	// a wild stack pointer is not followed
	th.CPU.R[4] = 0x10
	if fr := e.hangStack(th); fr != nil {
		t.Fatalf("stack at a bad rsp = %+v", fr)
	}
	th.CPU.R[4] = sp
}

// A process that does not reach a scheduler boundary is reported as busy
// (and stays untouched); one that was never started is not read at all.
func TestHangBusyAndUnstarted(t *testing.T) {
	h := newTestEmu(t)
	e := h.E
	s := e.k.hangSnapshot("t", 10*time.Millisecond, 5*time.Second)
	if len(s.Procs) != 1 || !strings.HasPrefix(s.Procs[0].Note, "not started") || len(s.Procs[0].Threads) != 0 {
		t.Fatalf("unstarted: %+v", s.Procs)
	}
	e.proc.markStarted()
	e.lockRun()
	s = e.k.hangSnapshot("t", 10*time.Millisecond, 5*time.Second)
	_, ok := e.proc.hangProgress(10 * time.Millisecond)
	e.unlockRun()
	if len(s.Procs) != 1 || !strings.HasPrefix(s.Procs[0].Note, "busy: ") || len(s.Procs[0].Threads) != 0 || ok {
		t.Fatalf("busy: %+v ok=%v", s.Procs, ok)
	}
	if n := e.proc.xp.pauseReq.Load(); n != 0 {
		t.Fatalf("pauseReq = %d", n)
	}
	s = e.k.hangSnapshot("t", time.Second, 5*time.Second)
	if len(s.Procs) != 1 || s.Procs[0].Note != "" || len(s.Procs[0].Threads) != 1 ||
		s.Procs[0].Threads[0].State != "runnable, at the call of winemu!__thread_start" || !strings.HasSuffix(s.Procs[0].Image, "test.exe") {
		t.Fatalf("idle: %+v", s.Procs)
	}

	// progress counts API calls and instructions
	n0, ok0 := e.proc.hangProgress(time.Second)
	h.call(dK32, "GetLastError")
	n1, ok1 := e.proc.hangProgress(time.Second)
	if !ok0 || !ok1 || n1 <= n0 {
		t.Fatalf("progress %d -> %d (ok %v %v)", n0, n1, ok0, ok1)
	}
}

func TestHangDetector(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	smp := func(kv ...uint64) map[uint32]hangSample {
		m := map[uint32]hangSample{}
		for i := 0; i < len(kv); i += 2 {
			m[uint32(kv[i])] = hangSample{N: kv[i+1]}
		}
		return m
	}
	busy := func(m map[uint32]hangSample, pid uint32) map[uint32]hangSample {
		m[pid] = hangSample{Busy: true}
		return m
	}
	d := &hangDetector{timeout: 10 * time.Second}
	steps := []struct {
		at   float64
		m    map[uint32]hangSample
		ok   bool
		want bool
		why  string
	}{
		{0, smp(1, 5), true, false, "first sample"},
		{9.9, smp(1, 5), true, false, "not yet"},
		{10, smp(1, 5), true, true, "stalled for the timeout"},
		{11, smp(1, 5), true, false, "reported once"},
		{30, smp(1, 5), true, false, "still once"},
		{31, smp(1, 6), true, false, "progress re-arms"},
		{40.9, smp(1, 6), true, false, "not yet again"},
		{41, smp(1, 6), true, true, "second stall"},
		{42, smp(1, 6, 2, 0), true, false, "new process is progress"},
		{51, smp(1, 6, 2, 0), true, false, "9 s after it"},
		{51.5, smp(1, 6), true, false, "process exit is progress"},
		{60, busy(smp(), 1), true, false, "busy process: nothing new"},
		{61.4, nil, false, false, "no sample: nothing new"},
		{61.5, busy(smp(), 1), true, true, "busy/unsampled for the timeout"},
		{62, smp(1, 6), true, false, "sampled again, same counter: no progress, already reported"},
		{63, smp(1, 7), true, false, "progress"},
		{72.9, nil, false, false, "no sample, not yet"},
		{73, nil, false, true, "no sample for the timeout"},
		{74, busy(smp(), 9), true, false, "other process set"},
	}
	for _, s := range steps {
		if got := d.observe(at(s.at), s.m, s.ok); got != s.want {
			t.Fatalf("t=%v (%s): fire = %v, want %v", s.at, s.why, got, s.want)
		}
	}
}

func TestHangDumpLoop(t *testing.T) {
	sig := make(chan os.Signal)
	tick := make(chan time.Time)
	stop := make(chan struct{})
	dumps := make(chan string, 8)
	n := uint64(0)
	det := &hangDetector{timeout: 3 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		hangDumpLoop(sig, tick, stop, det,
			func() (map[uint32]hangSample, bool) { return map[uint32]hangSample{4: {N: n}}, true },
			func(reason string) { dumps <- reason })
	}()
	recv := func() string {
		t.Helper()
		select {
		case r := <-dumps:
			return r
		case <-time.After(5 * time.Second):
			t.Fatal("no dump")
		}
		return ""
	}
	t0 := time.Unix(50, 0)
	tick <- t0
	tick <- t0.Add(2 * time.Second)
	sig <- syscall.SIGQUIT // a signal dumps at once, stalled or not
	if r := recv(); r != "SIGQUIT" {
		t.Fatalf("signal dump reason %q", r)
	}
	tick <- t0.Add(3 * time.Second) // injected clock: 3 s without progress
	if r := recv(); r != "no guest progress for 3s (WINEMU_HANGDUMP)" {
		t.Fatalf("stall dump reason %q", r)
	}
	tick <- t0.Add(100 * time.Second) // same stall: no second dump
	close(stop)
	<-done
	if len(dumps) != 0 {
		t.Fatalf("extra dump %q", <-dumps)
	}
}

func TestHangConfig(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 0, "30": 30 * time.Second, "0.5": 500 * time.Millisecond} {
		if d, err := parseHangTimeout(v); err != nil || d != want {
			t.Errorf("parseHangTimeout(%q) = %v, %v", v, d, err)
		}
	}
	for _, v := range []string{"0", "-1", "x", "NaN", "1e99"} {
		if d, err := parseHangTimeout(v); err == nil || d != 0 {
			t.Errorf("parseHangTimeout(%q) = %v, %v; want an error", v, d, err)
		}
	}
	for in, want := range map[time.Duration]time.Duration{time.Millisecond: 10 * time.Millisecond, 2 * time.Second: 500 * time.Millisecond, time.Minute: time.Second} {
		if got := hangTickInterval(in); got != want {
			t.Errorf("hangTickInterval(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestHangWrite(t *testing.T) {
	dir := t.TempDir()
	errF, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer errF.Close()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	file := filepath.Join(dir, "dump.txt")
	hangWrite([]byte("one\n"), file, errF)
	hangWrite([]byte("two\n"), file, errF)
	if got := read(file); got != "one\ntwo\n" {
		t.Fatalf("file = %q", got)
	}
	hangWrite([]byte("three\n"), "", errF)
	hangWrite([]byte("four\n"), filepath.Join(dir, "missing", "x"), errF) // falls back to stderr
	got := read(errF.Name())
	if strings.Count(got, "hang dump appended to "+file) != 2 || !strings.Contains(got, "three\n") || !strings.Contains(got, "four\n") || strings.Contains(got, "one") {
		t.Fatalf("stderr = %q", got)
	}
}
