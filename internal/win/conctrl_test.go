//go:build darwin || linux

package win

import (
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// ctrlTest records the calls of control handlers.
type ctrlTest struct {
	*testEmu
	calls []string
}

func newCtrlTest(h *testEmu) *ctrlTest { return &ctrlTest{testEmu: h} }

// handler registers a control handler that returns r.
func (c *ctrlTest) handler(name string, r uint64) uint64 {
	c.t.Helper()
	fn := c.E.stub("test", "handler "+name, func(e *Emu) uint64 {
		c.calls = append(c.calls, fmt.Sprintf("%s%d", name, e.Arg32(0)))
		return r | 0xABCD_0000_0000_0000 // BOOL: only 32 bits count
	})
	if c.call(dK32, "SetConsoleCtrlHandler", fn, 1) != 1 {
		c.t.Fatal("SetConsoleCtrlHandler")
	}
	return fn
}

func (c *ctrlTest) generate(ev, group uint64) {
	c.t.Helper()
	if c.call(dK32, "GenerateConsoleCtrlEvent", ev, group) != 1 {
		c.t.Fatalf("GenerateConsoleCtrlEvent(%d, %d): %d", ev, group, c.lastError())
	}
}

func (c *ctrlTest) expect(want ...string) {
	c.t.Helper()
	c.call(dK32, "Sleep", 20)
	if !slices.Equal(c.calls, want) {
		c.t.Fatalf("handlers called: %q, want %q", c.calls, want)
	}
	c.calls = nil
}

func TestCtrlHandlers(t *testing.T) {
	c := newCtrlTest(newTestEmu(t))
	c.handler("a", 1)
	c.handler("b", 0)
	fnC := c.handler("c", 0)
	c.generate(0, 0)
	c.expect("c0", "b0", "a0") // last registered first
	c.generate(1, 0)
	c.expect("c1", "b1", "a1")
	c.handler("d", 1) // handles it
	c.generate(0, 0)
	c.generate(1, 0)
	c.expect("d0", "d1")
	// the ignore flag: CTRL_C only, and inherited
	c.call(dK32, "SetConsoleCtrlHandler", 0, 1)
	if c.E.Mem.R32(c.E.params+0x18) != 1 {
		t.Error("ConsoleFlags")
	}
	c.generate(0, 0)
	c.generate(1, 0)
	c.expect("d1")
	if b := sibling(t, c.testEmu); !b.E.ignoresCtrlC() || b.E.Mem.R32(b.E.params+0x18) != 1 {
		t.Error("the ignore flag is not inherited")
	} else {
		b.E.endProcess(0)
	}
	c.call(dK32, "SetConsoleCtrlHandler", 0, 0)
	// a handler that removes others while it runs
	fn := c.E.stub("test", "remover", func(e *Emu) uint64 {
		c.calls = append(c.calls, "remover")
		e.con.ctrlHandlers = e.con.ctrlHandlers[:1]
		return 0
	})
	c.call(dK32, "SetConsoleCtrlHandler", fn, 1)
	c.generate(0, 0)
	c.expect("remover", "a0")
	if c.call(dK32, "SetConsoleCtrlHandler", fnC, 0) != 0 || c.lastError() != errInvalidParameter {
		t.Error("removing an unregistered handler")
	}
	// a fresh thread each time
	var tids []uint64
	tid := c.E.stub("test", "tid", func(e *Emu) uint64 { tids = append(tids, uint64(e.Cur.ID)); return 1 })
	c.call(dK32, "SetConsoleCtrlHandler", tid, 1)
	c.generate(0, 0)
	c.call(dK32, "Sleep", 20)
	c.generate(0, 0)
	c.call(dK32, "Sleep", 20)
	if len(tids) != 2 || tids[0] == tids[1] || tids[0] == c.call(dK32, "GetCurrentThreadId") {
		t.Errorf("handler threads %v", tids)
	}
	// errors
	for _, x := range []struct{ ev, group, code uint64 }{{2, 0, errInvalidParameter}, {0, 0xFFFC, errInvalidParameter}} {
		if c.call(dK32, "GenerateConsoleCtrlEvent", x.ev, x.group) != 0 || uint64(c.lastError()) != x.code {
			t.Errorf("GenerateConsoleCtrlEvent(%d, %#x): err %d", x.ev, x.group, c.lastError())
		}
	}
	// nothing handles it: the default handler ends the process
	c.E.con.ctrlHandlers = nil
	c.handler("z", 0)
	if _, exited, code := c.tryCall(dK32, "GenerateConsoleCtrlEvent", 0, 0); !exited || code != statusControlCExit {
		t.Fatalf("default handler: exited %v, code %#x", exited, code)
	}
	if !slices.Equal(c.calls, []string{"z0"}) {
		t.Errorf("handlers called: %q", c.calls)
	}
}

// Without handlers the process ends at once; CTRL_CLOSE ends it even if a
// handler returns TRUE.
func TestCtrlDefault(t *testing.T) {
	for _, ev := range []uint32{ctrlCEvent, ctrlBreakEvent, ctrlCloseEvent} {
		c := newCtrlTest(newTestEmu(t))
		if ev == ctrlCloseEvent {
			c.handler("h", 1)
		}
		c.E.k.hostCtrl(ev)
		if _, exited, code := c.tryCall(dK32, "Sleep", 1000); !exited || code != statusControlCExit {
			t.Errorf("event %d: exited %v, code %#x", ev, exited, code)
		}
		if ev == ctrlCloseEvent && !slices.Equal(c.calls, []string{"h2"}) {
			t.Errorf("handlers called: %q", c.calls)
		}
	}
}

// run lets a process of the test handle events until its Sleep is over.
func (c *ctrlTest) run(ms uint64) chan bool {
	ch := make(chan bool, 1)
	go func() {
		_, exited, _ := c.tryCall(dK32, "Sleep", ms)
		ch <- exited
	}()
	return ch
}

func TestCtrlGroups(t *testing.T) {
	const newConsole, newGroup, noWindow, detached = 0x10, 0x200, 0x08000000, 0x8
	h := newTestEmu(t)
	mk := func(flags uint32) *ctrlTest {
		b := newCtrlTest(sibling(t, h))
		b.E.proc.joinConsole(flags)
		b.handler("h", 1)
		t.Cleanup(func() { b.E.endProcess(0) })
		return b
	}
	root := newCtrlTest(h)
	root.handler("h", 1)
	same, group, det, own, hidden := mk(0), mk(newGroup), mk(detached), mk(newConsole), mk(noWindow)
	all := []*ctrlTest{root, same, group, det, own, hidden}
	send := func(ev, g uint64) (got []string) {
		t.Helper()
		root.generate(ev, g)
		var wait []chan bool
		for _, p := range all[1:] {
			wait = append(wait, p.run(60))
		}
		root.call(dK32, "Sleep", 60)
		for _, w := range wait {
			<-w
		}
		for i, p := range all {
			for _, c := range p.calls {
				got = append(got, fmt.Sprintf("%d:%s", i, c))
			}
			p.calls = nil
		}
		return got
	}
	for _, x := range []struct {
		ev, group uint64
		want      []string
	}{
		{0, 0, []string{"0:h0", "1:h0"}}, // CTRL_C is disabled in the new group
		{1, 0, []string{"0:h1", "1:h1", "2:h1"}},
		{1, uint64(group.E.proc.pid), []string{"2:h1"}},
		{0, uint64(group.E.proc.pid), nil},
		{1, uint64(h.E.proc.pid), []string{"0:h1", "1:h1"}},
		{1, uint64(same.E.proc.pid), []string{"1:h1"}}, // a process id
	} {
		if got := send(x.ev, x.group); !slices.Equal(got, x.want) {
			t.Errorf("event %d to group %d: %q, want %q", x.ev, x.group, got, x.want)
		}
	}
	// the new group may enable CTRL_C again
	group.call(dK32, "SetConsoleCtrlHandler", 0, 0)
	if got := send(0, uint64(group.E.proc.pid)); !slices.Equal(got, []string{"2:h0"}) {
		t.Errorf("CTRL_C enabled in the group: %q", got)
	}
	// a process of another console cannot be reached, one without a console
	// cannot send
	if root.call(dK32, "GenerateConsoleCtrlEvent", 1, uint64(own.E.proc.pid)) != 0 || root.lastError() != errInvalidParameter {
		t.Errorf("event to another console: err %d", root.lastError())
	}
	if det.call(dK32, "GenerateConsoleCtrlEvent", 1, 0) != 0 || det.lastError() != errInvalidHandle {
		t.Errorf("event without a console: err %d", det.lastError())
	}
	// attaching
	n := h.alloc(64)
	if k := h.call(dK32, "GetConsoleProcessList", n, 8); k != 3 || h.r32(n) != group.E.proc.pid || h.r32(n+8) != h.E.proc.pid {
		t.Errorf("GetConsoleProcessList: %d", k)
	}
	h.w32(n, 0)
	if k := h.call(dK32, "GetConsoleProcessList", n, 2); k != 3 || h.r32(n) != 0 {
		t.Errorf("GetConsoleProcessList, short: %d", k)
	}
	if h.call(dK32, "GetConsoleProcessList", n, 0) != 0 || h.lastError() != errInvalidParameter {
		t.Errorf("GetConsoleProcessList(0): err %d", h.lastError())
	}
	steps := []struct {
		fn   string
		arg  uint64
		ok   uint64
		code uint32
	}{
		{"AllocConsole", 0, 0, errAccessDenied}, {"AttachConsole", uint64(own.E.proc.pid), 0, errAccessDenied},
		{"FreeConsole", 0, 1, 0},
		{"AttachConsole", 0xFFFC, 0, errInvalidParameter}, {"AttachConsole", uint64(det.E.proc.pid), 0, errInvalidHandle},
		{"AttachConsole", uint64(own.E.proc.pid), 1, 0}, {"FreeConsole", 0, 1, 0}, {"AllocConsole", 0, 1, 0},
		{"FreeConsole", 0, 1, 0}, {"AttachConsole", 0xFFFFFFFF, 1, 0},
	}
	for _, s := range steps {
		if r := same.call(dK32, s.fn, s.arg); r != s.ok || r == 0 && same.lastError() != s.code {
			t.Errorf("%s(%#x) = %d, err %d", s.fn, s.arg, r, same.lastError())
		}
	}
	if same.E.proc.console() != sessionConsole {
		t.Error("AttachConsole(ATTACH_PARENT_PROCESS)")
	}
}

func TestCtrlCRTSignal(t *testing.T) {
	c := newCtrlTest(newTestEmu(t))
	sig := func(name string) uint64 {
		return c.E.stub("test", "sig "+name, func(e *Emu) uint64 {
			c.calls = append(c.calls, fmt.Sprintf("%s%d", name, e.Arg32(0)))
			return 0
		})
	}
	a, b := sig("a"), sig("b")
	if c.call(dUcrt, "signal", sigINT, a) != 0 || c.call(dUcrt, "signal", sigINT, b) != a || len(c.E.con.ctrlHandlers) != 1 {
		t.Fatal("signal(SIGINT)")
	}
	c.generate(0, 0)
	c.expect("b2")
	if c.call(dUcrt, "signal", sigINT, 1) != 0 { // reset to the default by the delivery
		t.Error("the action is not reset")
	}
	c.generate(0, 0) // SIG_IGN
	c.expect()
	c.call(dUcrt, "signal", sigBREAK, a)
	c.generate(1, 0)
	c.expect("a21")
	c.call(dUcrt, "signal", sigBREAK, a)
	if c.call(dUcrt, "raise", sigBREAK) != 0 || c.call(dUcrt, "signal", sigBREAK, 1) != 0 {
		t.Error("raise")
	}
	c.expect("a21")
	if c.call(dUcrt, "signal", 3, a) != sigErr || c.r32(c.call(dUcrt, "_errno")) != einval {
		t.Error("signal(3)")
	}
	if uint32(c.call(dUcrt, "raise", 3)) != 0xFFFFFFFF {
		t.Error("raise(3)")
	}
	if c.call(dUcrt, "signal", sigABRTCompat, a) != 0 || c.call(dUcrt, "signal", sigABRT, 0) != a {
		t.Error("SIGABRT_COMPAT")
	}
	// the default action lets the event end the process
	c.call(dUcrt, "signal", sigINT, 0)
	if _, exited, code := c.tryCall(dK32, "GenerateConsoleCtrlEvent", 0, 0); !exited || code != statusControlCExit {
		t.Fatalf("exited %v, code %#x", exited, code)
	}
}

// A process that waits for a control event is not deadlocked.
func TestCtrlWaitIsNoDeadlock(t *testing.T) {
	c := newCtrlTest(newTestEmu(t))
	ev := c.call(dK32, "CreateEventW", 0, 1, 0, 0)
	o := c.E.handles.get(ev).(*eventObj)
	fn := c.E.stub("test", "setter", func(e *Emu) uint64 { e.setEventObj(o, true); return 1 })
	c.call(dK32, "SetConsoleCtrlHandler", fn, 1)
	time.AfterFunc(3*time.Second, func() { c.E.k.hostCtrl(ctrlCEvent) })
	if r, exited, code := c.tryCall(dK32, "WaitForSingleObject", ev, infinite); exited || r != 0 {
		t.Fatalf("wait %#x, exited %v %#x", r, exited, code)
	}
	if strings := c.stderr(); strings != "" {
		t.Error(strings)
	}
}

// When host signals end the session without the guest.
func TestCtrlForce(t *testing.T) {
	now := time.Now()
	after := func(d time.Duration) time.Time { return now.Add(d) }
	type hostTest struct {
		*ctrlTest
		host   *ctrlHost
		forced int
	}
	mk := func(started bool) *hostTest {
		x := &hostTest{ctrlTest: newCtrlTest(newTestEmu(t)), forced: -1}
		x.E.proc.started = started
		x.handler("h", 1)
		x.host = &ctrlHost{k: x.E.k, force: func(code int) { x.forced = code }}
		return x
	}
	// not running yet
	x := mk(false)
	if x.host.signal(os.Interrupt, now); x.forced != 0x3A {
		t.Error("SIGINT before the start")
	}
	x = mk(false)
	if x.host.signal(syscall.SIGTERM, now); x.forced != 0x3A {
		t.Error("SIGTERM before the start")
	}
	// handled ones, far apart
	x = mk(true)
	for i := range 5 {
		x.host.signal(os.Interrupt, after(time.Duration(i)*3*time.Second))
		x.expect("h0")
	}
	if x.forced != -1 {
		t.Error("handled SIGINTs end the session")
	}
	// three within two seconds
	for i := range 3 {
		if x.forced != -1 {
			t.Error("forced early")
		}
		x.host.signal(os.Interrupt, after(time.Hour+time.Duration(i)*900*time.Millisecond))
		if i < 2 {
			x.expect("h0")
		}
	}
	if x.forced != 0x3A {
		t.Error("the third SIGINT")
	}
	// not handled for a second
	x = mk(true)
	x.host.signal(os.Interrupt, time.Now())
	x.host.signal(os.Interrupt, time.Now().Add(ctrlBusyWait/2))
	if x.forced != -1 {
		t.Error("the second SIGINT came soon")
	}
	x = mk(true)
	x.host.signal(os.Interrupt, time.Now())
	if x.host.signal(os.Interrupt, time.Now().Add(ctrlBusyWait+time.Millisecond)); x.forced != 0x3A {
		t.Error("the second SIGINT, the first is not handled")
	}
	// a thread that ended inside its handler does not count
	x = mk(true)
	exit := x.E.stub("test", "exit", func(e *Emu) uint64 { e.exitThread(0); return 0 })
	x.call(dK32, "SetConsoleCtrlHandler", exit, 1)
	x.host.signal(os.Interrupt, time.Now())
	x.expect()
	if x.host.signal(os.Interrupt, time.Now().Add(1900*time.Millisecond)); x.forced != -1 {
		t.Error("ExitThread in a handler")
	}
	x.E.con.ctrlHandlers = x.E.con.ctrlHandlers[:1]
	x.expect("h0") // and the next event is delivered
	// SIGTERM twice
	x = mk(true)
	x.host.signal(syscall.SIGTERM, now)
	if x.forced != -1 {
		t.Error("the first SIGTERM")
	}
	if x.host.signal(syscall.SIGHUP, now); x.forced != 0x3A {
		t.Error("the second SIGTERM / SIGHUP")
	}
	// a detached root is ended
	x = mk(true)
	x.call(dK32, "FreeConsole")
	x.host.signal(syscall.SIGTERM, now)
	if !x.E.proc.killReq.Load() {
		t.Error("SIGTERM, root without a console")
	}
}
