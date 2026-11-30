package win

// Console control events (SetConsoleCtrlHandler, GenerateConsoleCtrlEvent)
// and the host signals that cause them.
//
// Every guest process belongs to a console and to a process group. The root
// process and its children share the session's console unless they are
// created with DETACHED_PROCESS (no console), CREATE_NEW_CONSOLE or
// CREATE_NO_WINDOW (one of their own), or call FreeConsole. An event is
// queued to a process; its scheduler starts a fresh guest thread for it that
// calls the handlers, the last registered first, until one returns TRUE. If
// none does (or there are none) the process ends with
// STATUS_CONTROL_C_EXIT. After CTRL_CLOSE, CTRL_LOGOFF and CTRL_SHUTDOWN the
// process ends in any case. One event of a process is handled at a time.
//
// Host signals, sent to the session's console:
//
//	SIGINT           CTRL_C_EVENT
//	SIGTERM, SIGHUP  CTRL_CLOSE_EVENT; processes that have not ended after
//	                 five seconds (as on Windows) are ended
//	SIGCONT          sets the terminal up again
//
// A guest that does not react can still be ended. The whole session is
// ended (exit status 0x3A, the low byte of STATUS_CONTROL_C_EXIT)
//
//   - by a SIGINT while a process has not finished handling one for a second,
//   - by a SIGINT after the root process has ended,
//   - by the third SIGINT within two seconds,
//   - by a second SIGTERM or SIGHUP, or six seconds after the first.

import (
	"cmp"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"winemu/internal/cpu"
)

const (
	ctrlCEvent        = 0
	ctrlBreakEvent    = 1
	ctrlCloseEvent    = 2
	ctrlLogoffEvent   = 5
	ctrlShutdownEvent = 6

	statusControlCExit = 0xC000013A

	ctrlCloseWait = 5 * time.Second // what a process gets to end after CTRL_CLOSE
	ctrlBusyWait  = time.Second
)

// sessionConsole is the console of the host terminal.
const sessionConsole = 1

// ctrlState is a process's part in console control events; under Kernel.mu.
type ctrlState struct {
	console uint32 // 0: none
	group   uint32 // process group: the id of its first process
	ignoreC bool   // CTRL_C is ignored (SetConsoleCtrlHandler(NULL, TRUE)); inherited

	pend   atomic.Bool // queue is not empty
	queue  []uint32
	thread *Thread   // handles an event now
	since  time.Time // when the oldest unfinished event was sent
	hit    time.Time // when the last event from the host came
}

// inheritConsoleLocked places a new process: with its parent, or as the root.
func (p *Process) inheritConsoleLocked() {
	c := &p.ctrl
	if parent := p.k.procs[p.parent]; parent != nil {
		c.console, c.group, c.ignoreC = parent.ctrl.console, parent.ctrl.group, parent.ctrl.ignoreC
		return
	}
	c.console, c.group = sessionConsole, p.pid
}

// joinConsole acts on the process creation flags.
func (p *Process) joinConsole(flags uint32) {
	const createNewConsole, createNewGroup, createNoWindow, detached = 0x10, 0x200, 0x08000000, 0x8
	k := p.k
	k.mu.Lock()
	defer k.mu.Unlock()
	c := &p.ctrl
	switch {
	case flags&detached != 0:
		c.console = 0
	case flags&(createNewConsole|createNoWindow) != 0:
		c.console = k.newConsoleLocked()
	}
	if flags&createNewConsole != 0 {
		c.group, c.ignoreC = p.pid, false
	} else if flags&createNewGroup != 0 {
		c.group, c.ignoreC = p.pid, true
	}
}

func (k *Kernel) newConsoleLocked() uint32 {
	k.consoles++
	return sessionConsole + k.consoles
}

// console returns the console p is attached to (0: none).
func (p *Process) console() uint32 {
	p.k.mu.Lock()
	defer p.k.mu.Unlock()
	return p.ctrl.console
}

// attachedLocked returns the processes attached to a console, newest first.
func (k *Kernel) attachedLocked(console uint32) (ps []*Process) {
	for _, p := range k.procs {
		if p.ctrl.console == console && !p.exited {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(a, b *Process) int { return cmp.Compare(b.seq, a.seq) })
	return ps
}

// sendCtrlLocked queues an event to p.
func (p *Process) sendCtrlLocked(ev uint32, host bool) {
	c := &p.ctrl
	if ev == ctrlCEvent && c.ignoreC {
		return
	}
	c.queue = append(c.queue, ev)
	c.pend.Store(true)
	if c.since.IsZero() {
		c.since = time.Now()
	}
	if host {
		c.hit = time.Now()
	}
}

// startCtrl acts on the events queued to this process (schedule).
func (e *Emu) startCtrl() {
	c := &e.proc.ctrl
	e.k.mu.Lock()
	if t := c.thread; len(c.queue) == 0 || t != nil && !t.exited {
		c.pend.Store(len(c.queue) > 0)
		e.k.mu.Unlock()
		return
	}
	ev := c.queue[0]
	c.queue = c.queue[1:]
	c.pend.Store(len(c.queue) > 0)
	c.thread = nil
	e.k.mu.Unlock()
	if ev == ctrlCEvent && e.ignoresCtrlC() { // since it was sent
		e.ctrlDone()
		return
	}
	if ev <= ctrlBreakEvent && e.cmdWaits() {
		e.ctrlDone()
		return
	}
	if len(e.con.ctrlHandlers) == 0 {
		panic(processExit{code: statusControlCExit}) // the default handler
	}
	t, err := e.startPoolThread(&ctrlWork{ev: ev, i: len(e.con.ctrlHandlers)})
	if err != nil {
		panic(processExit{code: statusControlCExit})
	}
	t.name = "ctrl"
	e.k.mu.Lock()
	c.thread = t
	e.k.mu.Unlock()
}

// cmdWaits reports whether this is the builtin cmd.exe waiting for a program:
// it leaves Ctrl+C to the program.
func (e *Emu) cmdWaits() bool {
	_, ok := e.threads[0].xop.(*Process)
	return ok && e.isBuiltinCmd(e.exeHost)
}

// ctrlDone records that an event is handled.
func (e *Emu) ctrlDone() {
	e.k.mu.Lock()
	c := &e.proc.ctrl
	c.thread, c.since = nil, time.Time{}
	if len(c.queue) > 0 {
		c.since = time.Now()
	}
	e.k.mu.Unlock()
}

func (e *Emu) ignoresCtrlC() bool {
	e.k.mu.Lock()
	defer e.k.mu.Unlock()
	return e.proc.ctrl.ignoreC
}

// ctrlWork is the thread that calls the handlers for one event.
type ctrlWork struct {
	ev      uint32
	i       int // handlers not called yet
	handled bool
}

func (w *ctrlWork) run(e *Emu) (poolAction, uint64, uint64, uint64) {
	hs := e.con.ctrlHandlers
	w.i = min(w.i, len(hs)) - 1 // a handler may remove handlers
	switch {
	case w.handled && w.ev <= ctrlBreakEvent:
		e.ctrlDone()
		return poolExit, 0, 0, 0
	case w.handled || w.i < 0:
		e.exitProcess(statusControlCExit)
	}
	return poolCall, hs[w.i], uint64(w.ev), 0
}

func (w *ctrlWork) returned(e *Emu) { w.handled = uint32(e.Cur.CPU.R[cpu.RAX]) != 0 }

// awaitsCtrl reports whether an event from the host can make this process go
// on: it has handlers, and a console to get events from.
func (e *Emu) awaitsCtrl() bool {
	return e.con != nil && len(e.con.ctrlHandlers) > 0 && e.proc.console() == sessionConsole
}

// generateCtrl is GenerateConsoleCtrlEvent.
func (e *Emu) generateCtrl(ev, group uint32) uint32 {
	if ev > ctrlBreakEvent {
		return errInvalidParameter
	}
	k := e.k
	k.mu.Lock()
	defer k.mu.Unlock()
	con := e.proc.ctrl.console
	if con == 0 {
		return errInvalidHandle
	}
	ps := k.attachedLocked(con)
	if group != 0 {
		in := func(p *Process) bool { return p.ctrl.group == group }
		if !slices.ContainsFunc(ps, in) { // the id of a process is accepted too
			in = func(p *Process) bool { return p.pid == group }
		}
		ps = slices.DeleteFunc(ps, func(p *Process) bool { return !in(p) })
		if len(ps) == 0 {
			return errInvalidParameter
		}
	}
	for _, p := range ps {
		p.sendCtrlLocked(ev, false)
	}
	return 0
}

// ---------------------------------------------------------------------------
// host signals

// ctrlHost turns host signals into console control events.
type ctrlHost struct {
	k     *Kernel
	force func(code int) // ends the host process
	ints  []time.Time    // the last SIGINTs
	term  bool           // SIGTERM or SIGHUP seen
}

// HandleSignals makes the host signals of the session act as the console
// control events at the top of this file; force must end the host process
// with the given status. The goroutine it starts lives as long as the host
// process.
func (e *Emu) HandleSignals(force func(code int)) {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGCONT}
	if !signal.Ignored(syscall.SIGHUP) { // nohup
		sigs = append(sigs, syscall.SIGHUP)
	}
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, sigs...)
	h := &ctrlHost{k: e.k, force: force}
	go func() {
		for s := range ch {
			h.signal(s, time.Now())
		}
	}()
}

func (h *ctrlHost) signal(s os.Signal, now time.Time) {
	k := h.k
	if s == syscall.SIGCONT {
		for _, in := range k.hostInputs() {
			in.reapply()
		}
		return
	}
	if s == os.Interrupt {
		h.ints = slices.DeleteFunc(h.ints, func(t time.Time) bool { return now.Sub(t) > 2*time.Second })
		h.ints = append(h.ints, now)
		if len(h.ints) >= 3 || k.ctrlStuck(now) {
			h.force(statusControlCExit & 0xFF)
			return
		}
		for _, in := range k.hostInputs() {
			in.abortLines()
		}
		k.hostCtrl(ctrlCEvent)
		return
	}
	if h.term || !k.rootRuns() {
		h.force(statusControlCExit & 0xFF)
		return
	}
	h.term = true
	ps := k.hostCtrl(ctrlCloseEvent)
	time.AfterFunc(ctrlCloseWait, func() {
		for _, p := range ps {
			p.requestKill(statusControlCExit)
		}
	})
	time.AfterFunc(ctrlCloseWait+time.Second, func() { h.force(statusControlCExit & 0xFF) })
}

// hostCtrl sends an event to the processes of the session's console. A root
// process that is not attached to it does not see the event; to CTRL_CLOSE it
// reacts like one without handlers.
func (k *Kernel) hostCtrl(ev uint32) []*Process {
	k.mu.Lock()
	ps := k.attachedLocked(sessionConsole)
	for _, p := range ps {
		p.sendCtrlLocked(ev, true)
	}
	root := k.procs[k.rootPID]
	k.mu.Unlock()
	if root != nil && ev == ctrlCloseEvent && !slices.Contains(ps, root) {
		root.requestKill(statusControlCExit)
	}
	k.notify()
	return ps
}

// ctrlStuck reports whether a SIGINT cannot be left to the guest: nothing
// runs yet or any more, or an earlier event is not handled.
func (k *Kernel) ctrlStuck(now time.Time) bool {
	if !k.rootRuns() {
		return true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.attachedLocked(sessionConsole) {
		c := &p.ctrl
		ended := c.thread != nil && c.thread.gone.Load() && len(c.queue) == 0 // ExitThread in a handler
		if p.started && !ended && !c.since.IsZero() && now.Sub(c.since) >= ctrlBusyWait {
			return true
		}
	}
	return false
}

func (k *Kernel) rootRuns() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	root := k.procs[k.rootPID]
	return root != nil && root.started
}

func (k *Kernel) hostInputs() (ins []*hostInput) {
	k.inputMu.Lock()
	defer k.inputMu.Unlock()
	for _, in := range k.inputs {
		ins = append(ins, in)
	}
	return ins
}

// lingering returns the started processes that got an event from the host
// in the last seconds and have not ended.
func (k *Kernel) lingering() (ps []*Process) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.procs {
		if p.started && !p.exited && time.Since(p.ctrl.hit) < ctrlCloseWait {
			ps = append(ps, p)
		}
	}
	return ps
}

// ---------------------------------------------------------------------------
// API

func (e *Emu) setIgnoreCtrlC(on bool) {
	e.k.mu.Lock()
	e.proc.ctrl.ignoreC = on
	e.k.mu.Unlock()
	e.Mem.W32(e.params+0x18, uint32(b2u(on))) // RTL_USER_PROCESS_PARAMETERS.ConsoleFlags
}

func init() {
	k := dK32
	reg(k, "SetConsoleCtrlHandler", func(e *Emu) uint64 {
		fn, add := e.Arg(0), e.Arg32(1) != 0
		hs := e.con.ctrlHandlers
		switch {
		case fn == 0:
			e.setIgnoreCtrlC(add)
		case add:
			e.con.ctrlHandlers = append(hs, fn)
		default: // the most recent registration
			for i := len(hs) - 1; i >= 0; i-- {
				if hs[i] == fn {
					e.con.ctrlHandlers = slices.Delete(hs, i, i+1)
					return 1
				}
			}
			return e.fail(errInvalidParameter)
		}
		return 1
	})
	reg(k, "GenerateConsoleCtrlEvent", func(e *Emu) uint64 {
		if code := e.generateCtrl(e.Arg32(0), e.Arg32(1)); code != 0 {
			return e.fail(code)
		}
		e.k.notify()
		e.yield()
		return 1
	})
	setConsole := func(e *Emu, c uint32) {
		e.k.mu.Lock()
		e.proc.ctrl.console = c
		e.k.mu.Unlock()
	}
	reg(k, "FreeConsole", func(e *Emu) uint64 {
		if e.proc.console() == 0 {
			return e.fail(errInvalidParameter)
		}
		setConsole(e, 0)
		return 1
	})
	reg(k, "AllocConsole", func(e *Emu) uint64 {
		if e.proc.console() != 0 {
			return e.fail(errAccessDenied)
		}
		e.k.mu.Lock()
		c := e.k.newConsoleLocked()
		e.k.mu.Unlock()
		setConsole(e, c)
		return 1
	})
	reg(k, "AttachConsole", func(e *Emu) uint64 {
		if e.proc.console() != 0 {
			return e.fail(errAccessDenied)
		}
		pid := e.Arg32(0)
		if pid == 0xFFFFFFFF { // ATTACH_PARENT_PROCESS
			pid = e.proc.parent
		}
		p := e.k.process(pid)
		if p == nil {
			return e.fail(errInvalidParameter)
		}
		c := p.console()
		if c == 0 {
			return e.fail(errInvalidHandle)
		}
		setConsole(e, c)
		return 1
	})
	reg(k, "GetConsoleProcessList", func(e *Emu) uint64 {
		list, n := e.Arg(0), e.Arg32(1)
		if list == 0 || n == 0 {
			return e.fail(errInvalidParameter)
		}
		e.k.mu.Lock()
		var ps []*Process
		if c := e.proc.ctrl.console; c != 0 {
			ps = e.k.attachedLocked(c)
		}
		e.k.mu.Unlock()
		if len(ps) == 0 {
			return e.fail(errInvalidHandle)
		}
		if int(n) >= len(ps) {
			for i, p := range ps {
				e.Mem.W32(list+uint64(4*i), p.pid)
			}
		}
		return uint64(len(ps))
	})
}

// ---------------------------------------------------------------------------
// CRT signal() and raise()

const (
	sigINT        = 2
	sigILL        = 4
	sigABRTCompat = 6
	sigFPE        = 8
	sigSEGV       = 11
	sigTERM       = 15
	sigBREAK      = 21
	sigABRT       = 22

	sigErr = ^uint64(0)
)

// crtSignal returns the number signal() keeps the action of sig under.
func crtSignal(sig int) (int, bool) {
	switch sig {
	case sigABRTCompat:
		return sigABRT, true
	case sigINT, sigILL, sigFPE, sigSEGV, sigTERM, sigBREAK, sigABRT:
		return sig, true
	}
	return 0, false
}

// crtCtrlHandler is the control handler signal(SIGINT or SIGBREAK) installs:
// CTRL_C raises SIGINT and every other event SIGBREAK.
func crtCtrlHandler(e *Emu) uint64 {
	sig := sigBREAK
	if e.Arg32(0) == ctrlCEvent {
		sig = sigINT
	}
	switch h := e.crt.signals[sig]; h {
	case 0: // SIG_DFL
		return 0
	case 1: // SIG_IGN
	default:
		e.crt.signals[sig] = 0
		e.CallGuest(h, uint64(sig))
	}
	return 1
}

func init() {
	u := dUcrt + "," + dMsvc
	reg(u, "signal", func(e *Emu) uint64 {
		sig, ok := crtSignal(int(e.ArgI(0)))
		if !ok {
			e.crt.setErrno(einval)
			return sigErr
		}
		if (sig == sigINT || sig == sigBREAK) && !e.crt.ctrlHandler {
			e.crt.ctrlHandler = true
			e.con.ctrlHandlers = append(e.con.ctrlHandlers, e.stub("winemu", "__crt_ctrl_handler", crtCtrlHandler))
		}
		old := e.crt.signals[sig]
		e.crt.signals[sig] = e.Arg(1)
		return old
	})
	reg(u, "raise", func(e *Emu) uint64 {
		sig, ok := crtSignal(int(e.ArgI(0)))
		if !ok {
			e.crt.setErrno(einval)
			return uint64(uint32(0xFFFFFFFF))
		}
		h := e.crt.signals[sig]
		switch {
		case h == 1: // SIG_IGN
			return 0
		case h > 1:
			e.crt.signals[sig] = 0
			e.CallGuest(h, uint64(sig))
			return 0
		}
		e.crt.flushAll()
		e.exitProcess(3)
		return 0
	})
}
