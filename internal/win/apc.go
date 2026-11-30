package win

// User APCs (QueueUserAPC, I/O completion routines) and alertable waits.
//
// An APC is queued to one thread and runs on it, in order, only while that
// thread is in an alertable wait (SleepEx, WaitFor...Ex, ...) or, if the
// thread has not begun running yet, before its start address is called.
// The wait then ends with WAIT_IO_COMPLETION. The queue is private state of
// the thread's process: another process queues under the run-lock handshake
// (withProcess).

import "slices"

// apcCall is a queued APC: fn(args...).
type apcCall struct {
	fn   uint64
	args []uint64
}

// queueAPC queues fn(args...) to a thread of this process.
func (e *Emu) queueAPC(t *Thread, fn uint64, args ...uint64) {
	t.apcs = append(t.apcs, apcCall{fn, args})
}

// queueUserAPC queues an APC to a thread of any process; it reports false
// for a thread that has ended.
func (e *Emu) queueUserAPC(t *Thread, fn uint64, args ...uint64) bool {
	if t.gone.Load() {
		return false
	}
	ok := false
	e.withProcess(t.emu.proc, func(c *Emu) {
		if !t.exited {
			c.queueAPC(t, fn, args...)
			ok = true
		}
	})
	e.k.notify()
	return ok
}

func (e *Emu) hasAPC(t *Thread) bool { return len(t.apcs) > 0 }

// runAPCs runs the current thread's queued APCs, including those they queue;
// it reports whether any ran.
func (e *Emu) runAPCs() bool {
	t := e.Cur
	ran := false
	for len(t.apcs) > 0 {
		c := t.apcs[0]
		t.apcs = slices.Delete(t.apcs, 0, 1)
		ran = true
		e.unlockedCall(func() { e.CallGuest(c.fn, c.args...) })
	}
	return ran
}

// runAlertAPCs runs the current thread's queued APCs if the wait is
// alertable; it reports whether any ran (the wait then returns
// WAIT_IO_COMPLETION).
func (e *Emu) runAlertAPCs(alertable bool) bool {
	if !alertable || !e.hasAPC(e.Cur) {
		return false
	}
	e.endWaitIf()
	return e.runAPCs()
}

// wakeOnAPC makes a queued APC end the alertable wait the current call just
// parked in (the call is re-executed and runs it).
func (e *Emu) wakeOnAPC(alertable bool) {
	t := e.Cur
	if !alertable || !e.skipRet || !t.waiting {
		return
	}
	inner := t.wait
	t.wait = func() bool { return e.hasAPC(t) || inner != nil && inner() }
}

// alertWait wraps a WaitFor*/SleepEx implementation with alertable-wait
// semantics: queued APCs run and the wait returns WAIT_IO_COMPLETION.
func (e *Emu) alertWait(alertable bool, wait func() uint64) uint64 {
	if e.runAlertAPCs(alertable) {
		return waitIOCompletion
	}
	r := wait()
	e.wakeOnAPC(alertable)
	return r
}

const statusUserAPC = 0xC0

func init() {
	k, n := dK32, dNt
	reg(k, "QueueUserAPC", func(e *Emu) uint64 {
		t := e.anyThreadOf(e.Arg(1))
		if t == nil {
			return e.fail(errInvalidHandle)
		}
		if !e.queueUserAPC(t, e.Arg(0), e.Arg(2)) {
			return e.fail(errGenFailure)
		}
		return 1
	})
	reg(n, "NtQueueApcThread", func(e *Emu) uint64 {
		t := e.anyThreadOf(e.Arg(0))
		if t == nil {
			return statusInvalidHandle
		}
		if !e.queueUserAPC(t, e.Arg(1), e.Arg(2), e.Arg(3), e.Arg(4)) {
			return statusUnsuccessful
		}
		return 0
	})
	reg(n, "NtTestAlert", func(e *Emu) uint64 { e.runAPCs(); return 0 })
}
