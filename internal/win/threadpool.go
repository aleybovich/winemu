package win

// Thread pool objects (work, timers, waits, I/O, cleanup groups) and timer
// queues. Callbacks run on pool threads (threadpool_wait.go): one per
// submitted work item, and one per timer, wait or I/O object that runs its
// callbacks one after the other. The PTP_* values handed out are the
// addresses of small heap blocks that name the Go objects kept here.

import "time"

// tpState is the thread-pool state of a process (owned by its goroutine).
type tpState struct {
	objs   map[uint64]tpObj
	groups map[uint64][]uint64 // cleanup group -> its objects
	queues map[uint64]bool     // timer queues
}

// tpObj is a thread-pool object.
type tpObj interface {
	// outstanding reports callbacks that run or are queued to run, as seen
	// by a thread that waits for them.
	outstanding(e *Emu) bool
	// cancel drops queued callbacks that have not started.
	cancel(e *Emu)
	// close releases the object; running callbacks finish.
	close(e *Emu)
}

func (e *Emu) tpSt() *tpState {
	if e.tp == nil {
		e.tp = &tpState{objs: map[uint64]tpObj{}, groups: map[uint64][]uint64{}, queues: map[uint64]bool{}}
	}
	return e.tp
}

// tpAdd registers o, in the cleanup group of the callback environment env
// if it has one, and returns its PTP_* value.
func (e *Emu) tpAdd(o tpObj, env uint64) uint64 {
	st := e.tpSt()
	a := e.heapAlloc(32, true)
	st.objs[a] = o
	if env != 0 {
		if g := e.Mem.R64(env + 16); g != 0 { // TP_CALLBACK_ENVIRON.CleanupGroup
			st.groups[g] = append(st.groups[g], a)
		}
	}
	return a
}

func tpGet[T tpObj](e *Emu, a uint64) (o T, ok bool) {
	o, ok = e.tpSt().objs[a].(T)
	return
}

func (e *Emu) tpClose(a uint64) {
	st := e.tpSt()
	if o := st.objs[a]; o != nil {
		o.close(e)
		delete(st.objs, a)
		e.heap.freeBlock(a)
		e.k.notify()
	}
}

// tpWaitFor implements WaitForThreadpool*Callbacks: it blocks the calling
// thread while o has outstanding callbacks.
func (e *Emu) tpWaitFor(o tpObj, cancel bool) uint64 {
	if cancel {
		o.cancel(e)
	}
	if o.outstanding(e) {
		e.block(func() bool { return !o.outstanding(e) }, infinite)
		return 0
	}
	e.endWaitIf()
	return 0
}

// tpInstance is the PTP_CALLBACK_INSTANCE of a callback on t.
func tpInstance(t *Thread) uint64 { return t.StackBase - 0x40 }

// callbackReturned runs the actions registered by the callback that has
// just returned on this thread (SetEventWhenCallbackReturns, ...). False: one
// of them has to wait, the API call is executed again.
func (e *Emu) callbackReturned() bool {
	t := e.Cur
	for len(t.onReturn) > 0 {
		f := t.onReturn[0]
		if !f(e) {
			return false
		}
		t.onReturn = t.onReturn[1:]
	}
	return true
}

// ftWait converts a pool due time (FILETIME; negative: relative) to a time.
func ftWait(v uint64) time.Time {
	if d := int64(v); d < 0 {
		return time.Now().Add(time.Duration(-d) * 100)
	} else if d == 0 {
		return time.Now()
	}
	return filetimeToUnix(v)
}

// msUntil rounds the time to t up to whole milliseconds for e.block.
func msUntil(t time.Time) uint32 {
	d := time.Until(t)
	if d <= 0 {
		return 0
	}
	ms := (d + time.Millisecond - 1) / time.Millisecond
	return uint32(min(int64(ms), infinite-1))
}

// ---------------------------------------------------------------------------
// work

type tpWork struct {
	addr, cb, ctx uint64
	pending       int
}

func (w *tpWork) outstanding(*Emu) bool { return w.pending > 0 }
func (w *tpWork) cancel(*Emu)           {} // every item has its own thread: started when submitted
func (w *tpWork) close(*Emu)            {}

// tpItem is one submitted callback; work is nil for TrySubmitThreadpoolCallback
// and QueueUserWorkItem.
type tpItem struct {
	work    *tpWork
	cb, ctx uint64
	plain   bool // QueueUserWorkItem: callback(ctx)
	done    bool
}

func (i *tpItem) run(*Emu) (poolAction, uint64, uint64, uint64) {
	if i.done {
		return poolExit, 0, 0, 0
	}
	return poolCall, i.cb, 0, 0
}

func (i *tpItem) callArgs(e *Emu) []uint64 {
	if i.plain {
		return []uint64{i.ctx}
	}
	args := []uint64{tpInstance(e.Cur), i.ctx}
	if i.work != nil {
		args = append(args, i.work.addr)
	}
	return args
}

func (i *tpItem) returned(e *Emu) {
	i.done = true
	if i.work != nil {
		i.work.pending--
	}
	e.k.notify()
}

// ---------------------------------------------------------------------------
// timers

// tpTimer is a thread-pool timer or a timer-queue timer.
type tpTimer struct {
	addr, cb, ctx uint64
	queue         uint64 // timer queue (timer-queue timers: callback(ctx, TRUE))
	set           bool
	due           time.Time
	period        time.Duration
	once          bool // WT_EXECUTEONLYONCE
	fired         bool
	gen           int // changes when the settings do
	running       bool
	closed        bool
	thread        *Thread
	onDone        func(*Emu) // run when no callback runs after close
}

func (t *tpTimer) isDue() bool { return t.set && !t.due.After(time.Now()) }

func (t *tpTimer) run(e *Emu) (poolAction, uint64, uint64, uint64) {
	e.endWaitIf()
	if t.closed {
		t.finish(e)
		return poolExit, 0, 0, 0
	}
	if t.isDue() {
		t.fired = true
		switch {
		case t.period <= 0 || t.once:
			t.set = false
		default:
			if t.due = t.due.Add(t.period); t.due.Before(time.Now()) {
				t.due = time.Now()
			}
		}
		t.running = true
		return poolCall, t.cb, t.ctx, 1
	}
	gen := t.gen
	ms := uint32(infinite)
	if t.set {
		ms = msUntil(t.due)
	}
	e.block(func() bool { return t.closed || t.gen != gen || t.isDue() }, ms)
	return poolBlocked, 0, 0, 0
}

func (t *tpTimer) callArgs(e *Emu) []uint64 {
	if t.queue != 0 {
		return []uint64{t.ctx, 1} // TimerOrWaitFired is always TRUE for timers
	}
	return []uint64{tpInstance(e.Cur), t.ctx, t.addr}
}

func (t *tpTimer) returned(e *Emu) {
	t.running = false
	e.k.notify()
}

// finish runs onDone (once): no callback runs any more.
func (t *tpTimer) finish(e *Emu) {
	if f := t.onDone; f != nil {
		t.onDone = nil
		f(e)
	}
}

func (t *tpTimer) outstanding(e *Emu) bool {
	return t.running && t.thread != e.Cur || !t.closed && t.isDue()
}

func (t *tpTimer) cancel(*Emu) {
	if t.isDue() {
		if t.period > 0 {
			t.due = time.Now().Add(t.period)
		} else {
			t.set = false
		}
		t.gen++
	}
}

func (t *tpTimer) close(e *Emu) {
	t.closed, t.set = true, false
	e.k.notify()
}

// arm sets or (set false) stops the timer; it reports whether it was set.
func (t *tpTimer) arm(e *Emu, set bool, due time.Time, period time.Duration) (was, ok bool) {
	was = t.set
	t.set, t.due, t.period = set, due, period
	t.gen++
	if set && t.thread == nil {
		th, err := e.startPoolThread(t)
		if err != nil {
			t.set = false
			return was, false
		}
		t.thread = th
	}
	e.k.notify()
	return was, true
}

// ---------------------------------------------------------------------------
// waits

type tpWaitObj struct {
	addr, cb, ctx uint64
	obj           waitable // nil: not set
	timed         bool
	due           time.Time
	gen           int
	result        uint64
	running       bool
	closed        bool
	thread        *Thread
}

func (w *tpWaitObj) run(e *Emu) (poolAction, uint64, uint64, uint64) {
	e.endWaitIf()
	if w.closed {
		return poolExit, 0, 0, 0
	}
	t, k := e.Cur, e.k
	ms := uint32(infinite)
	var hint time.Time
	if w.obj != nil {
		k.mu.Lock()
		sig := w.obj.signaled(t)
		if sig {
			w.obj.acquire(t)
		} else if tm, ok := w.obj.(*timerObj); ok && tm.due != 0 {
			hint = time.Unix(0, tm.due)
		}
		k.mu.Unlock()
		if sig || w.timed && !w.due.After(time.Now()) {
			w.obj = nil // one callback per SetThreadpoolWait
			w.result = waitObject0
			if !sig {
				w.result = waitTimeout
			}
			w.running = true
			return poolCall, w.cb, 0, 0
		}
		if w.timed {
			ms = msUntil(w.due)
		}
	}
	gen := w.gen
	e.block(func() bool {
		if w.closed || w.gen != gen {
			return true
		}
		if w.obj == nil {
			return false
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		return w.obj.signaled(t)
	}, ms)
	t.waitHint = hint
	t.waitHost = w.obj != nil && hostSignaled(w.obj)
	return poolBlocked, 0, 0, 0
}

func (w *tpWaitObj) callArgs(e *Emu) []uint64 {
	return []uint64{tpInstance(e.Cur), w.ctx, w.addr, w.result}
}

func (w *tpWaitObj) returned(e *Emu) {
	w.running = false
	e.k.notify()
}

func (w *tpWaitObj) outstanding(e *Emu) bool { return w.running && w.thread != e.Cur }
func (w *tpWaitObj) cancel(*Emu)             {}
func (w *tpWaitObj) close(e *Emu) {
	w.closed, w.obj = true, nil
	e.k.notify()
}

// ---------------------------------------------------------------------------
// I/O

// tpIO runs the callbacks of a CreateThreadpoolIo object or (bind) of a
// handle given to BindIoCompletionCallback.
type tpIO struct {
	addr, cb, ctx uint64
	bind          bool
	port          *iocpObj
	expect        int // StartThreadpoolIo calls without completion yet
	pkt           iocpPacket
	running       bool
	closed        bool
	thread        *Thread
}

func (o *tpIO) run(e *Emu) (poolAction, uint64, uint64, uint64) {
	e.endWaitIf()
	if ps := o.port.take(1); ps != nil {
		o.pkt = ps[0]
		if o.expect > 0 {
			o.expect--
		}
		if !o.closed || o.bind {
			o.running = true
			return poolCall, o.cb, 0, 0
		}
	}
	if o.closed {
		return poolExit, 0, 0, 0
	}
	e.block(func() bool { return o.closed || o.port.pending() }, infinite)
	return poolBlocked, 0, 0, 0
}

func (o *tpIO) callArgs(e *Emu) []uint64 {
	code := uint64(statusWin32(o.pkt.st))
	if o.bind {
		return []uint64{code, uint64(o.pkt.n), o.pkt.ov}
	}
	return []uint64{tpInstance(e.Cur), o.ctx, o.pkt.ov, code, uint64(o.pkt.n), o.addr}
}

func (o *tpIO) returned(e *Emu) {
	o.running = false
	e.k.notify()
}

func (o *tpIO) outstanding(e *Emu) bool {
	return o.running && o.thread != e.Cur || !o.closed && (o.expect > 0 || o.port.pending())
}

func (o *tpIO) cancel(*Emu) {
	if n := len(o.port.take(1 << 30)); n < o.expect {
		o.expect -= n
	} else {
		o.expect = 0
	}
}

func (o *tpIO) close(e *Emu) {
	o.closed = true
	e.k.notify()
}

// newTPIO binds handle h to a new I/O object.
func (e *Emu) newTPIO(h uint64, o *tpIO) uint32 {
	obj := e.handles.get(h)
	if obj == nil {
		return errInvalidHandle
	}
	o.port = &iocpObj{k: e.k}
	if code := e.bindPort(obj, o.port, 0); code != 0 {
		return code
	}
	t, err := e.startPoolThread(o)
	if err != nil {
		return errNotEnoughMemory
	}
	o.thread = t
	return 0
}

// ---------------------------------------------------------------------------

// deleteQueueTimer implements DeleteTimerQueueTimer (ce: completion event,
// 0: none, invalidHandle: wait for a running callback).
func (e *Emu) deleteQueueTimer(a, ce uint64) uint64 {
	t, ok := tpGet[*tpTimer](e, a)
	if !ok || t.queue == 0 {
		e.endWaitIf()
		return e.fail(errInvalidHandle)
	}
	var ev *eventObj
	if ce != 0 && ce != invalidHandle {
		if ev, ok = e.handles.get(ce).(*eventObj); !ok {
			return e.fail(errInvalidHandle)
		}
	}
	t.set = false
	t.gen++
	busy := t.running && t.thread != e.Cur
	if ce == invalidHandle && busy {
		e.block(func() bool { return !t.running }, infinite)
		return 0
	}
	e.endWaitIf()
	if ev != nil {
		t.onDone = func(e *Emu) { e.setEventObj(ev, true) }
	}
	started := t.thread != nil
	running := t.running
	e.tpClose(a)
	if !started {
		t.finish(e)
	}
	if running && ce != invalidHandle { // also from the callback itself
		return e.fail(errIOPending)
	}
	return 1
}

// deleteTimerQueue implements DeleteTimerQueue(Ex).
func (e *Emu) deleteTimerQueue(q, ce uint64) uint64 {
	st := e.tpSt()
	if !st.queues[q] {
		e.endWaitIf()
		return e.fail(errInvalidHandle)
	}
	var timers []*tpTimer
	for _, o := range st.objs {
		if t, ok := o.(*tpTimer); ok && t.queue == q {
			timers = append(timers, t)
			t.set = false
			t.gen++
		}
	}
	busy := func() bool {
		for _, t := range timers {
			if t.running && t.thread != e.Cur {
				return true
			}
		}
		return false
	}
	if ce == invalidHandle && busy() {
		e.block(func() bool { return !busy() }, infinite)
		return 0
	}
	e.endWaitIf()
	for _, t := range timers {
		e.tpClose(t.addr)
	}
	delete(st.queues, q)
	e.heap.freeBlock(q)
	if ce != 0 && ce != invalidHandle {
		if ev, ok := e.handles.get(ce).(*eventObj); ok {
			if busy() { // signalled when the last running callback has returned
				left := 0
				for _, t := range timers {
					if t.running {
						left++
					}
				}
				for _, t := range timers {
					if t.running {
						t.onDone = func(e *Emu) {
							if left--; left == 0 {
								e.setEventObj(ev, true)
							}
						}
					}
				}
				return e.fail(errIOPending)
			}
			e.setEventObj(ev, true)
		}
	}
	return 1
}

func init() {
	k := dK32
	reg(k, "QueueUserWorkItem", func(e *Emu) uint64 {
		if _, err := e.startPoolThread(&tpItem{cb: e.Arg(0), ctx: e.Arg(1), plain: true}); err != nil {
			return e.fail(errNotEnoughMemory)
		}
		return 1
	})
	reg(k, "CreateThreadpoolWork", func(e *Emu) uint64 {
		w := &tpWork{cb: e.Arg(0), ctx: e.Arg(1)}
		w.addr = e.tpAdd(w, e.Arg(2))
		return w.addr
	})
	reg(k, "SubmitThreadpoolWork", func(e *Emu) uint64 {
		w, ok := tpGet[*tpWork](e, e.Arg(0))
		if !ok {
			return 0
		}
		if _, err := e.startPoolThread(&tpItem{work: w, cb: w.cb, ctx: w.ctx}); err == nil {
			w.pending++
		}
		return 0
	})
	reg(k, "TrySubmitThreadpoolCallback", func(e *Emu) uint64 {
		if _, err := e.startPoolThread(&tpItem{cb: e.Arg(0), ctx: e.Arg(1)}); err != nil {
			return e.fail(errNotEnoughMemory)
		}
		return 1
	})
	for _, kind := range []string{"Work", "Timer", "Wait", "Io"} {
		reg(k, "WaitForThreadpool"+kind+"Callbacks", func(e *Emu) uint64 {
			if o := e.tpSt().objs[e.Arg(0)]; o != nil {
				return e.tpWaitFor(o, e.Arg32(1) != 0)
			}
			e.endWaitIf()
			return 0
		})
		reg(k, "CloseThreadpool"+kind, func(e *Emu) uint64 { e.tpClose(e.Arg(0)); return 0 })
	}
	reg(k, "CreateThreadpool", func(e *Emu) uint64 { return e.heapAlloc(16, true) })
	reg(k, "CloseThreadpool", func(e *Emu) uint64 { return 0 })
	reg(k, "SetThreadpoolThreadMaximum", retZero)
	reg(k, "SetThreadpoolThreadMinimum", retTrue)
	reg(k, "CreateThreadpoolCleanupGroup", func(e *Emu) uint64 {
		g := e.heapAlloc(16, true)
		e.tpSt().groups[g] = nil
		return g
	})
	reg(k, "CloseThreadpoolCleanupGroup", func(e *Emu) uint64 { delete(e.tpSt().groups, e.Arg(0)); return 0 })
	reg(k, "CloseThreadpoolCleanupGroupMembers", func(e *Emu) uint64 {
		st, g, cancel := e.tpSt(), e.Arg(0), e.Arg32(1) != 0
		busy := func() bool {
			for _, a := range st.groups[g] {
				if o := st.objs[a]; o != nil && o.outstanding(e) {
					return true
				}
			}
			return false
		}
		if cancel {
			for _, a := range st.groups[g] {
				if o := st.objs[a]; o != nil {
					o.cancel(e)
				}
			}
		}
		if busy() {
			e.block(func() bool { return !busy() }, infinite)
			return 0
		}
		e.endWaitIf()
		for _, a := range st.groups[g] {
			e.tpClose(a)
		}
		st.groups[g] = nil
		return 0
	})

	// timers
	reg(k, "CreateThreadpoolTimer", func(e *Emu) uint64 {
		t := &tpTimer{cb: e.Arg(0), ctx: e.Arg(1)}
		t.addr = e.tpAdd(t, e.Arg(2))
		return t.addr
	})
	setTimer := func(e *Emu) (was bool) {
		t, ok := tpGet[*tpTimer](e, e.Arg(0))
		if !ok {
			return false
		}
		if p := e.Arg(1); p == 0 {
			was, _ = t.arm(e, false, time.Time{}, 0)
		} else {
			was, _ = t.arm(e, true, ftWait(e.Mem.R64(p)), time.Duration(e.Arg32(2))*time.Millisecond)
		}
		return was
	}
	reg(k, "SetThreadpoolTimer", func(e *Emu) uint64 { setTimer(e); return 0 })
	reg(k, "SetThreadpoolTimerEx", func(e *Emu) uint64 { return b2u(setTimer(e)) })
	reg(k, "IsThreadpoolTimerSet", func(e *Emu) uint64 {
		t, ok := tpGet[*tpTimer](e, e.Arg(0))
		return b2u(ok && t.set)
	})

	// waits
	reg(k, "CreateThreadpoolWait", func(e *Emu) uint64 {
		w := &tpWaitObj{cb: e.Arg(0), ctx: e.Arg(1)}
		w.addr = e.tpAdd(w, e.Arg(2))
		return w.addr
	})
	setWait := func(e *Emu) (was bool) {
		w, ok := tpGet[*tpWaitObj](e, e.Arg(0))
		if !ok {
			return false
		}
		was = w.obj != nil
		w.obj, w.timed = nil, false
		if h := e.Arg(1); h != 0 {
			if w.obj = e.waitableOf(h); w.obj == nil {
				e.SetLastError(errInvalidHandle)
			}
			if p := e.Arg(2); p != 0 {
				w.timed, w.due = true, ftWait(e.Mem.R64(p))
			}
		}
		w.gen++
		if w.obj != nil && w.thread == nil {
			th, err := e.startPoolThread(w)
			if err != nil {
				w.obj = nil
				return was
			}
			w.thread = th
		}
		e.k.notify()
		return was
	}
	reg(k, "SetThreadpoolWait", func(e *Emu) uint64 { setWait(e); return 0 })
	reg(k, "SetThreadpoolWaitEx", func(e *Emu) uint64 { return b2u(setWait(e)) })

	// I/O
	reg(k, "CreateThreadpoolIo", func(e *Emu) uint64 {
		o := &tpIO{cb: e.Arg(1), ctx: e.Arg(2)}
		if code := e.newTPIO(e.Arg(0), o); code != 0 {
			return e.fail(code)
		}
		o.addr = e.tpAdd(o, e.Arg(3))
		return o.addr
	})
	reg(k, "StartThreadpoolIo", func(e *Emu) uint64 {
		if o, ok := tpGet[*tpIO](e, e.Arg(0)); ok {
			o.expect++
		}
		return 0
	})
	reg(k, "CancelThreadpoolIo", func(e *Emu) uint64 {
		if o, ok := tpGet[*tpIO](e, e.Arg(0)); ok && o.expect > 0 {
			o.expect--
			e.k.notify()
		}
		return 0
	})
	reg(k, "BindIoCompletionCallback", func(e *Emu) uint64 {
		if code := e.newTPIO(e.Arg(0), &tpIO{cb: e.Arg(1), bind: true}); code != 0 {
			return e.fail(code)
		}
		return 1
	})

	// callback instances
	whenReturned := func(name string, f func(e *Emu, arg, arg2 uint64)) {
		reg(k, name, func(e *Emu) uint64 {
			a, b := e.Arg(1), e.Arg(2)
			e.Cur.onReturn = append(e.Cur.onReturn, func(e *Emu) bool { f(e, a, b); return true })
			return 0
		})
	}
	whenReturned("SetEventWhenCallbackReturns", func(e *Emu, h, _ uint64) { e.signal(h) })
	whenReturned("ReleaseMutexWhenCallbackReturns", func(e *Emu, h, _ uint64) { e.signal(h) })
	whenReturned("LeaveCriticalSectionWhenCallbackReturns", func(e *Emu, cs, _ uint64) { e.csLeave(cs) })
	reg(k, "FreeLibraryWhenCallbackReturns", func(e *Emu) uint64 {
		h := e.Arg(1)
		e.Cur.onReturn = append(e.Cur.onReturn, func(e *Emu) bool {
			if !e.ldrEnter() {
				return false
			}
			defer e.ldrLeave(e.Cur)
			e.freeModule(h)
			return true
		})
		return 0
	})
	whenReturned("ReleaseSemaphoreWhenCallbackReturns", func(e *Emu, h, n uint64) {
		for range uint32(n) {
			e.signal(h)
		}
	})
	reg(k, "CallbackMayRunLong", retTrue) // every callback has its own thread
	reg(k, "DisassociateCurrentThreadFromCallback", retZero)

	// timer queues
	reg(k, "CreateTimerQueue", func(e *Emu) uint64 {
		q := e.heapAlloc(16, true)
		e.tpSt().queues[q] = true
		return q
	})
	const defaultQueue = 1 // TimerQueue argument NULL
	queueArg := func(e *Emu) (uint64, bool) {
		if q := e.Arg(0); q != 0 {
			return q, e.tpSt().queues[q]
		}
		return defaultQueue, true
	}
	armQueue := func(e *Emu, t *tpTimer, due, period uint32) bool {
		_, ok := t.arm(e, due != infinite, time.Now().Add(time.Duration(due)*time.Millisecond), time.Duration(period)*time.Millisecond)
		return ok
	}
	reg(k, "CreateTimerQueueTimer", func(e *Emu) uint64 {
		out, cb, ctx := e.Arg(0), e.Arg(2), e.Arg(3)
		if out == 0 || cb == 0 {
			return e.fail(errInvalidParameter)
		}
		q := e.Arg(1)
		if q == 0 {
			q = defaultQueue
		} else if !e.tpSt().queues[q] {
			return e.fail(errInvalidHandle)
		}
		t := &tpTimer{cb: cb, ctx: ctx, queue: q, once: e.Arg32(6)&wtExecuteOnlyOnce != 0}
		t.addr = e.tpAdd(t, 0)
		if !armQueue(e, t, e.Arg32(4), e.Arg32(5)) {
			e.tpClose(t.addr)
			return e.fail(errNotEnoughMemory)
		}
		e.Mem.W64(out, t.addr)
		return 1
	})
	reg(k, "ChangeTimerQueueTimer", func(e *Emu) uint64 {
		q, ok := queueArg(e)
		t, tok := tpGet[*tpTimer](e, e.Arg(1))
		if !ok || !tok || t.queue != q {
			return e.fail(errInvalidHandle)
		}
		if t.fired && (t.once || t.period <= 0) {
			return 1 // an expired one-shot timer is not updated
		}
		if !armQueue(e, t, e.Arg32(2), e.Arg32(3)) {
			return e.fail(errNotEnoughMemory)
		}
		return 1
	})
	reg(k, "DeleteTimerQueueTimer", func(e *Emu) uint64 {
		q, ok := queueArg(e)
		t, tok := tpGet[*tpTimer](e, e.Arg(1))
		if !ok || !tok || t.queue != q {
			e.endWaitIf()
			return e.fail(errInvalidHandle)
		}
		return e.deleteQueueTimer(e.Arg(1), e.Arg(2))
	})
	reg(k, "DeleteTimerQueue", func(e *Emu) uint64 { return e.deleteTimerQueue(e.Arg(0), 0) })
	reg(k, "DeleteTimerQueueEx", func(e *Emu) uint64 { return e.deleteTimerQueue(e.Arg(0), e.Arg(1)) })
}
