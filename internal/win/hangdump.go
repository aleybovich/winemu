package win

// Hang dump (docs/multiprocess.md "Hang dump"): a diagnostic picture of
// every guest process and thread of the session - what each thread runs or
// waits for, which objects are waited on and who owns them - followed by
// the host's goroutine stacks. It is written on SIGQUIT (and SIGINFO where
// the host has it), and, with WINEMU_HANGDUMP=<seconds>, when no guest
// thread made progress for that long. The run continues afterwards.
//
// Nothing here runs unless a dump (or, with WINEMU_HANGDUMP, a progress
// sample) is taken. A process's private state (threads, CPU contexts,
// memory, modules) is read only while the process is stopped at a scheduler
// boundary: the dumper takes the process's run lock exactly as a
// cross-process API does (xproc.go), but gives up after a while, since a
// process that never reaches a boundary is precisely what a hang may look
// like; such a process is reported as busy and the goroutine stacks show
// where its goroutine is. Kernel objects are read under the kernel lock.
// The only cost outside a dump is the per-thread ring of the last API
// calls: two plain stores per API call (Emu.hyper).

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"winemu/internal/cpu"
)

const (
	hangRingLen    = 8   // API calls remembered per thread (power of two)
	hangStackSlots = 512 // stack qwords scanned for return addresses
	hangStackHits  = 16  // return-address candidates shown per thread
)

// hangSnap is one dump, collected (hangSnapshot) and then formatted.
type hangSnap struct {
	Reason     string
	When       time.Time
	Procs      []hdProc
	Incomplete string // why the guest part is not complete ("" = it is)
	Goroutines []byte
}

type hdProc struct {
	PID, Parent uint32
	Image       string
	Flags       []string
	Note        string // set when the threads could not be read (or only partly)
	Threads     []hdThread
	Refs        []hdWaitRef
}

type hdThread struct {
	TID      uint32
	Name     string
	State    string
	Exited   bool
	RIP, RSP uint64
	RIPSym   string
	ICount   uint64
	Waits    []string
	Stack    []hdFrame
	Calls    []string // last API calls, oldest first
}

type hdFrame struct {
	Off  uint64 // offset from RSP
	Addr uint64
	Sym  string
}

// hdWaitRef is one "thread waits on object" edge. Key identifies the object
// across processes (the kernel object, or pid+address for objects in guest
// memory).
type hdWaitRef struct {
	Key    any
	Desc   string
	Waiter string
}

type hdCSKey struct {
	pid  uint32
	addr uint64
}

type hdProcInfo struct {
	p                        *Process
	started, exited, blocked bool
}

// tryLockFromOutside is lockFromOutside that gives up after d. On success
// the caller releases with unlockFromOutside.
func (p *Process) tryLockFromOutside(d time.Duration) bool {
	p.xp.pauseReq.Add(1)
	deadline := time.Now().Add(d)
	for !p.xp.runMu.TryLock() {
		if !time.Now().Before(deadline) {
			p.xp.pauseReq.Add(-1)
			return false
		}
		time.Sleep(200 * time.Microsecond)
	}
	return true
}

// hangProcs lists the live processes in pid order.
func (k *Kernel) hangProcs() []hdProcInfo {
	k.mu.Lock()
	ps := make([]hdProcInfo, 0, len(k.procs))
	for _, p := range k.procs {
		ps = append(ps, hdProcInfo{p: p, started: p.started, exited: p.exited, blocked: p.blocked})
	}
	k.mu.Unlock()
	slices.SortFunc(ps, func(a, b hdProcInfo) int { return int(a.p.pid) - int(b.p.pid) })
	return ps
}

// hangSnapshot collects the guest part of a dump. Each process is given
// lockWait to reach a scheduler boundary; the whole collection is abandoned
// after total (a host lock that is never released must not swallow the
// dump: the goroutine stacks are what explains it).
func (k *Kernel) hangSnapshot(reason string, lockWait, total time.Duration) *hangSnap {
	s := &hangSnap{Reason: reason, When: time.Now()}
	var mu sync.Mutex
	var procs []hdProc
	done := make(chan struct{})
	go func() { // ends with the collection; abandoned (still blocked on the host lock) after total
		defer close(done)
		for _, pi := range k.hangProcs() {
			hp := k.hangCollectProc(pi, lockWait)
			mu.Lock()
			procs = append(procs, hp)
			mu.Unlock()
		}
	}()
	t := time.NewTimer(total)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		s.Incomplete = fmt.Sprintf("the guest state could not be collected within %v (a host lock is held: see the goroutines)", total)
	}
	mu.Lock()
	s.Procs = slices.Clone(procs)
	mu.Unlock()
	return s
}

// hangCollectProc reads one process, stopped at a scheduler boundary.
func (k *Kernel) hangCollectProc(pi hdProcInfo, lockWait time.Duration) (out hdProc) {
	p := pi.p
	out = hdProc{PID: p.pid, Parent: p.parent}
	if !pi.started {
		// its Emu is still written by the creating process
		out.Note = "not started (being created, or created suspended and not resumed yet)"
		return out
	}
	if p.killReq.Load() {
		out.Flags = append(out.Flags, "termination requested")
	}
	if pi.blocked {
		out.Flags = append(out.Flags, "every thread waits without a timeout")
	}
	if !p.tryLockFromOutside(lockWait) {
		out.Note = fmt.Sprintf("busy: did not reach a scheduling point within %v (inside one API call or host call; see the goroutines)", lockWait)
		return out
	}
	defer p.unlockFromOutside()
	if _, exited := p.exitStatus(); exited {
		out.Note = "exited"
		return out
	}
	defer func() {
		if r := recover(); r != nil { // best effort: a dump never takes the session down
			out.Note = fmt.Sprintf("incomplete: %v", r)
		}
	}()
	c := p.emu
	out.Image = c.exeWin
	for _, t := range c.threads {
		out.Threads = append(out.Threads, c.hangThread(t, &out.Refs))
	}
	return out
}

// hangProgress returns the process's progress counter: instructions run
// plus API calls made by all its threads. ok is false if the process did
// not reach a scheduler boundary within lockWait.
func (p *Process) hangProgress(lockWait time.Duration) (n uint64, ok bool) {
	if !p.tryLockFromOutside(lockWait) {
		return 0, false
	}
	defer p.unlockFromOutside()
	for _, t := range p.emu.threads {
		if t.CPU != nil {
			n += t.CPU.ICount
		}
		n += t.apiN
	}
	return n, true
}

// hangThread describes one thread of the stopped process c.
func (c *Emu) hangThread(t *Thread, refs *[]hdWaitRef) hdThread {
	th := hdThread{TID: t.ID, Name: t.name}
	if t.exited {
		th.Exited = true
		th.State = fmt.Sprintf("exited (code %#x)", t.exitCode)
		return th
	}
	cp := t.CPU
	if cp == nil {
		th.State = "no CPU context"
		return th
	}
	th.RIP, th.RSP, th.ICount = cp.RIP, cp.R[cpu.RSP], cp.ICount
	th.RIPSym = c.hangSym(th.RIP)
	api := c.hangAPIAt(th.RIP)
	var st string
	switch {
	case t.waiting:
		switch {
		case api == nil:
			st = "blocked in an API call"
		case api.name == "Sleep" || api.name == "SleepEx" || api.name == "NtDelayExecution":
			st = "sleeping in " + api.dll + "!" + api.name
		default:
			st = "blocked in " + api.dll + "!" + api.name
		}
		switch {
		case t.waitTimedOut:
			st += ", timed out (about to resume)"
		case t.waitDeadline.IsZero():
			st += ", no timeout"
		default:
			st += fmt.Sprintf(", timeout in %v", time.Until(t.waitDeadline).Round(time.Millisecond))
		}
		if t.waitHost {
			st += ", waits for host I/O"
		}
	case t.parked:
		st = "parked (its guest callback returned; the calling API resumes)"
	case api != nil:
		st = "runnable, at the call of " + api.dll + "!" + api.name
	default:
		st = "runnable (guest code)"
	}
	if t.suspend > 0 {
		st = fmt.Sprintf("suspended (count %d); %s", t.suspend, st)
	}
	if n := len(t.callFrames); n > 0 {
		st += fmt.Sprintf("; inside %d guest callback(s) made by API calls", n)
	}
	th.State = st
	if t.waiting && api != nil {
		th.Waits = c.hangWaits(t, api, refs)
	}
	th.Stack = c.hangStack(t)
	for i := min(t.apiN, hangRingLen); i > 0; i-- {
		idx := t.apiRing[(t.apiN-i)%hangRingLen]
		if int(idx) < len(c.hle) && c.hle[idx] != nil && c.hle[idx].dll != "winemu" { // not the emulator's own thunks
			th.Calls = append(th.Calls, c.hle[idx].dll+"!"+c.hle[idx].name)
		}
	}
	return th
}

// hangR64 reads a guest qword without faulting.
func (c *Emu) hangR64(a uint64) (uint64, bool) {
	if c.Mem.AccessibleLen(a, 8) < 8 {
		return 0, false
	}
	return c.Mem.R64(a), true
}

// hangAPIAt returns the emulated API whose hypercall instruction is at addr
// (where the RIP of a thread blocked in, or about to make, an API call is).
func (c *Emu) hangAPIAt(addr uint64) *hleEntry {
	if c.Mem.AccessibleLen(addr, 6) < 6 {
		return nil
	}
	b := c.Mem.ReadBytes(addr, 6)
	if b[0] != 0x0F || b[1] != 0x04 {
		return nil
	}
	idx := uint32(b[2]) | uint32(b[3])<<8 | uint32(b[4])<<16 | uint32(b[5])<<24
	if int(idx) >= len(c.hle) {
		return nil
	}
	return c.hle[idx]
}

// hangSym names a code address: module+offset for a native module, the API
// for an emulated one; "" if it is in no module.
func (c *Emu) hangSym(addr uint64) string {
	if m := c.moduleAt(addr); m != nil && m.Native {
		return fmt.Sprintf("%s+%#x", m.Name, addr-m.Base)
	}
	if s := c.symbolize(addr); s != "?" {
		return s
	}
	return ""
}

// hangStack scans the thread's stack for values that point into a module:
// return-address candidates, not an unwound call stack.
func (c *Emu) hangStack(t *Thread) []hdFrame {
	sp := t.CPU.R[cpu.RSP]
	n := uint64(hangStackSlots)
	if t.StackBase > sp && (t.StackBase-sp)/8 < n {
		n = (t.StackBase - sp) / 8
	}
	n = c.Mem.AccessibleLen(sp, 8*n) / 8
	if n == 0 {
		return nil
	}
	b := c.Mem.ReadBytes(sp, int(8*n))
	var out []hdFrame
	for i := uint64(0); i < n && len(out) < hangStackHits; i++ {
		var v uint64
		for j := 7; j >= 0; j-- {
			v = v<<8 | uint64(b[8*i+uint64(j)])
		}
		m := c.moduleAt(v)
		if m == nil || v == m.Base {
			continue
		}
		out = append(out, hdFrame{Off: 8 * i, Addr: v, Sym: c.hangSym(v)})
	}
	return out
}

// hangWaits decodes what a thread blocked in api waits for. A blocked API
// call is re-executed when its wait ends, so the thread's registers and
// stack still hold the call's arguments.
func (c *Emu) hangWaits(t *Thread, api *hleEntry, refs *[]hdWaitRef) []string {
	cp := t.CPU
	arg := func(i int) uint64 {
		switch i {
		case 0:
			return cp.R[cpu.RCX]
		case 1:
			return cp.R[cpu.RDX]
		case 2:
			return cp.R[cpu.R8]
		case 3:
			return cp.R[cpu.R9]
		}
		v, _ := c.hangR64(cp.R[cpu.RSP] + 8 + 8*uint64(i))
		return v
	}
	waiter := fmt.Sprintf("pid %d tid %d", c.proc.pid, t.ID)
	var out []string
	handle := func(h uint64, ref bool) {
		o, desc := c.hangHandle(h)
		out = append(out, fmt.Sprintf("handle %#x: %s", h, desc))
		if ref && o != nil {
			*refs = append(*refs, hdWaitRef{Key: o, Desc: desc, Waiter: fmt.Sprintf("%s (handle %#x)", waiter, h)})
		}
	}
	critSec := func(cs uint64) {
		desc := c.hangCritSec(cs)
		out = append(out, desc)
		*refs = append(*refs, hdWaitRef{Key: hdCSKey{c.proc.pid, cs}, Desc: fmt.Sprintf("pid %d %s", c.proc.pid, desc), Waiter: waiter})
	}
	srw := func(l uint64) {
		if v, ok := c.hangR64(l); ok {
			out = append(out, fmt.Sprintf("SRW lock %#x: state %d (0 free, 1 exclusive, 2n = n shared owners)", l, v))
		} else {
			out = append(out, fmt.Sprintf("SRW lock %#x (unreadable)", l))
		}
	}
	switch name := strings.TrimPrefix(api.name, "Rtl"); name {
	case "Sleep", "SleepEx", "NtDelayExecution":
	case "WaitForSingleObject", "WaitForSingleObjectEx", "NtWaitForSingleObject":
		handle(arg(0), true)
	case "SignalObjectAndWait":
		handle(arg(1), true)
	case "WaitForMultipleObjects", "WaitForMultipleObjectsEx", "MsgWaitForMultipleObjects", "WSAWaitForMultipleEvents":
		n, arr, mode := uint64(uint32(arg(0))), arg(1), "any"
		if uint32(arg(2)) != 0 {
			mode = "all"
		}
		out = append(out, fmt.Sprintf("waits for %s of %d:", mode, n))
		for i := uint64(0); i < min(n, 64); i++ {
			h, ok := c.hangR64(arr + 8*i)
			if !ok {
				out = append(out, fmt.Sprintf("handle array %#x is unreadable", arr))
				break
			}
			handle(h, true)
		}
	case "EnterCriticalSection":
		critSec(arg(0))
	case "SleepConditionVariableCS":
		out = append(out, c.hangCondVar(t, arg(0)))
		critSec(arg(1))
	case "SleepConditionVariableSRW":
		out = append(out, c.hangCondVar(t, arg(0)))
		srw(arg(1))
	case "AcquireSRWLockExclusive", "AcquireSRWLockShared":
		srw(arg(0))
	case "WaitOnAddress":
		out = append(out, fmt.Sprintf("address %#x", arg(0)))
	default:
		// most blocking calls take the object they block on first
		// (ReadFile, recv, accept, GetQueuedCompletionStatus, ...)
		if o, desc := c.hangHandle(arg(0)); o != nil {
			out = append(out, fmt.Sprintf("first argument, handle %#x: %s", arg(0), desc))
		}
	}
	return out
}

func (c *Emu) hangCondVar(t *Thread, cv uint64) string {
	s := fmt.Sprintf("condition variable %#x", cv)
	if w := c.cvByThread[t]; w != nil {
		switch w.phase {
		case 1:
			s += " (waiting to be woken)"
		case 2:
			s += " (woken, reacquiring the lock)"
		}
	}
	return s
}

// hangCritSec describes the CRITICAL_SECTION at cs (OwningThread at +16,
// RecursionCount at +12).
func (c *Emu) hangCritSec(cs uint64) string {
	owner, ok := c.hangR64(cs + 16)
	if !ok {
		return fmt.Sprintf("critical section %#x (unreadable)", cs)
	}
	if owner == 0 {
		return fmt.Sprintf("critical section %#x, not owned", cs)
	}
	s := fmt.Sprintf("critical section %#x owned by tid %d (recursion %d)", cs, owner, c.Mem.R32(cs+12))
	if o := c.threadByID(uint32(owner)); o == nil {
		s += ", no such thread"
	} else if o.exited {
		s += ", owner exited"
	}
	return s
}

// hangHandle resolves a handle of the stopped process c and describes its
// object (nil if the value is not a handle).
func (c *Emu) hangHandle(h uint64) (any, string) {
	switch h {
	case pseudoProcess:
		return nil, "the current process (pseudo handle)"
	case pseudoThread:
		return nil, "the current thread (pseudo handle)"
	}
	o := c.handles.get(h)
	if o == nil {
		return nil, "not an open handle"
	}
	return o, c.k.hangObj(o)
}

// hangObj describes a kernel object: its kind, state and, where it has one,
// its owner.
func (k *Kernel) hangObj(o any) string {
	named := func(s, name string) string {
		if name != "" {
			return fmt.Sprintf("%s %q", s, name)
		}
		return s
	}
	pick := func(b bool, t, f string) string {
		if b {
			return t
		}
		return f
	}
	switch v := o.(type) {
	case *eventObj:
		k.mu.Lock()
		defer k.mu.Unlock()
		return named("event", v.name) + ", " + pick(v.manual, "manual-reset", "auto-reset") + ", " + pick(v.set, "signaled", "not signaled")
	case *mutexObj:
		k.mu.Lock()
		defer k.mu.Unlock()
		s := named("mutex", v.name)
		if v.owner == nil {
			return s + ", not owned"
		}
		s += fmt.Sprintf(" owned by tid %d", v.owner.ID)
		if v.owner.emu != nil && v.owner.emu.proc != nil {
			s += fmt.Sprintf(" of pid %d", v.owner.emu.proc.pid)
		}
		s += fmt.Sprintf(" (recursion %d)", v.count)
		if v.owner.gone.Load() {
			s += ", owner exited (abandoned)"
		}
		return s
	case *semObj:
		k.mu.Lock()
		defer k.mu.Unlock()
		return fmt.Sprintf("%s, count %d of %d", named("semaphore", v.name), v.count, v.max)
	case *timerObj:
		k.mu.Lock()
		defer k.mu.Unlock()
		s := named("waitable timer", v.name) + ", " + pick(v.set, "signaled", "not signaled")
		if v.due != 0 {
			s += fmt.Sprintf(", due in %v", time.Duration(v.due-nowNano()).Round(time.Millisecond))
		} else if !v.set {
			s += ", not armed"
		}
		return s
	case *threadObj:
		if v.t == nil {
			return "thread"
		}
		s := fmt.Sprintf("thread tid %d", v.t.ID)
		if v.t.emu != nil && v.t.emu.proc != nil {
			s += fmt.Sprintf(" of pid %d", v.t.emu.proc.pid)
		}
		return s + ", " + pick(v.t.gone.Load(), "exited", "not exited")
	case *processObj:
		if v.p == nil {
			return "process (the owner of the handle)"
		}
		_, exited := v.p.exitStatus()
		return fmt.Sprintf("process pid %d, %s", v.p.pid, pick(exited, "exited", "not exited"))
	case *iocpObj:
		k.mu.Lock()
		defer k.mu.Unlock()
		return fmt.Sprintf("I/O completion port, %d packet(s) queued", len(v.q))
	case *fileObj:
		kind := "file"
		switch {
		case v.kind == filePipe:
			kind = "pipe, " + pick(v.pipeW, "write end", "read end")
		case v.console == 1:
			kind = "console input"
		case v.console == 2:
			kind = "console output"
		case v.kind == fileChar:
			kind = "character device"
		case v.isDir:
			kind = "directory"
		}
		return named(kind, v.win)
	case *sockObj:
		return "socket"
	default:
		return strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%T", o), "*win."), "Obj")
	}
}

// ---------------------------------------------------------------------------
// formatting

func (s *hangSnap) format(w io.Writer) {
	fmt.Fprintf(w, "=== winemu hang dump: %s, %s, %d guest process(es) ===\n",
		s.Reason, s.When.Format("2006-01-02T15:04:05.000Z07:00"), len(s.Procs))
	if s.Incomplete != "" {
		fmt.Fprintf(w, "INCOMPLETE: %s\n", s.Incomplete)
	}
	type obj struct {
		desc    string
		waiters []string
	}
	var objs []*obj
	byKey := map[any]*obj{}
	for i := range s.Procs {
		p := &s.Procs[i]
		fmt.Fprintf(w, "process pid %d (parent %d)", p.PID, p.Parent)
		if p.Image != "" {
			fmt.Fprintf(w, " image %s", p.Image)
		}
		if len(p.Threads) > 0 {
			live := 0
			for j := range p.Threads {
				if !p.Threads[j].Exited {
					live++
				}
			}
			fmt.Fprintf(w, ": %d thread(s), %d live", len(p.Threads), live)
		}
		for _, f := range p.Flags {
			fmt.Fprintf(w, "; %s", f)
		}
		fmt.Fprintln(w)
		if p.Note != "" {
			fmt.Fprintf(w, "  %s\n", p.Note)
		}
		for j := range p.Threads {
			p.Threads[j].format(w)
		}
		for _, r := range p.Refs {
			o := byKey[r.Key]
			if o == nil {
				o = &obj{desc: r.Desc}
				byKey[r.Key] = o
				objs = append(objs, o)
			}
			o.waiters = append(o.waiters, r.Waiter)
		}
	}
	if len(objs) > 0 {
		fmt.Fprintln(w, "waited objects:")
		for _, o := range objs {
			fmt.Fprintf(w, "  %s\n    waited on by %s\n", o.desc, strings.Join(o.waiters, ", "))
		}
	}
	if len(s.Goroutines) > 0 {
		fmt.Fprintln(w, "goroutines (host):")
		w.Write(s.Goroutines)
		if s.Goroutines[len(s.Goroutines)-1] != '\n' {
			fmt.Fprintln(w)
		}
	}
	fmt.Fprintln(w, "=== end of winemu hang dump ===")
}

func (t *hdThread) format(w io.Writer) {
	fmt.Fprintf(w, "  thread tid %d", t.TID)
	if t.Name != "" {
		fmt.Fprintf(w, " %q", t.Name)
	}
	fmt.Fprintf(w, ": %s\n", t.State)
	if t.Exited {
		return
	}
	fmt.Fprintf(w, "    rip %#x", t.RIP)
	if t.RIPSym != "" {
		fmt.Fprintf(w, " %s", t.RIPSym)
	}
	fmt.Fprintf(w, "  rsp %#x  instructions %d\n", t.RSP, t.ICount)
	for _, l := range t.Waits {
		fmt.Fprintf(w, "    wait: %s\n", l)
	}
	if len(t.Stack) > 0 {
		fmt.Fprintln(w, "    stack (values that point into a module):")
		for _, f := range t.Stack {
			fmt.Fprintf(w, "      [rsp+%#x] %#x %s\n", f.Off, f.Addr, f.Sym)
		}
	}
	if len(t.Calls) > 0 {
		fmt.Fprintf(w, "    last API calls (oldest first): %s\n", strings.Join(t.Calls, ", "))
	}
}

// hangGoroutines returns the stacks of all goroutines.
func hangGoroutines() []byte {
	for n := 1 << 20; ; n *= 2 {
		b := make([]byte, n)
		if m := runtime.Stack(b, true); m < n || n >= 256<<20 {
			return b[:m]
		}
	}
}

// hangDump takes a complete dump and returns its text.
func (k *Kernel) hangDump(reason string) []byte {
	s := k.hangSnapshot(reason, time.Second, 15*time.Second)
	s.Goroutines = hangGoroutines()
	var b bytes.Buffer
	s.format(&b)
	return b.Bytes()
}

// ---------------------------------------------------------------------------
// triggers

// hangSample is one process's progress counter (hangProgress); Busy: the
// process could not be sampled.
type hangSample struct {
	N    uint64
	Busy bool
}

// hangDetector decides when the session has made no progress for timeout.
// It reports a stall once and re-arms when progress is seen again.
type hangDetector struct {
	timeout time.Duration
	last    map[uint32]hangSample
	since   time.Time
	fired   bool
}

// observe takes the sample taken at now (pid -> counter; ok false: no
// sample could be taken, which is no evidence of progress) and reports
// whether a dump is due. Progress is: a process appeared or went away, or
// the counter of a process that could be sampled changed.
func (d *hangDetector) observe(now time.Time, m map[uint32]hangSample, ok bool) bool {
	progress := d.since.IsZero()
	if ok {
		if len(m) != len(d.last) {
			progress = true
		}
		for pid, s := range m {
			old, known := d.last[pid]
			switch {
			case !known:
				progress = true
			case s.Busy:
				m[pid] = old // unchanged as far as anyone can tell
			case s.N != old.N:
				progress = true
			}
		}
		d.last = m
	}
	if progress {
		d.since, d.fired = now, false
		return false
	}
	if d.fired || now.Sub(d.since) < d.timeout {
		return false
	}
	d.fired = true
	return true
}

// hangSampler takes progress samples without ever blocking its caller for
// long: a sample that hangs on a host lock stays pending, and is no progress.
type hangSampler struct {
	k       *Kernel
	wait    time.Duration
	pending chan map[uint32]hangSample
}

func (s *hangSampler) sample() (map[uint32]hangSample, bool) {
	if s.pending == nil {
		ch := make(chan map[uint32]hangSample, 1)
		s.pending = ch
		go func() { // ends with the sample (it can only hang on a host lock that is never released)
			m := map[uint32]hangSample{}
			for _, pi := range s.k.hangProcs() {
				var hs hangSample
				if pi.started {
					n, ok := pi.p.hangProgress(s.wait / 2)
					hs = hangSample{N: n, Busy: !ok}
				}
				m[pi.p.pid] = hs
			}
			ch <- m
		}()
	}
	t := time.NewTimer(s.wait * 4)
	defer t.Stop()
	select {
	case m := <-s.pending:
		s.pending = nil
		return m, true
	case <-t.C:
		return nil, false
	}
}

// hangDumpLoop serves the dump triggers until stop is closed: a dump per
// signal, and one per stall that det reports from the samples taken at
// every tick (tick nil: no stall detection).
func hangDumpLoop(sig <-chan os.Signal, tick <-chan time.Time, stop <-chan struct{}, det *hangDetector,
	sample func() (map[uint32]hangSample, bool), dump func(reason string)) {
	for {
		select {
		case <-stop:
			return
		case s := <-sig:
			dump(hangSignalName(s))
		case now := <-tick:
			m, ok := sample()
			if det.observe(now, m, ok) {
				dump(fmt.Sprintf("no guest progress for %v (WINEMU_HANGDUMP)", det.timeout))
			}
		}
	}
}

func hangSignalName(s os.Signal) string {
	if n, ok := hangSignals[s]; ok {
		return n
	}
	return "signal " + s.String()
}

// parseHangTimeout parses WINEMU_HANGDUMP: a positive number of seconds
// (fractions allowed); "" means off.
func parseHangTimeout(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || !(f > 0) || f > 1e6 {
		return 0, fmt.Errorf("WINEMU_HANGDUMP=%q: want a positive number of seconds", v)
	}
	return time.Duration(f * float64(time.Second)), nil
}

// hangTickInterval is how often progress is sampled for a stall timeout.
func hangTickInterval(timeout time.Duration) time.Duration {
	return min(max(timeout/4, 10*time.Millisecond), time.Second)
}

// hangWrite appends a dump to the file named file, or writes it to stderr
// if there is none or it cannot be opened.
func hangWrite(b []byte, file string, stderr *os.File) {
	if file != "" {
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err == nil {
			_, werr := f.Write(b)
			if cerr := f.Close(); werr == nil && cerr == nil {
				fmt.Fprintf(stderr, "winemu: hang dump appended to %s\n", file)
				return
			}
		}
		fmt.Fprintf(stderr, "winemu: cannot write the hang dump to %s; writing it here\n", file)
	}
	stderr.Write(b)
}

// EnableHangDump installs the hang-dump triggers for e's session (see the
// top of this file): SIGQUIT and, where the host has it, SIGINFO write a
// dump instead of their default action; WINEMU_HANGDUMP=<seconds> also
// writes one when no guest thread made progress for that long. Dumps go to
// the file WINEMU_HANGDUMP_FILE names (appended), else to stderr. The
// goroutine it starts lives as long as the host process.
func (e *Emu) EnableHangDump() {
	k, stderr, file := e.k, e.Opt.Stderr, os.Getenv("WINEMU_HANGDUMP_FILE")
	timeout, err := parseHangTimeout(os.Getenv("WINEMU_HANGDUMP"))
	if err != nil {
		fmt.Fprintf(stderr, "winemu: %v\n", err)
	}
	var sig chan os.Signal
	if len(hangSignals) > 0 {
		sig = make(chan os.Signal, 1)
		for s := range hangSignals {
			signal.Notify(sig, s)
		}
	}
	if sig == nil && timeout == 0 {
		return
	}
	go func() { // owner: the session; ends with the host process
		var tick <-chan time.Time
		det := &hangDetector{timeout: timeout}
		sampler := &hangSampler{k: k}
		if timeout > 0 {
			iv := hangTickInterval(timeout)
			sampler.wait = iv / 2
			t := time.NewTicker(iv)
			defer t.Stop()
			tick = t.C
		}
		hangDumpLoop(sig, tick, nil, det, sampler.sample, func(reason string) {
			hangWrite(k.hangDump(reason), file, stderr)
		})
	}()
}
