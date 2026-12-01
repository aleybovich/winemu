package win

import (
	"os"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	stdInputHandle  = 0x10
	stdOutputHandle = 0x14
	stdErrorHandle  = 0x18

	pseudoProcess = ^uint64(0)     // GetCurrentProcess()
	pseudoThread  = ^uint64(0) - 1 // GetCurrentThread()
	invalidHandle = ^uint64(0)
)

// Handles is a per-process handle table. Values map to (possibly shared)
// kernel objects. It is locked so other processes may insert into it (handle
// inheritance, DuplicateHandle). ref/unref run outside the table lock.
type Handles struct {
	p       *Process // owner (nil in unit tests of the table)
	mu      sync.Mutex
	m       map[uint64]any
	next    uint64
	inherit map[uint64]bool // HANDLE_FLAG_INHERIT
}

func newHandles() *Handles {
	return &Handles{m: map[uint64]any{}, next: 0x100, inherit: map[uint64]bool{}}
}

func (h *Handles) add(o any) uint64 {
	h.mu.Lock()
	for h.m[h.next] != nil {
		h.next += 4
	}
	v := h.next
	h.next += 4
	h.m[v] = o
	h.mu.Unlock()
	if r, ok := o.(refcounted); ok {
		r.ref()
	}
	return v
}

// set installs o at value v, releasing any object it replaces.
func (h *Handles) set(v uint64, o any) {
	h.mu.Lock()
	old := h.m[v]
	h.m[v] = o
	h.mu.Unlock()
	if r, ok := o.(refcounted); ok {
		r.ref()
	}
	if r, ok := old.(refcounted); ok {
		r.unref()
	}
}

func (h *Handles) get(v uint64) any {
	h.mu.Lock()
	o := h.m[v]
	h.mu.Unlock()
	return o
}

func (h *Handles) close(v uint64) bool {
	h.mu.Lock()
	o, ok := h.m[v]
	if ok {
		delete(h.m, v)
		delete(h.inherit, v)
	}
	dropLocks := false
	fo, isFile := o.(*fileObj)
	if isFile && fo.fcb != nil && fo.fcb.nlocks.Load() != 0 {
		// the locks of a process go with its last handle to the file object
		dropLocks = true
		for _, x := range h.m {
			dropLocks = dropLocks && x != o
		}
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	if dropLocks && h.p != nil && fo.unlockAll(h.p) {
		h.p.k.notify()
	}
	if r, ok := o.(refcounted); ok {
		r.unref()
	}
	return true
}

// setInherit sets or clears HANDLE_FLAG_INHERIT on an existing handle.
func (h *Handles) setInherit(v uint64, on bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.m[v]; !ok {
		return false
	}
	if on {
		h.inherit[v] = true
	} else {
		delete(h.inherit, v)
	}
	return true
}

func (h *Handles) inheritable(v uint64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.inherit[v]
}

// snapshotInheritable returns the inheritable handles (value -> object).
func (h *Handles) snapshotInheritable() map[uint64]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[uint64]any{}
	for v := range h.inherit {
		out[v] = h.m[v]
	}
	return out
}

// closeAll closes every handle (process exit).
func (h *Handles) closeAll() {
	h.mu.Lock()
	objs := make([]any, 0, len(h.m))
	for _, o := range h.m {
		objs = append(objs, o)
	}
	h.m = map[uint64]any{}
	h.inherit = map[uint64]bool{}
	h.mu.Unlock()
	for _, o := range objs {
		if r, ok := o.(refcounted); ok {
			r.unref()
		}
	}
}

func (h *Handles) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.m)
}

type refcounted interface {
	ref()
	unref()
}

// waitable objects. signaled and acquire are called with the kernel lock
// (Kernel.mu) held and must not take it; whoever changes the state of a
// waitable must hold the lock and call Kernel.notify afterwards.
type waitable interface {
	signaled(t *Thread) bool
	acquire(t *Thread)
}

// kname makes a named kernel object refcounted by handles: the name leaves
// the namespace when the last handle is closed. The zero value (unnamed,
// no kernel) is a no-op.
type kname struct {
	k    *Kernel
	key  string
	refs int
}

func (n *kname) ref() {
	if n.k == nil {
		return
	}
	n.k.mu.Lock()
	n.refs++
	n.k.mu.Unlock()
}

func (n *kname) unref() {
	if n.k == nil {
		return
	}
	n.k.mu.Lock()
	n.refs--
	if n.refs <= 0 && n.key != "" {
		delete(n.k.names, n.key)
		n.key = ""
	}
	n.k.mu.Unlock()
}

type eventObj struct {
	kname
	manual bool
	set    bool
	name   string
}

func (o *eventObj) signaled(*Thread) bool { return o.set }
func (o *eventObj) acquire(*Thread) {
	if !o.manual {
		o.set = false
	}
}

type mutexObj struct {
	kname
	owner *Thread
	count int
	name  string
}

func (o *mutexObj) signaled(t *Thread) bool {
	return o.owner == nil || o.owner == t || o.owner.gone.Load() || o.owner.endedFor(t)
}
func (o *mutexObj) acquire(t *Thread) {
	if o.owner != t {
		o.owner = t
		o.count = 0
	}
	o.count++
}

type semObj struct {
	kname
	count, max int64
	name       string
}

func (o *semObj) signaled(*Thread) bool { return o.count > 0 }
func (o *semObj) acquire(*Thread)       { o.count-- }

// threadObj refers to a thread of any process.
type threadObj struct{ t *Thread }

func (o *threadObj) signaled(t *Thread) bool {
	return o.t.gone.Load() || o.t.endedFor(t)
}

// endedFor reports a thread that has ended as far as by is concerned: by ends
// their process.
func (t *Thread) endedFor(by *Thread) bool {
	return by != nil && by != t && by.emu == t.emu && by.emu.ldr.exitThread == by
}

func (o *threadObj) acquire(*Thread) {}

// processObj refers to a process. self (with p == nil) means the process
// that owns the handle.
type processObj struct {
	self bool
	p    *Process
}

func (o *processObj) signaled(*Thread) bool { return o.p != nil && o.p.exited }
func (o *processObj) acquire(*Thread)       {}

type timerObj struct {
	kname
	manual bool
	set    bool
	due    int64 // unix nano
	period int64
	name   string
}

func (o *timerObj) signaled(*Thread) bool {
	if o.set {
		return true
	}
	if o.due != 0 && nowNano() >= o.due {
		o.set = true
		if o.period > 0 {
			o.due += o.period
		} else {
			o.due = 0
		}
		return true
	}
	return false
}
func (o *timerObj) acquire(*Thread) {
	if !o.manual {
		o.set = false
	}
}

// fileObj is an open file, directory, console or pipe.
type fileObj struct {
	f          *os.File
	host       string
	win        string
	kind       int        // fileDisk, fileChar, filePipe
	console    int        // 0 none, 1 input, 2 output
	tty        bool       // a console: the host file is a terminal
	in         *hostInput // console input and host FIFOs (hostinput.go)
	isDir      bool
	link       bool // a symbolic link opened itself (FILE_FLAG_OPEN_REPARSE_POINT); f is nil
	append     bool
	access     uint32
	delClose   bool
	refs       int   // handles and mappings
	hrefs      int   // handles
	pos        int64 // used for directories / emulated
	pipe       *pipeBuf
	pipeW      bool
	pipeNowait atomic.Bool // PIPE_NOWAIT (writes)
	nul        bool
	reg        bool // f is a regular host file (hostRegular at open): direct guest-memory I/O
	dirEnts    []os.FileInfo
	dirPos     int
	dirPat     string // NtQueryDirectoryFile: file name filter of the scan
	ntRoot     string // a directory of the NT namespace: prefix of the names below it
	dirStarted bool

	fcb     *fcb        // share modes and locks (fcb.go); nil for devices and pipes
	share   shareAccess // what this open contributes to fcb
	pending []*fileOp   // overlapped operations in progress (under fileRefMu)
	watch   *dirWatch   // directory change notifications (dirwatch.go; under fileRefMu)

	overlapped bool     // FILE_FLAG_OVERLAPPED
	port       *iocpObj // associated completion port (port, portKey, skipPort: under fileRefMu)
	portKey    uint64
	skipPort   bool // FILE_SKIP_COMPLETION_PORT_ON_SUCCESS

	// fdc (non-nil for regular files opened by createFile) receives f on the
	// last close for reuse by an identical later open (fdcache.go).
	fdc      *fdCache
	fdcHost  string
	fdcFlags int
	openSt   os.FileInfo
}

const (
	fileUnknown = 0
	fileDisk    = 1
	fileChar    = 2
	filePipe    = 3
)

// fileRefMu guards fileObj.refs: handles to one file object may live in the
// tables of several processes (fileObj is copied by value in places, so it
// cannot carry its own mutex).
var fileRefMu sync.Mutex

func (f *fileObj) ref() {
	fileRefMu.Lock()
	f.refs++
	f.hrefs++
	fileRefMu.Unlock()
}

// keep holds f open without a handle (file mappings); drop ends that.
func (f *fileObj) keep() {
	fileRefMu.Lock()
	f.refs++
	fileRefMu.Unlock()
}

func (f *fileObj) drop() {
	fileRefMu.Lock()
	f.refs--
	last := f.refs <= 0
	fileRefMu.Unlock()
	if last {
		f.closeHost()
	}
}

// handlesClosed reports that the last handle of f is closed.
func (f *fileObj) handlesClosed() bool {
	fileRefMu.Lock()
	defer fileRefMu.Unlock()
	return f.hrefs <= 0
}

func (f *fileObj) unref() {
	fileRefMu.Lock()
	f.hrefs--
	cleanup := f.hrefs <= 0
	w := f.watch
	if cleanup {
		f.watch = nil
	}
	fileRefMu.Unlock()
	if cleanup {
		// the open ends with its last handle, even if a mapping goes on
		if w != nil {
			w.stop()
		}
		if f.fcb != nil {
			f.unlockAll(nil)
			f.fcb.undo(f.share)
			f.share = shareAccess{}
			f.fcb = nil
		}
		if f.delClose && f.f != nil && f.console == 0 || f.delClose && f.link {
			hostFdc.forget(f.host)
			os.Remove(f.host)
		}
	}
	f.drop()
}

// closeHost releases the host side of f.
func (f *fileObj) closeHost() {
	if f.pipe != nil {
		f.pipe.closeEnd(f.pipeW)
	}
	if f.f != nil && f.console == 0 {
		if f.fdc != nil && !f.delClose {
			f.fdc.park(f.f, f.fdcHost, f.fdcFlags, f.openSt)
			return
		}
		f.f.Close()
	}
}

// pipeBuf is an anonymous pipe. Kernel pipes (k != nil, CreatePipe/_popen)
// connect processes: their ends live in different handle tables and their
// state changes wake waiters in other processes. A write always puts all its
// data into the pipe, so a reader gets at it whatever the size of the pipe;
// a blocking WriteFile then waits (pipeWrite) until no more than size bytes
// of the pipe up to the end of its data are unread. The C runtime's writes
// and those of winemu itself, which cannot be executed again, do not wait.
type pipeBuf struct {
	mu       sync.Mutex
	k        *Kernel
	data     []byte
	closedW  bool
	closedR  bool
	num      uint64
	size     int
	put, got uint64       // bytes written and read in all
	waiting  []*pipeWrite // writes that wait
}

// pipeWrite is a write that waits; its data ends at position end of the pipe.
type pipeWrite struct {
	p   *pipeBuf
	end uint64
}

// defPipeSize is the size of a pipe created without one.
const defPipeSize = 4096

func newKernelPipe(k *Kernel, size uint32) *pipeBuf { return &pipeBuf{k: k, size: pipeSize(size)} }

func pipeSize(n uint32) int {
	if n == 0 {
		return defPipeSize
	}
	return int(n)
}

// pipeIDs numbers anonymous pipes whose name is asked for.
var pipeIDs atomic.Uint64

// id identifies the pipe in its name.
func (p *pipeBuf) id() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.num == 0 {
		p.num = pipeIDs.Add(1)
	}
	return p.num
}

func (p *pipeBuf) changed() {
	if p.k != nil {
		p.k.notify()
	}
}

// state returns the number of buffered bytes and whether the write end is closed.
func (p *pipeBuf) state() (n int, closedW bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.data), p.closedW
}

// read takes up to len(b) buffered bytes; eof is set when the pipe is empty
// and the write end closed.
func (p *pipeBuf) read(b []byte) (n int, eof bool) {
	p.mu.Lock()
	n = copy(b, p.data)
	p.data = p.data[n:]
	p.got += uint64(n)
	eof = n == 0 && p.closedW
	wake := n > 0 && len(p.waiting) > 0
	p.mu.Unlock()
	if wake {
		p.changed()
	}
	return n, eof
}

// write appends b; it fails when the read end is closed. With wait it returns
// the rest of the write to wait for, if there is one.
func (p *pipeBuf) write(b []byte, wait bool) (w *pipeWrite, ok bool) {
	p.mu.Lock()
	if ok = !p.closedR; ok {
		p.data = append(p.data, b...)
		p.put += uint64(len(b))
		if wait && len(b) > 0 {
			if w = (&pipeWrite{p, p.put}); w.fits() {
				w = nil
			} else {
				p.waiting = append(p.waiting, w)
			}
		}
	}
	p.mu.Unlock()
	if ok {
		p.changed()
	}
	return w, ok
}

// fits reports that w has no more to wait for; the caller holds p.mu.
func (w *pipeWrite) fits() bool { return w.end <= w.p.got+uint64(w.p.size) }

// ready reports that w need not wait any longer.
func (w *pipeWrite) ready() bool {
	p := w.p
	p.mu.Lock()
	defer p.mu.Unlock()
	return w.fits() || p.closedR || p.closedW
}

// finish ends the wait of w, the write of n bytes, and reports whether it got
// through. If it was cancelled or the read end is closed it did not, and what
// is unread of it is taken back.
func (w *pipeWrite) finish(n int, cancelled bool) bool {
	p := w.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting = slices.DeleteFunc(p.waiting, func(o *pipeWrite) bool { return o == w })
	if w.fits() || !cancelled && !p.closedR {
		return true
	}
	from, to := max(w.end-uint64(n), p.got)-p.got, w.end-p.got
	p.data = slices.Delete(p.data, int(from), int(to))
	p.put -= to - from
	for _, o := range p.waiting {
		if o.end > w.end {
			o.end -= to - from
		}
	}
	return false
}

func (p *pipeBuf) closeEnd(writeEnd bool) {
	p.mu.Lock()
	if writeEnd {
		p.closedW = true
	} else {
		p.closedR = true
	}
	p.mu.Unlock()
	p.changed()
}

type regKeyObj struct {
	path string
}
