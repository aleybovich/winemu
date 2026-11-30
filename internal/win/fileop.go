package win

// Overlapped operations on file objects that cannot complete at once (byte
// range locks, directory change notifications): a pool thread of the issuing
// process waits for them and indicates their completion.

import "slices"

// fileOp is such an operation. try performs it if it need not wait (commit
// false: only checks); it may take locks, but not fileRefMu. Closing the last
// handle of the file object ends the operation.
type fileOp struct {
	fo      *fileObj
	ov      uint64
	routine uint64
	host    bool // completed by the host: never a deadlock
	try     func(commit bool) (code uint32, n int, block bool)
	// status overrides the NTSTATUS recorded for a completion (or nil)
	status func(code uint32) uint32

	e    *Emu
	t    *Thread
	done bool // under fileRefMu: completed or cancelled
}

func (a *fileOp) finished() bool {
	fileRefMu.Lock()
	defer fileRefMu.Unlock()
	return a.done
}

// claim marks the operation completed; false if somebody else did.
func (a *fileOp) claim() bool {
	fileRefMu.Lock()
	defer fileRefMu.Unlock()
	if a.done {
		return false
	}
	a.done = true
	a.fo.pending = slices.DeleteFunc(a.fo.pending, func(p *fileOp) bool { return p == a })
	return true
}

func (a *fileOp) ready() bool {
	if a.finished() || a.fo.handlesClosed() {
		return true
	}
	_, _, block := a.try(false)
	return !block
}

// run is the pool-thread side.
func (a *fileOp) run(e *Emu) (poolAction, uint64, uint64, uint64) {
	if a.finished() { // cancelled
		e.endWaitIf()
		return poolExit, 0, 0, 0
	}
	code, n, block := uint32(errOperationAborted), 0, false
	if !a.fo.handlesClosed() {
		code, n, block = a.try(true)
	}
	if block {
		if a.host {
			e.blockHost(a.ready, infinite)
		} else {
			e.block(a.ready, infinite)
		}
		return poolBlocked, 0, 0, 0
	}
	e.endWaitIf()
	if a.claim() {
		e.fileOpDone(a, code, n)
	}
	return poolExit, 0, 0, 0
}

func (a *fileOp) returned(*Emu) {}

// fileOpDone indicates the completion of a pending operation.
func (e *Emu) fileOpDone(a *fileOp, code uint32, n int) {
	st := ntStatusOfErr(code)
	if a.status != nil {
		st = a.status(code)
	}
	e.Mem.W64(a.ov+8, uint64(n))
	e.Mem.W64(a.ov, uint64(st))
	if a.routine != 0 {
		e.queueAPC(a.t, a.routine, uint64(code), uint64(n), a.ov)
		e.k.notify()
		return
	}
	e.setEventObj(e.ovEvent(a.ov), true)
	if !a.fo.overlapped || e.Mem.R64(a.ov+24)&1 != 0 {
		return
	}
	if port, key, _ := a.fo.completionPort(); port != nil {
		port.post(iocpPacket{n: uint32(n), key: key, ov: a.ov, st: st})
	}
}

// startFileOp makes a pending: the call fails with ERROR_IO_PENDING (or
// succeeds, when a completion routine reports the outcome).
func (e *Emu) startFileOp(a *fileOp) uint64 {
	a.e, a.t = e, e.Cur
	e.Mem.W64(a.ov, statusPending)
	e.Mem.W64(a.ov+8, 0)
	if a.routine == 0 {
		e.setEventObj(e.ovEvent(a.ov), false)
	}
	fileRefMu.Lock()
	a.fo.pending = append(a.fo.pending, a)
	fileRefMu.Unlock()
	if _, err := e.startPoolThread(a); err != nil {
		a.claim()
		return e.fail(errNotEnoughMemory)
	}
	if a.routine != 0 {
		e.SetLastError(0)
		return 1
	}
	return e.fail(errIOPending)
}

// cancelFileOps cancels this process's pending operations on fo (t != nil:
// only t's; ov != 0: only that one).
func (e *Emu) cancelFileOps(fo *fileObj, t *Thread, ov uint64) (n int) {
	fileRefMu.Lock()
	ops := slices.Clone(fo.pending)
	fileRefMu.Unlock()
	for _, a := range ops {
		if a.e == e && (t == nil || a.t == t) && (ov == 0 || a.ov == ov) && a.claim() {
			e.fileOpDone(a, errOperationAborted, 0)
			n++
		}
	}
	if n > 0 {
		e.k.notify()
	}
	return n
}
