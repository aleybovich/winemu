package win

// Cancelling synchronous I/O: a thread that waits inside a blocking read,
// write, lock or connect can be released by CancelSynchronousIo (by thread)
// and CancelIoEx (by handle); the call fails with ERROR_OPERATION_ABORTED.

// blockIO is block for a synchronous I/O operation on obj (ov: its
// OVERLAPPED, if any); host: the host completes it. The re-executed call
// begins with ioCancelled.
func (e *Emu) blockIO(obj any, ov uint64, ready func() bool, host bool) {
	t := e.Cur
	e.block(func() bool { return t.ioCancel || ready() }, infinite)
	t.ioObj, t.ioOv = obj, ov
	if host {
		t.waitHost = true
	}
}

// ioCancelled reports that the operation the current call waited in was
// cancelled; the wait is over then.
func (e *Emu) ioCancelled() bool {
	if t := e.Cur; !t.waiting || !t.ioCancel {
		return false
	}
	e.endWait()
	return true
}

// cancelSyncIO cancels the synchronous operations of this process's threads
// on obj (ov != 0: only that one).
func (e *Emu) cancelSyncIO(obj any, ov uint64) (n int) {
	for _, t := range e.threads {
		if !t.exited && t.waiting && t.ioObj == obj && obj != nil && (ov == 0 || t.ioOv == ov) && !t.ioCancel {
			t.ioCancel = true
			n++
		}
	}
	return n
}

// cancelThreadIO cancels the synchronous operation thread t waits in.
func (e *Emu) cancelThreadIO(t *Thread) (ok bool) {
	e.withProcess(t.emu.proc, func(*Emu) {
		if !t.exited && t.waiting && t.ioObj != nil && !t.ioCancel {
			t.ioCancel, ok = true, true
		}
	})
	e.k.notify()
	return ok
}

func init() {
	reg(dK32, "CancelSynchronousIo", func(e *Emu) uint64 {
		t := e.anyThreadOf(e.Arg(0))
		if t == nil {
			return e.fail(errInvalidHandle)
		}
		if t.gone.Load() || !e.cancelThreadIO(t) {
			return e.fail(errNotFound)
		}
		return 1
	})
	reg(dNt, "NtCancelSynchronousIoFile", func(e *Emu) uint64 {
		t := e.anyThreadOf(e.Arg(0))
		if t == nil {
			return statusInvalidHandle
		}
		iosb := e.Arg(2)
		st := uint64(0)
		if t.gone.Load() || !e.cancelThreadIO(t) {
			st = 0xC0000225 // STATUS_NOT_FOUND
		}
		if iosb != 0 {
			e.Mem.W64(iosb, st)
			e.Mem.W64(iosb+8, 0)
		}
		return st
	})
}
