//go:build darwin || linux

package win

// I/O completion ports, overlapped results and CancelIo(Ex).
//
// A completion port is a kernel object: its packet queue is guarded by the
// kernel lock and posting notifies every process, so ports work across
// processes. Waits for packets use block (a thread of a process with pending
// overlapped I/O is a host wait anyway, see netEventsActive).

const (
	sizeofOverlappedEntry = 32 // lpCompletionKey, lpOverlapped, Internal, dwNumberOfBytesTransferred
	errAbandonedWait0     = 735
	fileSkipPortOnSuccess = 1
)

// cancelSockIo cancels pending operations on socket h (cancelOps); ok is
// false if h is not a socket.
func (e *Emu) cancelSockIo(h uint64, t *Thread, ov uint64) (n int, ok bool) {
	s, ok := e.handles.get(h).(*sockObj)
	if !ok {
		return 0, false
	}
	s.mu.Lock()
	n = e.cancelOps(s, t, ov)
	s.mu.Unlock()
	return n, true
}

func (e *Emu) iocpArg(i int) *iocpObj {
	o, _ := e.handles.get(e.Arg(i)).(*iocpObj)
	return o
}

// portBound reports an object that cannot be associated with a completion
// port: it is already, or it was not opened for overlapped I/O.
func (e *Emu) portBound(obj any) bool {
	switch o := obj.(type) {
	case *sockObj:
		o.mu.Lock()
		defer o.mu.Unlock()
		return o.ovl.port != nil
	case *npEnd:
		o.k().mu.Lock()
		defer o.k().mu.Unlock()
		return o.port != nil
	case *fileObj:
		p, _, _ := o.completionPort()
		return p != nil || o.f != nil && o.kind == fileDisk && !o.overlapped
	}
	return false
}

// unbindSockPort ends a socket's association with its completion port.
func (e *Emu) unbindSockPort(obj any) {
	if o, ok := obj.(*sockObj); ok {
		o.mu.Lock()
		o.ovl.port, o.ovl.key = nil, 0
		o.mu.Unlock()
	}
}

// bindPort associates obj with port; it returns a Win32 error.
func (e *Emu) bindPort(obj any, port *iocpObj, key uint64) uint32 {
	if e.portBound(obj) {
		return errInvalidParameter
	}
	switch o := obj.(type) {
	case *sockObj:
		o.mu.Lock()
		o.ovl.port, o.ovl.key = port, key
		o.mu.Unlock()
	case *npEnd:
		o.k().mu.Lock()
		o.port, o.key = port, key
		o.k().mu.Unlock()
	case *fileObj:
		fileRefMu.Lock()
		o.port, o.portKey = port, key
		fileRefMu.Unlock()
	}
	return 0
}

func init() {
	k := dK32
	reg(k, "CreateIoCompletionPort", func(e *Emu) uint64 {
		fh, ph, key := e.Arg(0), e.Arg(1), e.Arg(2)
		if fh == invalidHandle {
			if ph != 0 {
				return e.fail(errInvalidParameter)
			}
			return e.handles.add(&iocpObj{k: e.k})
		}
		obj := e.handles.get(fh)
		if obj == nil {
			return e.fail(errInvalidHandle)
		}
		var port *iocpObj
		if ph != 0 {
			if port = e.iocpArg(1); port == nil {
				return e.fail(errInvalidParameter)
			}
		}
		if e.portBound(obj) {
			return e.fail(errInvalidParameter) // a handle opened for overlapped I/O is associated with one port, once
		}
		if port == nil {
			port = &iocpObj{k: e.k}
			ph = e.handles.add(port)
		}
		e.bindPort(obj, port, key)
		return ph
	})
	reg(k, "PostQueuedCompletionStatus", func(e *Emu) uint64 {
		o := e.iocpArg(0)
		if o == nil {
			return e.fail(errInvalidHandle)
		}
		o.post(iocpPacket{n: e.Arg32(1), key: e.Arg(2), ov: e.Arg(3)})
		return 1
	})
	reg(k, "GetQueuedCompletionStatus", func(e *Emu) uint64 {
		nb, kp, op, timeout := e.Arg(1), e.Arg(2), e.Arg(3), e.Arg32(4)
		setOv := func(v uint64) {
			if op != 0 {
				e.Mem.W64(op, v)
			}
		}
		o := e.iocpArg(0)
		if o == nil {
			if e.inWait() { // the port was closed during the wait
				e.endWait()
				setOv(0)
				return e.fail(errAbandonedWait0)
			}
			return e.fail(errInvalidHandle)
		}
		if p := o.take(1); p != nil {
			e.endWaitIf()
			if nb != 0 {
				e.Mem.W32(nb, p[0].n)
			}
			if kp != 0 {
				e.Mem.W64(kp, p[0].key)
			}
			setOv(p[0].ov)
			if code := statusWin32(p[0].st); code != 0 {
				return e.fail(code) // a failed operation: FALSE with *lpOverlapped set
			}
			return 1
		}
		if timeout == 0 || e.inWait() && e.endWait() {
			setOv(0)
			return e.fail(errTimeout258)
		}
		e.block(o.pending, timeout)
		return 0
	})
	reg(k, "GetQueuedCompletionStatusEx", func(e *Emu) uint64 {
		ents, count, removed, timeout, alertable := e.Arg(1), e.Arg32(2), e.Arg(3), e.Arg32(4), e.Arg32(5) != 0
		setRemoved := func(n uint32) {
			if removed != 0 {
				e.Mem.W32(removed, n)
			}
		}
		o := e.iocpArg(0)
		if o == nil {
			if e.inWait() {
				e.endWait()
				setRemoved(0)
				return e.fail(errAbandonedWait0)
			}
			return e.fail(errInvalidHandle)
		}
		if count == 0 || ents == 0 {
			e.endWaitIf()
			return e.fail(errInvalidParameter)
		}
		if ps := o.take(int(count)); ps != nil {
			e.endWaitIf()
			for i, p := range ps {
				a := ents + uint64(i)*sizeofOverlappedEntry
				e.Mem.W64(a, p.key)
				e.Mem.W64(a+8, p.ov)
				e.Mem.W64(a+16, uint64(p.st))
				e.Mem.W64(a+24, uint64(p.n))
			}
			setRemoved(uint32(len(ps)))
			return 1
		}
		if e.runAlertAPCs(alertable) {
			setRemoved(0)
			return e.fail(waitIOCompletion)
		}
		if timeout == 0 || e.inWait() && e.endWait() {
			setRemoved(0)
			return e.fail(errTimeout258)
		}
		e.block(o.pending, timeout)
		e.wakeOnAPC(alertable)
		return 0
	})
	reg(k, "SetFileCompletionNotificationModes", func(e *Emu) uint64 {
		obj := e.handles.get(e.Arg(0))
		if obj == nil {
			return e.fail(errInvalidHandle)
		}
		skip := uint8(e.Arg(1))&fileSkipPortOnSuccess != 0
		switch o := obj.(type) {
		case *sockObj:
			o.mu.Lock()
			o.ovl.skipPort = skip
			o.mu.Unlock()
		case *npEnd:
			o.k().mu.Lock()
			o.skipPort = skip
			o.k().mu.Unlock()
		case *fileObj:
			fileRefMu.Lock()
			o.skipPort = skip
			fileRefMu.Unlock()
		}
		return 1 // FILE_SKIP_SET_EVENT_ON_HANDLE: handles are never signalled by I/O here
	})
	regWS("ws2_32.dll", "WSAGetOverlappedResult", func(e *Emu) uint64 {
		s := e.sockArg(0)
		if s == nil {
			e.endWaitIf()
			return 0
		}
		ov, np, wait, fp := e.Arg(1), e.Arg(2), e.Arg32(3) != 0, e.Arg(4)
		if ov == 0 || np == 0 {
			e.endWaitIf()
			e.SetLastError(wsaEFAULT)
			return 0
		}
		w := uint32(0)
		if wait {
			w = infinite
		}
		st, pending, code := e.ovResult(ov, w, false, true)
		if pending {
			if code != 0 {
				e.SetLastError(code)
			}
			return 0
		}
		e.Mem.W32(np, uint32(e.Mem.R64(ov+8)))
		if fp != 0 {
			e.Mem.W32(fp, e.Mem.R32(ov+16))
		}
		if code := statusWSA(st); code != 0 {
			e.SetLastError(code)
			return 0
		}
		return 1
	})
}
