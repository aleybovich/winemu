package win

// ReadFile, WriteFile and their Ex forms on files, anonymous pipes, devices
// and consoles (named pipes: namedpipe.go). Transfers on these complete
// before the call returns; with an OVERLAPPED the completion is reported the
// way Windows reports an operation that completed at once: OVERLAPPED
// written and its event set, and on a handle opened with
// FILE_FLAG_OVERLAPPED a packet on its completion port (not after
// FILE_SKIP_COMPLETION_PORT_ON_SUCCESS or with the event's low bit set), or
// the completion routine queued to the calling thread.

import (
	"io"

	"winemu/internal/cpu"
)

// ioCall holds the arguments of one transfer.
type ioCall struct {
	buf     uint64
	n       uint32
	count   uint64 // lpNumberOfBytes...
	ov      uint64
	routine uint64 // ReadFileEx / WriteFileEx completion routine
	nt      *ntIO  // NtReadFile / NtWriteFile (then ov is 0)
}

// ntIO is the completion side of a native transfer.
type ntIO struct {
	iosb, event, apc, ctx uint64
	hasOff                bool
	off                   int64
}

// offset is the file offset of the transfer, offCurrent if it has none.
func (e *Emu) ioOffset(c *ioCall) int64 {
	switch {
	case c.ov != 0:
		return e.ovOffset(c.ov)
	case c.nt != nil && c.nt.hasOff:
		return c.nt.off
	}
	return offCurrent
}

// special file offsets
const (
	offAppend  = -1 // FILE_WRITE_TO_END_OF_FILE
	offCurrent = -2 // FILE_USE_FILE_POINTER_POSITION
)

func (e *Emu) ovOffset(ov uint64) int64 {
	return int64(e.Mem.R32(ov+16)) | int64(e.Mem.R32(ov+20))<<32
}

// ioDone reports the outcome of a transfer of got bytes that has ended.
func (e *Emu) ioDone(fo *fileObj, c ioCall, code uint32, got int) uint64 {
	if c.count != 0 {
		e.Mem.W32(c.count, uint32(got))
	}
	if c.ov != 0 {
		e.Mem.W64(c.ov+8, uint64(got))
		e.Mem.W64(c.ov, uint64(ntStatusOfErr(code)))
	}
	if code != 0 {
		return e.fail(code)
	}
	if c.ov != 0 || c.nt != nil {
		e.ioCompleted(fo, c, got)
	}
	return 1
}

// ioCompleted indicates a successful transfer with an OVERLAPPED.
func (e *Emu) ioCompleted(fo *fileObj, c ioCall, got int) {
	if nt := c.nt; nt != nil {
		port, key, skip := fo.completionPort()
		if !fo.overlapped || skip {
			port = nil
		}
		e.ntCompleted(nt, e.Cur, statusSuccess, got, port, key)
		return
	}
	if c.routine != 0 {
		e.SetLastError(0)
		e.queueAPC(e.Cur, c.routine, 0, uint64(got), c.ov)
		return
	}
	e.setEventObj(e.ovEvent(c.ov), true)
	if !fo.overlapped || e.Mem.R64(c.ov+24)&1 != 0 {
		return
	}
	if port, key, skip := fo.completionPort(); port != nil && !skip {
		port.post(iocpPacket{n: uint32(got), key: key, ov: c.ov})
	}
}

// ntCompleted indicates the end of a native transfer issued by t.
func (e *Emu) ntCompleted(nt *ntIO, t *Thread, st uint32, n int, port *iocpObj, key uint64) {
	e.Mem.W64(nt.iosb, uint64(st))
	e.Mem.W64(nt.iosb+8, uint64(n))
	if o, ok := e.handles.get(nt.event).(*eventObj); ok && nt.event != 0 {
		e.setEventObj(o, true)
	}
	switch {
	case nt.apc != 0:
		e.queueAPC(t, nt.apc, nt.ctx, nt.iosb, 0)
		e.k.notify()
	case port != nil && nt.ctx != 0:
		port.post(iocpPacket{n: uint32(n), key: key, ov: nt.ctx, st: st})
	}
}

// completionPort returns the port fo is associated with.
func (f *fileObj) completionPort() (port *iocpObj, key uint64, skip bool) {
	fileRefMu.Lock()
	defer fileRefMu.Unlock()
	return f.port, f.portKey, f.skipPort
}

// lockedOut reports whether a transfer of n bytes at fo's position violates
// a byte-range lock.
func (e *Emu) lockedOut(fo *fileObj, n uint32, write bool) bool {
	if fo.f == nil {
		return false
	}
	whence := io.SeekCurrent
	if write && fo.append {
		whence = io.SeekEnd
	}
	pos, err := fo.f.Seek(0, whence)
	return err == nil && fo.lockedOut(e.proc, uint64(pos), uint64(n), write)
}

func (e *Emu) readFile(h uint64, c ioCall) uint64 {
	if x := e.npEndOf(h); x != nil {
		return e.npRead(x, c)
	}
	fo := e.fileObj(h)
	buf, n := c.buf, c.n
	if c.count != 0 {
		e.Mem.W32(c.count, 0)
	}
	if fo == nil {
		return e.fail(errInvalidHandle)
	}
	if (c.ov != 0 || c.nt != nil) && fo.f != nil && fo.console == 0 {
		if off := e.ioOffset(&c); off != offCurrent {
			fo.f.Seek(off, io.SeekStart)
		}
	}
	ovID := c.ov
	if c.nt != nil {
		ovID = c.nt.iosb
	}
	if fo.in == nil && e.ioCancelled() {
		return e.ioDone(fo, c, errOperationAborted, 0)
	}
	if e.blockOnEmptyPipe(fo, ovID) {
		return 0
	}
	if fo.fcb != nil && fo.fcb.nlocks.Load() != 0 && e.lockedOut(fo, n, false) {
		return e.ioDone(fo, c, errLockViolation, 0)
	}
	var got int
	var err error
	if n > 0 && n <= maxDirectRead && regularFile(fo) && e.Mem.CanAccess(buf, uint64(n)) {
		// straight into guest memory; an unmapped buffer takes the
		// staging path below, which faults after the read as before
		got = e.Mem.WriteFunc(buf, int(n), func(p []byte) int {
			if err != nil {
				return 0
			}
			var k int
			k, err = fo.f.Read(p)
			return k
		})
	} else {
		var tmp []byte
		if fo.in != nil {
			e.crt.flushStd()
			var parked bool
			if tmp, err, parked = e.hostFileRead(fo, int(n), ovID); parked {
				return 0
			}
			got = len(tmp)
		} else {
			tmp = make([]byte, n)
			got, err = e.fileRead(fo, tmp)
		}
		if got > 0 {
			e.Mem.Write(buf, tmp[:got])
		}
	}
	code := uint32(0)
	switch {
	case err == errIOAborted:
		code = errOperationAborted
	case err == errCtrlAbort: // succeeds without data; the error says why
		r := e.ioDone(fo, c, 0, 0)
		e.SetLastError(errOperationAborted)
		return r
	case err == io.ErrClosedPipe:
		code = errBrokenPipe
	case err != nil && err != io.EOF && got == 0:
		code = winErr(err)
	case c.ov != 0 && got == 0 && n > 0 && (fo.nul || regularFile(fo)):
		code = errHandleEOF // with an OVERLAPPED the end of the file is an error
	case c.nt != nil && got == 0 && n > 0:
		code = errHandleEOF // NtReadFile always reports it
	}
	return e.ioDone(fo, c, code, got)
}

func (e *Emu) writeFile(h uint64, c ioCall) uint64 {
	if x := e.npEndOf(h); x != nil {
		return e.npWrite(x, c)
	}
	fo := e.fileObj(h)
	buf, n := c.buf, c.n
	if c.count != 0 {
		e.Mem.W32(c.count, 0)
	}
	if w := e.Cur.pipeW; w != nil {
		e.Cur.pipeW = nil
		if e.inWait() { // executed again
			return e.pipeWritten(fo, w, c)
		}
	}
	if fo == nil {
		return e.fail(errInvalidHandle)
	}
	if fo.pipe != nil {
		return e.pipeWrite(fo, c)
	}
	if fo.console == 2 {
		e.crt.flushStd()
	}
	if (c.ov != 0 || c.nt != nil) && fo.f != nil && fo.console == 0 {
		switch off := e.ioOffset(&c); off {
		case offAppend:
			fo.f.Seek(0, io.SeekEnd)
		case offCurrent:
		default:
			fo.f.Seek(off, io.SeekStart)
		}
	}
	if fo.fcb != nil && fo.fcb.nlocks.Load() != 0 && e.lockedOut(fo, n, true) {
		return e.ioDone(fo, c, errLockViolation, 0)
	}
	var got int
	var err error
	if n > 0 && regularFile(fo) && e.Mem.CanAccess(buf, uint64(n)) {
		// straight from guest memory (fileWrite for a regular file); an
		// unmapped buffer takes the staging path, which faults before
		// writing anything as before
		if fo.append {
			fo.f.Seek(0, io.SeekEnd)
		}
		got = e.Mem.ReadFunc(buf, int(n), func(p []byte) int {
			var k int
			k, err = fo.f.Write(p)
			return k
		})
	} else {
		got, err = e.fileWrite(fo, e.Mem.ReadBytes(buf, int(n)))
	}
	code := uint32(0)
	switch {
	case err == io.ErrClosedPipe:
		code = errBrokenPipe
	case err != nil:
		code = winErr(err)
	}
	return e.ioDone(fo, c, code, got)
}

// pipeWrite writes to an anonymous pipe; the thread waits for what does not
// fit into it.
func (e *Emu) pipeWrite(fo *fileObj, c ioCall) uint64 {
	w, ok := fo.pipe.write(e.Mem.ReadBytes(c.buf, int(c.n)), e.waitsForPipe(fo))
	if !ok {
		return e.ioDone(fo, c, errBrokenPipe, 0)
	}
	if w == nil {
		return e.ioDone(fo, c, 0, int(c.n))
	}
	ov := c.ov
	if c.nt != nil {
		ov = c.nt.iosb
	}
	e.blockIO(fo, ov, w.ready, false)
	e.Cur.pipeW = w
	return 0
}

// pipeWriteCRT writes to an anonymous pipe for the C runtime, whose calls
// cannot be executed again: the thread waits after the call (writeWait).
func (e *Emu) pipeWriteCRT(fo *fileObj, b []byte) (int, error) {
	w, ok := fo.pipe.write(b, e.waitsForPipe(fo))
	if !ok {
		return 0, io.ErrClosedPipe
	}
	if w != nil {
		if o := e.Cur.wrote; o != nil {
			o.finish(0, false)
		}
		e.Cur.wrote = w
	}
	return len(b), nil
}

// waitsForPipe reports whether a write to the pipe fo may wait. The thread
// that ends the process does not: all others stand still until it has ended.
func (e *Emu) waitsForPipe(fo *fileObj) bool {
	return !fo.pipeNowait.Load() && e.ldr.exitThread != e.Cur
}

// writeWait returns the builtin that a CRT call which has written to a pipe
// returns through. The result of the call stays in RAX.
func (e *Emu) writeWait() uint64 {
	return e.stub("winemu", "__write_wait", func(e *Emu) uint64 {
		t := e.Cur
		if w := t.wrote; w != nil {
			if !w.ready() {
				e.block(w.ready, infinite)
				return 0
			}
			w.finish(0, false)
			t.wrote = nil
		}
		return t.CPU.R[cpu.RAX]
	})
}

// pipeWritten ends the write w that waited.
func (e *Emu) pipeWritten(fo *fileObj, w *pipeWrite, c ioCall) uint64 {
	cancelled := e.ioCancelled()
	e.endWaitIf()
	done := w.finish(int(c.n), cancelled)
	switch {
	case fo == nil: // closed meanwhile
		return e.fail(errInvalidHandle)
	case done:
		return e.ioDone(fo, c, 0, int(c.n))
	case cancelled:
		return e.ioDone(fo, c, errOperationAborted, 0)
	}
	return e.ioDone(fo, c, errBrokenPipe, 0)
}

// fileIOEx checks the arguments of ReadFileEx and WriteFileEx: an OVERLAPPED
// is required, and a handle bound to a completion port takes no routine.
func (e *Emu) fileIOEx(h, ov uint64) uint32 {
	if ov == 0 {
		return errInvalidParameter
	}
	switch o := e.handles.get(h).(type) {
	case *fileObj:
		if port, _, _ := o.completionPort(); port != nil {
			return errInvalidParameter
		}
	case *npEnd:
		o.k().mu.Lock()
		defer o.k().mu.Unlock()
		if o.port != nil {
			return errInvalidParameter
		}
	}
	return 0
}

func init() {
	k := dK32
	reg(k, "ReadFile", func(e *Emu) uint64 {
		return e.readFile(e.Arg(0), ioCall{buf: e.Arg(1), n: e.Arg32(2), count: e.Arg(3), ov: e.Arg(4)})
	})
	reg(k, "WriteFile", func(e *Emu) uint64 {
		return e.writeFile(e.Arg(0), ioCall{buf: e.Arg(1), n: e.Arg32(2), count: e.Arg(3), ov: e.Arg(4)})
	})
	reg(k, "ReadFileEx", func(e *Emu) uint64 {
		if code := e.fileIOEx(e.Arg(0), e.Arg(3)); code != 0 {
			return e.fail(code)
		}
		return e.readFile(e.Arg(0), ioCall{buf: e.Arg(1), n: e.Arg32(2), ov: e.Arg(3), routine: e.Arg(4)})
	})
	reg(k, "WriteFileEx", func(e *Emu) uint64 {
		if code := e.fileIOEx(e.Arg(0), e.Arg(3)); code != 0 {
			return e.fail(code)
		}
		return e.writeFile(e.Arg(0), ioCall{buf: e.Arg(1), n: e.Arg32(2), ov: e.Arg(3), routine: e.Arg(4)})
	})
}
