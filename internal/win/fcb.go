package win

// Per-file state shared by the open handles of a session: share modes and
// byte-range locks. Files are identified by device and inode, so every path
// and link to a file shares one fcb. Only guest handles take part: files
// that other host programs have open are not seen, and the emulator takes no
// host locks.

import (
	"os"
	"sync"
	"sync/atomic"
)

const (
	fileShareRead   = 1
	fileShareWrite  = 2
	fileShareDelete = 4
	fileShareAll    = fileShareRead | fileShareWrite | fileShareDelete

	accessDelete     = 0x10000
	accessMaxAllowed = 0x02000000
	fileExecute      = 0x20
	genericExecute   = 0x20000000

	errLockViolation    = 33
	errInvalidLockRange = 307
	errNotLocked        = 158
)

// fcbTable holds the fcbs of the files that guest handles have open.
type fcbTable struct {
	mu sync.Mutex
	m  map[dirID]*fcb
}

type fcb struct {
	tab  *fcbTable
	id   dirID
	refs int // file objects

	// share accounting (IoCheckShareAccess), under tab.mu
	opens, readers, writers, deleters int
	shareR, shareW, shareD            int

	nlocks atomic.Int32 // len(locks): checked without the mutex by every read and write
	locks  []byteLock   // under tab.mu
}

// shareAccess is what one open contributes.
type shareAccess struct {
	read, write, del    bool
	shR, shW, shD, used bool
}

type byteLock struct {
	fo       *fileObj
	p        *Process
	off, end uint64 // [off, end)
	excl     bool
}

func newShareAccess(access, share uint32) shareAccess {
	a := shareAccess{
		read:  access&(genericRead|genericAll|genericExecute|fileReadData|fileExecute|accessMaxAllowed) != 0,
		write: access&(genericWrite|genericAll|fileWriteData|fileAppendData|accessMaxAllowed) != 0,
		del:   access&(accessDelete|genericAll|accessMaxAllowed) != 0,
		shR:   share&fileShareRead != 0, shW: share&fileShareWrite != 0, shD: share&fileShareDelete != 0,
	}
	a.used = a.read || a.write || a.del // an open for attributes only conflicts with nothing
	return a
}

// conflicts reports a sharing violation between a new open and the others.
func (f *fcb) conflicts(a shareAccess) bool {
	if !a.used {
		return false
	}
	return a.read && f.shareR < f.opens || a.write && f.shareW < f.opens || a.del && f.shareD < f.opens ||
		f.readers > 0 && !a.shR || f.writers > 0 && !a.shW || f.deleters > 0 && !a.shD
}

func (f *fcb) count(a shareAccess, d int) {
	if !a.used {
		return
	}
	add := func(n *int, on bool) {
		if on {
			*n += d
		}
	}
	f.opens += d
	add(&f.readers, a.read)
	add(&f.writers, a.write)
	add(&f.deleters, a.del)
	add(&f.shareR, a.shR)
	add(&f.shareW, a.shW)
	add(&f.shareD, a.shD)
}

// open registers an open of the file st describes; it returns nil for a
// sharing violation. The caller attaches the fcb to its file object or
// calls undo.
func (t *fcbTable) open(st os.FileInfo, a shareAccess) (*fcb, bool) {
	id, ok := dirIDOf(st)
	if !ok {
		return nil, true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.m[id]
	if f == nil {
		if t.m == nil {
			t.m = map[dirID]*fcb{}
		}
		f = &fcb{tab: t, id: id}
	}
	if f.conflicts(a) {
		return nil, false
	}
	f.count(a, 1)
	f.refs++
	t.m[id] = f
	return f, true
}

// undo takes back an open.
func (f *fcb) undo(a shareAccess) {
	if f == nil {
		return
	}
	f.tab.mu.Lock()
	f.count(a, -1)
	f.release()
	f.tab.mu.Unlock()
}

// release drops a file object's reference (tab.mu held).
func (f *fcb) release() {
	if f.refs--; f.refs == 0 && f.tab.m[f.id] == f {
		delete(f.tab.m, f.id)
	}
}

// check reports whether an operation that opens the file at host for access
// for a moment (delete, rename, copy) would be refused.
func (t *fcbTable) check(host string, access, share uint32) bool {
	st, err := os.Lstat(host)
	if err != nil {
		return false
	}
	id, ok := dirIDOf(st)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.m[id]
	return f != nil && f.conflicts(newShareAccess(access, share))
}

// ---------------------------------------------------------------------------
// byte-range locks

func overlaps(a, b, c, d uint64) bool { return a < d && c < b }

// lockRange converts a lock's offset and length to [off, end).
func lockRange(off, n uint64) (end uint64, ok bool) {
	end = off + n
	return end, end >= off
}

// tryLock grants a lock if nothing conflicts (commit false: only checks).
func (fo *fileObj) tryLock(p *Process, off, end uint64, excl, commit bool) bool {
	f := fo.fcb
	f.tab.mu.Lock()
	defer f.tab.mu.Unlock()
	for _, l := range f.locks {
		if !overlaps(l.off, l.end, off, end) || !l.excl && !excl {
			continue
		}
		if !excl && l.fo == fo && l.p == p {
			continue // a shared lock over the caller's own exclusive one
		}
		return false
	}
	if commit {
		f.locks = append(f.locks, byteLock{fo, p, off, end, excl})
		f.nlocks.Store(int32(len(f.locks)))
	}
	return true
}

// unlock releases the lock on exactly [off, end), an exclusive one first.
func (fo *fileObj) unlock(p *Process, off, end uint64) bool {
	f := fo.fcb
	f.tab.mu.Lock()
	defer f.tab.mu.Unlock()
	at := -1
	for i, l := range f.locks {
		if l.fo == fo && l.p == p && l.off == off && l.end == end && (at < 0 || l.excl) {
			if at = i; l.excl {
				break
			}
		}
	}
	if at < 0 {
		return false
	}
	f.locks = append(f.locks[:at:at], f.locks[at+1:]...)
	f.nlocks.Store(int32(len(f.locks)))
	return true
}

// unlockAll releases every lock of fo (p != nil: only p's); it reports
// whether there were any.
func (fo *fileObj) unlockAll(p *Process) bool {
	f := fo.fcb
	if f == nil || f.nlocks.Load() == 0 {
		return false
	}
	f.tab.mu.Lock()
	defer f.tab.mu.Unlock()
	var keep []byteLock
	for _, l := range f.locks {
		if l.fo != fo || p != nil && l.p != p {
			keep = append(keep, l)
		}
	}
	found := len(keep) != len(f.locks)
	f.locks = keep
	f.nlocks.Store(int32(len(keep)))
	return found
}

// lockedOut reports whether a transfer of n bytes at off runs into a lock:
// reads into another owner's exclusive lock, writes into any other owner's
// lock or into a shared lock of their own.
func (fo *fileObj) lockedOut(p *Process, off, n uint64, write bool) bool {
	f := fo.fcb
	if f == nil || f.nlocks.Load() == 0 || n == 0 {
		return false
	}
	f.tab.mu.Lock()
	defer f.tab.mu.Unlock()
	mine := false
	for _, l := range f.locks {
		if !overlaps(l.off, l.end, off, off+n) {
			continue
		}
		own := l.fo == fo && l.p == p
		switch {
		case own && l.excl:
			mine = true
		case own && write: // own shared lock
		case own:
		case l.excl || write:
			return true
		}
	}
	if !write || mine {
		return false
	}
	for _, l := range f.locks {
		if l.fo == fo && l.p == p && !l.excl && overlaps(l.off, l.end, off, off+n) {
			return true
		}
	}
	return false
}

// lockFile implements LockFileEx (and, with ov == 0, LockFile).
func (e *Emu) lockFile(h uint64, off, n uint64, excl, immediate bool, ov uint64) uint64 {
	fo := e.fileObj(h)
	if fo == nil {
		e.endWaitIf()
		return e.fail(errInvalidHandle)
	}
	end, ok := lockRange(off, n)
	switch {
	case !ok:
		return e.fail(errInvalidLockRange)
	case fo.fcb == nil || fo.isDir:
		e.endWaitIf()
		return e.fail(errInvalidParameter)
	case !newShareAccess(fo.access, 0).read && !newShareAccess(fo.access, 0).write:
		return e.fail(errAccessDenied)
	}
	if e.ioCancelled() {
		return e.ioDone(fo, ioCall{ov: ov}, errOperationAborted, 0)
	}
	if fo.tryLock(e.proc, off, end, excl, true) {
		e.endWaitIf()
		return e.ioDone(fo, ioCall{ov: ov}, 0, 0)
	}
	if immediate {
		return e.fail(errLockViolation)
	}
	if ov != 0 && fo.overlapped {
		p := e.proc
		return e.startFileOp(&fileOp{fo: fo, ov: ov, try: func(commit bool) (uint32, int, bool) {
			return 0, 0, !fo.tryLock(p, off, end, excl, commit)
		}})
	}
	e.blockIO(fo, ov, func() bool { return fo.tryLock(e.proc, off, end, excl, false) }, false)
	return 0
}

func (e *Emu) unlockFile(h uint64, off, n uint64) uint32 {
	fo := e.fileObj(h)
	if fo == nil {
		return errInvalidHandle
	}
	end, ok := lockRange(off, n)
	if !ok {
		return errInvalidLockRange
	}
	if fo.fcb == nil || !fo.unlock(e.proc, off, end) {
		return errNotLocked
	}
	e.k.notify()
	return 0
}

func init() {
	k := dK32
	lo64 := func(lo, hi uint32) uint64 { return uint64(lo) | uint64(hi)<<32 }
	reg(k, "LockFile", func(e *Emu) uint64 {
		return e.lockFile(e.Arg(0), lo64(e.Arg32(1), e.Arg32(2)), lo64(e.Arg32(3), e.Arg32(4)), true, true, 0)
	})
	reg(k, "UnlockFile", func(e *Emu) uint64 {
		if code := e.unlockFile(e.Arg(0), lo64(e.Arg32(1), e.Arg32(2)), lo64(e.Arg32(3), e.Arg32(4))); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	reg(k, "LockFileEx", func(e *Emu) uint64 {
		flags, ov := e.Arg32(1), e.Arg(5)
		if ov == 0 || e.Arg32(2) != 0 || flags&^3 != 0 {
			e.endWaitIf()
			return e.fail(errInvalidParameter)
		}
		return e.lockFile(e.Arg(0), uint64(e.ovOffset(ov)), lo64(e.Arg32(3), e.Arg32(4)), flags&2 != 0, flags&1 != 0, ov)
	})
	reg(k, "UnlockFileEx", func(e *Emu) uint64 {
		ov := e.Arg(4)
		if ov == 0 || e.Arg32(1) != 0 {
			return e.fail(errInvalidParameter)
		}
		if code := e.unlockFile(e.Arg(0), uint64(e.ovOffset(ov)), lo64(e.Arg32(2), e.Arg32(3))); code != 0 {
			return e.fail(code)
		}
		return e.ioDone(e.fileObj(e.Arg(0)), ioCall{ov: ov}, 0, 0)
	})
}
