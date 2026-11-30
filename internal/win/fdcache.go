package win

import (
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// fdCache keeps the host descriptors of recently closed regular files open,
// so that opening the same file again with the same flags reuses one instead
// of calling open(2). Programs that close and reopen the same files many
// times pay a host open and close per cycle otherwise, and on some hosts
// (file-access monitoring) open is far more expensive than stat.
//
// Equivalence: a descriptor is parked only if its open(2) was a plain open
// of a regular file that existed before (no truncation, no exclusive create,
// not a file this open created: creating is not permission-checked), and
// reused only for such an open with the same flags, and only if the path,
// stat-ed just before, still names the same inode (device and inode number;
// the parked descriptor keeps the inode alive, so its number cannot have
// been reused), with the same type, permission bits and owner as when the
// descriptor was opened (so the permission check open(2) would make now has
// the outcome it had then) and an unchanged inode change time since the
// descriptor was parked (chmod, chown, chflags and ACL changes all move it,
// as does any write). The descriptor is rewound before it is parked, so the
// new handle starts at offset 0 as after open(2). No host process ever
// receives these descriptors (they are close-on-exec and never handed out),
// the emulator holds no host locks on them and keeps no sharing or lock
// state per open file, so which guest process parked one does not matter.
//
// What close(2) would have released: the inode of a deleted file and a slot
// in the host's descriptor table. Every delete and replacing rename the
// emulator performs drops the file's parked descriptors first (forget), a
// descriptor found stale at a later open is closed then, and one cache
// serves all guest processes, bounded by fdCacheMax descriptors in total.
// Residual differences: a file deleted by another host program keeps its
// blocks until its descriptor is evicted, and an ACL or file-flag change in
// the same change-time tick as the close is not noticed (nanoseconds on
// APFS and ext4).
type fdCache struct {
	mu   sync.Mutex
	ents []parkedFd // oldest first
}

type parkedFd struct {
	host   string
	flags  int
	f      *os.File
	openSt os.FileInfo // fstat at open
	ctime  time.Time   // inode change time when parked
}

// hostFdc is the one cache, shared by all guest processes.
var hostFdc = &fdCache{}

// fdCacheMax bounds the parked descriptors: at most an eighth of the host
// process's descriptor limit (the Go runtime has raised the soft limit to
// the hard one by now).
var fdCacheMax = func() int {
	n := 128
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err == nil && lim.Cur/8 < uint64(n) {
		n = int(lim.Cur / 8)
	}
	return n
}()

// fdCacheFlags reports the open flags under which createFile may reuse a
// parked descriptor (O_CREATE on an existing file does not change open(2)).
func fdCacheFlags(of int) (int, bool) {
	if of&(os.O_TRUNC|os.O_EXCL|os.O_APPEND) != 0 {
		return 0, false
	}
	return of &^ os.O_CREATE, true
}

// sameOpenTarget reports whether cur (a stat of the path now) allows reusing
// a descriptor whose fstat at open time was open.
func sameOpenTarget(cur, open os.FileInfo) bool {
	if !os.SameFile(cur, open) || cur.Mode() != open.Mode() || !cur.Mode().IsRegular() {
		return false
	}
	a, ok1 := cur.Sys().(*syscall.Stat_t)
	b, ok2 := open.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && a != nil && b != nil && a.Uid == b.Uid && a.Gid == b.Gid
}

// take returns a parked descriptor for host opened with flags whose file is
// still the one cur describes, or nil. Parked descriptors of host that no
// longer match are closed: a changed inode never matches again.
func (c *fdCache) take(host string, flags int, cur os.FileInfo) (*os.File, os.FileInfo) {
	var stale []*os.File
	defer func() {
		for _, f := range stale {
			f.Close()
		}
	}()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.ents) - 1; i >= 0; i-- {
		en := c.ents[i]
		if en.host != host {
			continue
		}
		ok := sameOpenTarget(cur, en.openSt) && changeTime(cur).Equal(en.ctime)
		if ok && en.flags != flags {
			continue
		}
		c.ents = append(c.ents[:i], c.ents[i+1:]...)
		if ok {
			return en.f, en.openSt
		}
		stale = append(stale, en.f)
	}
	return nil, nil
}

// park keeps f (opened at host with flags; openSt is its fstat at open) for
// reuse, or closes it.
func (c *fdCache) park(f *os.File, host string, flags int, openSt os.FileInfo) {
	st, err := f.Stat()
	if err != nil || fdCacheMax <= 0 {
		f.Close()
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return
	}
	var evict []*os.File
	c.mu.Lock()
	for len(c.ents) >= fdCacheMax {
		evict = append(evict, c.ents[0].f)
		c.ents = append(c.ents[:0], c.ents[1:]...)
	}
	c.ents = append(c.ents, parkedFd{host: host, flags: flags, f: f, openSt: openSt, ctime: changeTime(st)})
	c.mu.Unlock()
	for _, f := range evict {
		f.Close()
	}
}

// forget closes the parked descriptors of the file at host (any path to the
// same inode); called before the emulator removes or replaces that file.
func (c *fdCache) forget(host string) {
	st, err := os.Lstat(host)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	var drop []*os.File
	c.mu.Lock()
	keep := c.ents[:0]
	for _, en := range c.ents {
		if os.SameFile(st, en.openSt) {
			drop = append(drop, en.f)
		} else {
			keep = append(keep, en)
		}
	}
	clear(c.ents[len(keep):])
	c.ents = keep
	c.mu.Unlock()
	for _, f := range drop {
		f.Close()
	}
}

// drop closes every parked descriptor and reports whether there was one
// (an open failing for lack of descriptors is retried after it).
func (c *fdCache) drop() bool {
	c.mu.Lock()
	ents := c.ents
	c.ents = nil
	c.mu.Unlock()
	for _, en := range ents {
		en.f.Close()
	}
	return len(ents) > 0
}
