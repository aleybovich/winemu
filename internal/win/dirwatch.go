package win

// Directory change notifications: ReadDirectoryChangesW, and
// FindFirstChangeNotification with its relatives.
//
// A dirWatch keeps a picture of the watched directories (name, inode, size,
// times, mode of every entry). A host facility (kqueue on macOS, inotify on
// Linux; dirwatch_*.go) says which directory to look at again; what is
// different there becomes the change records. Renames are recognised by the
// inode, within one directory. Changes are kept between calls in a buffer
// as large as the one given to the first call; when it overflows, the next
// call reports that (no records, a byte count of zero) and the program has
// to list the directory itself, as on Windows.
//
// Not reported: changes of a directory's own times when its entries change,
// last-access times, security changes.

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	notifyFileName   = 0x1
	notifyDirName    = 0x2
	notifyAttributes = 0x4
	notifySize       = 0x8
	notifyLastWrite  = 0x10
	notifyValid      = 0x17F

	actionAdded      = 1
	actionRemoved    = 2
	actionModified   = 3
	actionRenamedOld = 4
	actionRenamedNew = 5

	errNotifyEnumDir    = 1022
	statusNotifyCleanup = 0x10B
	statusNotifyEnumDir = 0x10C
)

// watchBackend tells which directories changed.
type watchBackend interface {
	// addDir starts watching a directory (its list of entries and, where
	// the facility covers that, the contents of its files).
	addDir(dir string) error
	// addFile starts watching a file's contents; false if it cannot, and
	// the file's directory must be polled.
	addFile(path string) bool
	// remove ends the watches of a directory or file that is gone.
	remove(path string)
	// events delivers directories to look at again.
	events() <-chan string
	close()
}

// entryState is what a directory entry looked like.
type entryState struct {
	id    dirID
	size  int64
	mtime time.Time
	mode  os.FileMode
}

func (s entryState) isDir() bool { return s.mode.IsDir() }

func entryStateOf(st os.FileInfo) entryState {
	id, _ := dirIDOf(st)
	return entryState{id, st.Size(), st.ModTime(), st.Mode()}
}

type dirChange struct {
	action uint32
	name   string // Windows path relative to the root
}

func (c dirChange) size() int { return (12 + 2*len(utf16.Encode([]rune(c.name))) + 3) &^ 3 }

type dirWatch struct {
	k         *Kernel
	root      string
	recursive bool
	filter    uint32
	limit     int // bytes of records kept
	be        watchBackend
	quit      chan struct{}
	stopOnce  sync.Once

	// owned by the watching goroutine (and start)
	dirs map[string]map[string]entryState
	poll map[string]bool // directories with files nothing watches

	mu       sync.Mutex
	queue    []dirChange
	bytes    int
	overflow bool
	gone     bool // the root was removed
}

func newDirWatch(k *Kernel, root string, recursive bool, filter uint32, limit int) (*dirWatch, error) {
	be, err := newWatchBackend()
	if err != nil {
		return nil, err
	}
	w := &dirWatch{k: k, root: root, recursive: recursive, filter: filter, limit: limit, be: be, quit: make(chan struct{}),
		dirs: map[string]map[string]entryState{}, poll: map[string]bool{}}
	if err := w.scan(root); err != nil {
		be.close()
		return nil, err
	}
	go w.run()
	return w, nil
}

func (w *dirWatch) stop() {
	w.stopOnce.Do(func() {
		close(w.quit)
		w.be.close()
	})
}

// listEntries reads a directory.
func listEntries(dir string) (map[string]entryState, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := make(map[string]entryState, len(ents))
	for _, en := range ents {
		if st, err := en.Info(); err == nil {
			m[en.Name()] = entryStateOf(st)
		}
	}
	return m, nil
}

// scan starts watching dir (and, recursively, below it).
func (w *dirWatch) scan(dir string) error {
	if err := w.be.addDir(dir); err != nil {
		return err
	}
	m, err := listEntries(dir)
	if err != nil {
		return err
	}
	w.dirs[dir] = m
	for name, s := range m {
		p := filepath.Join(dir, name)
		switch {
		case s.isDir():
			if w.recursive {
				w.scan(p) // an unreadable directory is simply not watched
			}
		case s.mode.IsRegular():
			w.watchFile(dir, p)
		}
	}
	return nil
}

func (w *dirWatch) watchFile(dir, path string) {
	if w.filter&(notifySize|notifyLastWrite|notifyAttributes) != 0 && !w.be.addFile(path) {
		w.poll[dir] = true
	}
}

// forget drops the watches of dir and everything below it.
func (w *dirWatch) forget(dir string) {
	for d, m := range w.dirs {
		if d != dir && !strings.HasPrefix(d, dir+"/") {
			continue
		}
		for name, s := range m {
			if s.mode.IsRegular() {
				w.be.remove(filepath.Join(d, name))
			}
		}
		w.be.remove(d)
		delete(w.dirs, d)
		delete(w.poll, d)
	}
}

const (
	watchSettle = 5 * time.Millisecond // collects what belongs together
	watchPoll   = time.Second          // for files that cannot be watched
)

func (w *dirWatch) run() {
	tick := time.NewTicker(watchPoll)
	defer tick.Stop()
	for {
		dirty := map[string]bool{}
		select {
		case <-w.quit:
			return
		case d, ok := <-w.be.events():
			if !ok {
				return
			}
			dirty[d] = true
		case <-tick.C:
			if len(w.poll) == 0 {
				continue
			}
			for d := range w.poll {
				dirty[d] = true
			}
		}
		settle := time.NewTimer(watchSettle)
	collect:
		for {
			select {
			case <-w.quit:
				settle.Stop()
				return
			case d, ok := <-w.be.events():
				if !ok {
					return
				}
				dirty[d] = true
			case <-settle.C:
				break collect
			}
		}
		ds := make([]string, 0, len(dirty))
		for d := range dirty {
			ds = append(ds, d)
		}
		// the deepest first: entries of a removed directory go before it
		slices.SortFunc(ds, func(a, b string) int {
			return cmp.Or(cmp.Compare(strings.Count(b, "/"), strings.Count(a, "/")), cmp.Compare(a, b))
		})
		var out []dirChange
		for _, d := range ds {
			out = w.update(d, out)
		}
		w.add(out)
	}
}

// update compares a directory with what is known of it.
func (w *dirWatch) update(dir string, out []dirChange) []dirChange {
	old, known := w.dirs[dir]
	if !known {
		return out
	}
	cur, err := listEntries(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return out
		}
		cur = map[string]entryState{}
		if dir == w.root {
			w.mu.Lock()
			w.gone = true
			w.mu.Unlock()
			w.k.notify()
		}
	}
	var removed, added, changed []string
	for n, o := range old {
		c, ok := cur[n]
		switch {
		case !ok:
			removed = append(removed, n)
		case c.id != o.id || c.isDir() != o.isDir():
			removed = append(removed, n)
			added = append(added, n)
		case c != o && !c.isDir():
			changed = append(changed, n)
		}
	}
	for n := range cur {
		if _, ok := old[n]; !ok {
			added = append(added, n)
		}
	}
	slices.Sort(removed)
	slices.Sort(added)
	slices.Sort(changed)
	from := map[dirID]string{}
	for _, n := range removed {
		from[old[n].id] = n
	}
	renamed := map[string]string{} // new name -> old name
	for _, n := range added {
		if o, ok := from[cur[n].id]; ok && o != n {
			renamed[n] = o
			delete(from, cur[n].id)
		}
	}
	isSource := map[string]bool{}
	for _, o := range renamed {
		isSource[o] = true
	}
	w.dirs[dir] = cur
	for _, n := range removed {
		p := filepath.Join(dir, n)
		if old[n].isDir() {
			w.forget(p)
		} else {
			w.be.remove(p)
		}
		if !isSource[n] {
			out = w.change(out, actionRemoved, p, old[n], 0)
		}
	}
	for _, n := range added {
		p, s := filepath.Join(dir, n), cur[n]
		o, ren := renamed[n]
		if ren {
			out = w.change(out, actionRenamedOld, filepath.Join(dir, o), s, 0)
			out = w.change(out, actionRenamedNew, p, s, 0)
		} else {
			out = w.change(out, actionAdded, p, s, 0)
		}
		switch {
		case s.isDir() && w.recursive:
			w.scan(p)
			if !ren { // what was put into it before it was watched
				out = w.addedBelow(out, p)
			}
		case s.mode.IsRegular():
			w.watchFile(dir, p)
			if !ren && s.size > 0 {
				out = w.change(out, actionModified, p, s, notifySize|notifyLastWrite)
			}
		}
	}
	for _, n := range changed {
		o, c := old[n], cur[n]
		what := uint32(0)
		if c.size != o.size {
			what |= notifySize
		}
		if !c.mtime.Equal(o.mtime) {
			what |= notifyLastWrite
		}
		if c.mode != o.mode {
			what |= notifyAttributes
		}
		out = w.change(out, actionModified, filepath.Join(dir, n), c, what)
	}
	return out
}

func (w *dirWatch) addedBelow(out []dirChange, dir string) []dirChange {
	m := w.dirs[dir]
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		p := filepath.Join(dir, n)
		out = w.change(out, actionAdded, p, m[n], 0)
		if m[n].isDir() {
			out = w.addedBelow(out, p)
		}
	}
	return out
}

// change appends a record if the filter asks for it; what is what was
// modified (0: the name).
func (w *dirWatch) change(out []dirChange, action uint32, path string, s entryState, what uint32) []dirChange {
	if what == 0 {
		what = notifyFileName
		if s.isDir() {
			what = notifyDirName
		}
	}
	if what&w.filter == 0 {
		return out
	}
	rel, err := filepath.Rel(w.root, path)
	if err != nil {
		return out
	}
	return append(out, dirChange{action, strings.ReplaceAll(rel, "/", `\`)})
}

func (w *dirWatch) add(cs []dirChange) {
	if len(cs) == 0 {
		return
	}
	w.mu.Lock()
	for _, c := range cs {
		if w.overflow {
			break
		}
		if n := len(w.queue); n > 0 && w.queue[n-1] == c && c.action == actionModified {
			continue
		}
		if w.bytes += c.size(); w.bytes > w.limit {
			w.overflow, w.queue, w.bytes = true, nil, 0
			break
		}
		w.queue = append(w.queue, c)
	}
	w.mu.Unlock()
	w.k.notify()
}

// pending reports changes (or an overflow) to report.
func (w *dirWatch) pending() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.queue) > 0 || w.overflow || w.gone
}

// take returns the records for a buffer of n bytes; code is
// ERROR_NOTIFY_ENUM_DIR if they do not fit or were lost.
func (w *dirWatch) take(n int) (b []byte, code uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	q, over, total := w.queue, w.overflow, w.bytes
	w.queue, w.overflow, w.bytes = nil, false, 0
	switch {
	case over || total > n:
		return nil, errNotifyEnumDir
	case len(q) == 0 && w.gone:
		return nil, errAccessDenied
	}
	for i, c := range q {
		u := utf16.Encode([]rune(c.name))
		next := uint32(c.size())
		if i == len(q)-1 {
			next = 0
		}
		b = le.AppendUint32(b, next)
		b = le.AppendUint32(b, c.action)
		b = le.AppendUint32(b, uint32(2*len(u)))
		for _, x := range u {
			b = le.AppendUint16(b, x)
		}
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	return b, 0
}

// clear drops what was recorded.
func (w *dirWatch) clear() {
	w.mu.Lock()
	w.queue, w.overflow, w.bytes = nil, false, 0
	w.mu.Unlock()
}

// watchDir returns fo's watch, started by the first call.
func (e *Emu) watchDir(fo *fileObj, recursive bool, filter uint32, limit int) (*dirWatch, error) {
	fileRefMu.Lock()
	w := fo.watch
	fileRefMu.Unlock()
	if w != nil {
		return w, nil
	}
	w, err := newDirWatch(e.k, fo.host, recursive, filter, limit)
	if err != nil {
		return nil, err
	}
	fileRefMu.Lock()
	defer fileRefMu.Unlock()
	if fo.watch != nil || fo.hrefs <= 0 { // another process was faster, or it was closed
		go w.stop()
		if fo.watch != nil {
			return fo.watch, nil
		}
	} else {
		fo.watch = w
	}
	return w, nil
}

// readDirectoryChanges implements ReadDirectoryChangesW.
func (e *Emu) readDirectoryChanges(fo *fileObj, buf uint64, n uint32, recursive bool, filter uint32, count, ov, routine uint64) uint64 {
	if !e.inWait() {
		switch {
		case fo == nil:
			return e.fail(errInvalidHandle)
		case !fo.isDir || fo.link || buf == 0 || filter == 0 || filter&^notifyValid != 0 || fo.overlapped && ov == 0:
			return e.fail(errInvalidParameter)
		case !newShareAccess(fo.access, 0).read: // FILE_LIST_DIRECTORY
			return e.fail(errAccessDenied)
		case routine != 0:
			if port, _, _ := fo.completionPort(); port != nil {
				return e.fail(errInvalidParameter)
			}
		}
	}
	if fo == nil {
		e.endWaitIf()
		return e.fail(errInvalidHandle)
	}
	w, err := e.watchDir(fo, recursive, filter, int(n))
	if err != nil {
		e.endWaitIf()
		return e.fail(winErr(err))
	}
	if count != 0 {
		e.Mem.W32(count, 0)
	}
	try := func(commit bool) (uint32, int, bool) {
		if !w.pending() {
			return 0, 0, true
		}
		if !commit {
			return 0, 0, false
		}
		b, code := w.take(int(n))
		e.Mem.Write(buf, b)
		return code, len(b), false
	}
	if fo.overlapped {
		a := &fileOp{fo: fo, ov: ov, routine: routine, host: true, try: try, status: func(code uint32) uint32 {
			switch {
			case code == errNotifyEnumDir:
				return statusNotifyEnumDir
			case code == errOperationAborted && fo.handlesClosed():
				return statusNotifyCleanup
			}
			return ntStatusOfErr(code)
		}}
		if r := e.startFileOp(a); r == 0 && e.LastError() != errIOPending {
			return 0
		}
		e.SetLastError(0)
		return 1 // queued
	}
	if e.ioCancelled() {
		return e.fail(errOperationAborted)
	}
	code, got, block := try(true)
	if block {
		e.blockIO(fo, 0, func() bool { return w.pending() || fo.handlesClosed() }, true)
		return 0
	}
	e.endWaitIf()
	if code == errNotifyEnumDir {
		code = 0 // reported by the byte count
	}
	return e.ioDone(fo, ioCall{count: count, ov: ov, routine: routine}, code, got)
}

// changeNotif is a FindFirstChangeNotification handle: signalled while
// there are changes since it was opened or FindNextChangeNotification.
type changeNotif struct {
	w    *dirWatch
	refs int // under fileRefMu
}

func (c *changeNotif) signaled(*Thread) bool { return c.w.pending() }
func (c *changeNotif) acquire(*Thread)       {}

func (c *changeNotif) ref() {
	fileRefMu.Lock()
	c.refs++
	fileRefMu.Unlock()
}

func (c *changeNotif) unref() {
	fileRefMu.Lock()
	c.refs--
	last := c.refs <= 0
	fileRefMu.Unlock()
	if last {
		c.w.stop()
	}
}

func init() {
	k := dK32
	reg(k, "ReadDirectoryChangesW", func(e *Emu) uint64 {
		return e.readDirectoryChanges(e.fileObj(e.Arg(0)), e.Arg(1), e.Arg32(2), e.Arg32(3) != 0, e.Arg32(4), e.Arg(5), e.Arg(6), e.Arg(7))
	})
	regAW(k, "FindFirstChangeNotification", func(e *Emu, w bool) uint64 {
		host := e.fs.toHost(e.strArg(0, w))
		st, err := os.Stat(host)
		if err != nil {
			return e.failH(winErrPath(err, host))
		}
		filter := e.Arg32(2)
		if !st.IsDir() || filter == 0 || filter&^notifyValid != 0 {
			return e.failH(errInvalidParameter)
		}
		dw, err := newDirWatch(e.k, host, e.Arg32(1) != 0, filter, 1<<16)
		if err != nil {
			return e.failH(winErr(err))
		}
		return e.handles.add(&changeNotif{w: dw})
	})
	reg(k, "FindNextChangeNotification", func(e *Emu) uint64 {
		c, ok := e.handles.get(e.Arg(0)).(*changeNotif)
		if !ok {
			return e.fail(errInvalidHandle)
		}
		c.w.clear()
		return 1
	})
	reg(k, "FindCloseChangeNotification", func(e *Emu) uint64 {
		if _, ok := e.handles.get(e.Arg(0)).(*changeNotif); !ok {
			return e.fail(errInvalidHandle)
		}
		e.handles.close(e.Arg(0))
		return 1
	})
}
