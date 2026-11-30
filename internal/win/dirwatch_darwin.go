package win

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
)

// kqWatch watches with kqueue: one descriptor (O_EVTONLY) per directory and
// per watched file. The number of file descriptors in use by all watches is
// bounded; files beyond it are left to polling.
type kqWatch struct {
	kq     int
	wakeR  int // a byte in this pipe ends the reader
	wakeW  int
	ch     chan string
	quit   chan struct{}
	once   sync.Once
	ended  chan struct{}
	mu     sync.Mutex
	fds    map[string]int // path -> descriptor
	paths  map[int]watched
	closed bool
}

type watched struct {
	path string
	file bool
}

const (
	oEvtOnly      = 0x8000
	maxWatchFiles = 512
)

// watchedFiles counts the file descriptors of all watches.
var watchedFiles atomic.Int32

func newWatchBackend() (watchBackend, error) {
	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(kq)
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		syscall.Close(kq)
		return nil, err
	}
	syscall.CloseOnExec(p[0])
	syscall.CloseOnExec(p[1])
	w := &kqWatch{kq: kq, wakeR: p[0], wakeW: p[1], ch: make(chan string, 64), quit: make(chan struct{}),
		ended: make(chan struct{}), fds: map[string]int{}, paths: map[int]watched{}}
	ev := syscall.Kevent_t{Ident: uint64(p[0]), Filter: syscall.EVFILT_READ, Flags: syscall.EV_ADD}
	if _, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		w.closeFds()
		return nil, err
	}
	go w.read()
	return w, nil
}

func (w *kqWatch) add(path string, file bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return syscall.EBADF
	}
	if _, ok := w.fds[path]; ok {
		return nil
	}
	fd, err := syscall.Open(path, oEvtOnly|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	notes := uint32(syscall.NOTE_WRITE | syscall.NOTE_EXTEND | syscall.NOTE_DELETE | syscall.NOTE_RENAME | syscall.NOTE_ATTRIB)
	ev := syscall.Kevent_t{Ident: uint64(fd), Filter: syscall.EVFILT_VNODE, Flags: syscall.EV_ADD | syscall.EV_CLEAR, Fflags: notes}
	if _, err := syscall.Kevent(w.kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		syscall.Close(fd)
		return err
	}
	w.fds[path], w.paths[fd] = fd, watched{path, file}
	return nil
}

func (w *kqWatch) addDir(dir string) error { return w.add(dir, false) }

func (w *kqWatch) addFile(path string) bool {
	if watchedFiles.Add(1) > maxWatchFiles {
		watchedFiles.Add(-1)
		return false
	}
	w.mu.Lock()
	_, had := w.fds[path]
	w.mu.Unlock()
	if had || w.add(path, true) != nil {
		watchedFiles.Add(-1)
		return had
	}
	return true
}

func (w *kqWatch) remove(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if fd, ok := w.fds[path]; ok {
		w.drop(fd)
	}
}

// drop closes a watch descriptor (mu held), which ends its events.
func (w *kqWatch) drop(fd int) {
	p := w.paths[fd]
	delete(w.paths, fd)
	delete(w.fds, p.path)
	if p.file {
		watchedFiles.Add(-1)
	}
	syscall.Close(fd)
}

func (w *kqWatch) read() {
	defer close(w.ended)
	evs := make([]syscall.Kevent_t, 32)
	for {
		n, err := syscall.Kevent(w.kq, nil, evs, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return
		}
		for _, ev := range evs[:n] {
			if ev.Filter == syscall.EVFILT_READ {
				return
			}
			w.mu.Lock()
			p, ok := w.paths[int(ev.Ident)]
			w.mu.Unlock()
			if !ok {
				continue
			}
			dir := p.path
			if p.file || ev.Fflags&(syscall.NOTE_DELETE|syscall.NOTE_RENAME) != 0 {
				dir = filepath.Dir(p.path)
				if !p.file {
					w.send(p.path)
				}
			}
			w.send(dir)
		}
	}
}

func (w *kqWatch) send(dir string) {
	select {
	case w.ch <- dir:
	case <-w.quit:
	}
}

func (w *kqWatch) events() <-chan string { return w.ch }

func (w *kqWatch) close() {
	w.once.Do(func() {
		close(w.quit)
		syscall.Write(w.wakeW, []byte{0})
		<-w.ended
		w.closeFds()
	})
}

func (w *kqWatch) closeFds() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	for fd := range w.paths {
		w.drop(fd)
	}
	syscall.Close(w.kq)
	syscall.Close(w.wakeR)
	syscall.Close(w.wakeW)
}
