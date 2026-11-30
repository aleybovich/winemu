package win

import (
	"encoding/binary"
	"os"
	"sync"
	"syscall"
)

// inWatch watches with inotify: one watch per directory, which covers the
// contents of its files.
type inWatch struct {
	f     *os.File // non-blocking: Close ends a Read
	fd    int
	ch    chan string
	quit  chan struct{}
	once  sync.Once
	mu    sync.Mutex
	wds   map[string]int
	paths map[int]string
}

func newWatchBackend() (watchBackend, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	w := &inWatch{f: os.NewFile(uintptr(fd), "inotify"), fd: fd, ch: make(chan string, 64), quit: make(chan struct{}),
		wds: map[string]int{}, paths: map[int]string{}}
	go w.read()
	return w, nil
}

func (w *inWatch) addDir(dir string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.wds[dir]; ok {
		return nil
	}
	wd, err := syscall.InotifyAddWatch(w.fd, dir, syscall.IN_CREATE|syscall.IN_DELETE|syscall.IN_MOVED_FROM|syscall.IN_MOVED_TO|
		syscall.IN_MODIFY|syscall.IN_ATTRIB|syscall.IN_CLOSE_WRITE|syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW)
	if err != nil {
		return err
	}
	if old, ok := w.paths[wd]; ok { // the same directory under another name
		delete(w.wds, old)
	}
	w.wds[dir], w.paths[wd] = wd, dir
	return nil
}

func (w *inWatch) addFile(string) bool { return true }

func (w *inWatch) remove(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if wd, ok := w.wds[path]; ok {
		delete(w.wds, path)
		delete(w.paths, wd)
		syscall.InotifyRmWatch(w.fd, uint32(wd)) // fails if the directory is gone already
	}
}

func (w *inWatch) read() {
	defer close(w.ch)
	buf := make([]byte, 1<<16)
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			return
		}
		for p := 0; p+syscall.SizeofInotifyEvent <= n; {
			wd := int(int32(binary.NativeEndian.Uint32(buf[p:])))
			mask := binary.NativeEndian.Uint32(buf[p+4:])
			p += syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[p+12:]))
			w.mu.Lock()
			var dirs []string
			if mask&syscall.IN_Q_OVERFLOW != 0 { // look at everything again
				for _, d := range w.paths {
					dirs = append(dirs, d)
				}
			} else if d, ok := w.paths[wd]; ok {
				dirs = append(dirs, d)
			}
			w.mu.Unlock()
			for _, d := range dirs {
				select {
				case w.ch <- d:
				case <-w.quit:
					return
				}
			}
		}
	}
}

func (w *inWatch) events() <-chan string { return w.ch }

func (w *inWatch) close() {
	w.once.Do(func() {
		close(w.quit)
		w.f.Close()
	})
}
