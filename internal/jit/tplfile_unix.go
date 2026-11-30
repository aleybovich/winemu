//go:build unix

package jit

// The host side of the persistent templates (tplfile.go): opening without
// following a link, the ownership and mode checks, the read-only mapping.

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// tplOpenNoFollow opens the file at path for reading; a symbolic link at
// path is an error. O_NONBLOCK: a FIFO there must not block the open (the
// caller rejects everything but a regular file).
func tplOpenNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// tplTrusted checks that fi is what only the effective user can have
// written: a directory of mode exactly 0700 (dir) or a regular file of mode
// exactly 0600, owned by the effective user.
func tplTrusted(fi os.FileInfo, dir bool) error {
	want := os.FileMode(0o600)
	if dir {
		want = 0o700
		if !fi.IsDir() {
			return errors.New("not a directory")
		}
	} else if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if m := fi.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); m != want {
		return fmt.Errorf("mode %v, want %v", m, want)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return errors.New("owner unknown")
	}
	if uid := os.Geteuid(); uid < 0 || uint64(st.Uid) != uint64(uid) {
		return fmt.Errorf("owned by user %d, not by %d", st.Uid, uid)
	}
	return nil
}

func tplMap(f *os.File, size int) ([]byte, error) {
	return syscall.Mmap(int(f.Fd()), 0, size, syscall.PROT_READ, syscall.MAP_SHARED)
}

func tplUnmap(b []byte) error { return syscall.Munmap(b) }
