//go:build darwin || linux

// Package ptytest opens pseudo terminals for tests.
package ptytest

import (
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// Open returns both ends of a new pseudo terminal: what is written to
// master is typed on the terminal tty. It is not the test's terminal.
func Open(t testing.TB) (master, tty *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	name, err := unlock(m)
	if err != nil {
		t.Fatalf("pty: %v", err)
	}
	// not os.OpenFile, whose file would be watched with kqueue or epoll: that
	// is not so for a program's standard input, and on macOS it disturbs
	// changes of the line mode
	fd, err := syscall.Open(name, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("pty: %v", err)
	}
	s := os.NewFile(uintptr(fd), name)
	t.Cleanup(func() { m.Close(); s.Close() })
	return m, s
}

// SetSize sets the window size of the terminal.
func SetSize(t testing.TB, f *os.File, cols, rows int) {
	t.Helper()
	ws := [4]uint16{uint16(rows), uint16(cols)}
	if err := ioctl(f, syscall.TIOCSWINSZ, unsafe.Pointer(&ws)); err != nil {
		t.Fatalf("TIOCSWINSZ: %v", err)
	}
}

// Local returns the local mode flags of the terminal (ICANON, ECHO, ISIG).
func Local(t testing.TB, f *os.File) (canon, echo, sig bool) {
	t.Helper()
	var tio syscall.Termios
	if err := ioctl(f, getTermios, unsafe.Pointer(&tio)); err != nil {
		t.Fatalf("termios: %v", err)
	}
	return tio.Lflag&syscall.ICANON != 0, tio.Lflag&syscall.ECHO != 0, tio.Lflag&syscall.ISIG != 0
}

func ioctl(f *os.File, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}
