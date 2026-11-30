//go:build linux || darwin

package win

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

// selectRead waits up to d until f can be read without blocking (or is at
// its end, or broken). It consumes nothing.
func selectRead(f *os.File, d time.Duration) bool {
	fd := int(f.Fd())
	if fd < 0 { // closed
		return true
	}
	s := newFdSet(fd)
	s.set(fd)
	tv := syscall.NsecToTimeval(int64(max(d, 0)))
	err := hostSelect(fd+1, s, nil, nil, &tv)
	if err != nil {
		return err != syscall.EINTR // the read reports what is wrong
	}
	return s.isSet(fd)
}

func inputReady(f *os.File) bool { return selectRead(f, 0) }

var winchSignal os.Signal = syscall.SIGWINCH

type termState = syscall.Termios

func getTerm(f *os.File) (*syscall.Termios, bool) {
	var t syscall.Termios
	if err := ioctl(f.Fd(), ioctlGetTermios, unsafe.Pointer(&t)); err != nil {
		return nil, false
	}
	return &t, true
}

func setTerm(f *os.File, t *syscall.Termios) {
	ioctl(f.Fd(), ioctlSetTermios, unsafe.Pointer(t))
}

// isTerminal reports whether f is a terminal.
func isTerminal(f *os.File) bool {
	_, ok := getTerm(f)
	return ok
}

// consoleTerm returns the terminal settings for a console input mode, based
// on the settings t the terminal had: t itself for line input with echo. A
// raw terminal delivers every key at once and unchanged; without processed
// input Ctrl+C is a key like any other.
func consoleTerm(t syscall.Termios, raw, echo, processed bool) *syscall.Termios {
	if raw {
		t.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.IEXTEN
		t.Lflag |= syscall.NOFLSH // Ctrl+C discards no type-ahead
		t.Iflag &^= syscall.ICRNL | syscall.INLCR | syscall.IGNCR | syscall.IXON | syscall.ISTRIP
		t.Cc[syscall.VMIN] = 1
		t.Cc[syscall.VTIME] = 0
		for _, i := range ccNoSignals {
			t.Cc[i] = ccDisabled
		}
	}
	if !echo {
		t.Lflag &^= syscall.ECHO
	}
	if !processed {
		t.Lflag &^= syscall.ISIG
	}
	return &t
}

// typeInto puts b back into the terminal's input as if it had been typed. It
// returns the number of bytes the host accepted (it may refuse: not the
// controlling terminal, or disabled by the system).
func typeInto(f *os.File, b []byte) int {
	for i := range b {
		if ioctl(f.Fd(), syscall.TIOCSTI, unsafe.Pointer(&b[i])) != nil {
			return i
		}
	}
	return len(b)
}

type winsize struct{ Row, Col, X, Y uint16 }

func termSize(f *os.File) (int, int, bool) {
	var ws winsize
	if err := ioctl(f.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&ws)); err != nil || ws.Col == 0 {
		return 0, 0, false
	}
	return int(ws.Col), int(ws.Row), true
}
