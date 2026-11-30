//go:build darwin

package win

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	ioctlGetTermios = syscall.TIOCGETA
	ioctlSetTermios = syscall.TIOCSETA

	ccDisabled = 0xFF // _POSIX_VDISABLE
)

// ccNoSignals are the control characters a raw terminal does not act on:
// they would stop the program or ask for a status line.
var ccNoSignals = []int{syscall.VSUSP, syscall.VDSUSP, syscall.VSTATUS}

// flushInput discards the terminal's unread input.
func flushInput(f *os.File) {
	which := int32(1) // FREAD
	ioctl(f.Fd(), syscall.TIOCFLUSH, unsafe.Pointer(&which))
}

// hostPending returns the number of bytes that can be read from f.
func hostPending(f *os.File) (int, bool) {
	var n int32
	const fionread = 0x4004667f
	err := ioctl(f.Fd(), fionread, unsafe.Pointer(&n))
	return int(n), err == nil
}

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	if e != 0 {
		return e
	}
	return nil
}
