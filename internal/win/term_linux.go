//go:build linux

package win

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	ioctlGetTermios = syscall.TCGETS
	ioctlSetTermios = syscall.TCSETS

	ccDisabled = 0 // _POSIX_VDISABLE
)

// ccNoSignals are the control characters a raw terminal does not act on:
// they would stop the program.
var ccNoSignals = []int{syscall.VSUSP}

// flushInput discards the terminal's unread input.
func flushInput(f *os.File) {
	syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), 0x540B, 0) // TCFLSH, TCIFLUSH
}

// hostPending returns the number of bytes that can be read from f.
func hostPending(f *os.File) (int, bool) {
	var n int32
	err := ioctl(f.Fd(), syscall.TIOCINQ, unsafe.Pointer(&n))
	return int(n), err == nil
}

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	if e != 0 {
		return e
	}
	return nil
}
