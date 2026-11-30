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
)

func inputReady(f *os.File) bool {
	fd := int(f.Fd())
	s := newFdSet(fd)
	s.set(fd)
	if err := hostSelect(fd+1, s, nil, nil, &syscall.Timeval{}); err != nil {
		return false
	}
	return s.isSet(fd)
}

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	if e != 0 {
		return e
	}
	return nil
}
