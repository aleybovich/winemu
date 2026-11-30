package win

import (
	"syscall"
	"unsafe"
)

// word of a host fd_set (see fdSet)
type fdWord = int32

const fdWordBits = 32

// hostSelect is select(2) on sets of any size (nil: none); a nil timeout
// blocks until a descriptor is ready. It is the raw system call: libc's
// select rejects nfds above FD_SETSIZE, the kernel does not.
func hostSelect(n int, r, w, x fdSet, timeout *syscall.Timeval) error {
	_, _, e := syscall.Syscall6(syscall.SYS_SELECT, uintptr(n),
		uintptr(unsafe.Pointer(unsafe.SliceData(r))), uintptr(unsafe.Pointer(unsafe.SliceData(w))),
		uintptr(unsafe.Pointer(unsafe.SliceData(x))), uintptr(unsafe.Pointer(timeout)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// host TCP keepalive idle/interval options (seconds). TCP_KEEPINTVL is
// spelled out (<netinet/tcp.h>: 0x101, the same on both architectures):
// package syscall defines it on darwin/arm64 only.
const hostTCPKeepIdle, hostTCPKeepIntvl = syscall.TCP_KEEPALIVE, 0x101
