package win

import (
	"syscall"
	"unsafe"
)

// word of a host fd_set (see fdSet)
type fdWord = int64

const fdWordBits = 64

// hostSelect is select(2) on sets of any size (nil: none); a nil timeout
// blocks until a descriptor is ready. The kernel accepts nfds above
// FD_SETSIZE and touches only the words below nfds; an fdSet is never
// smaller than syscall.FdSet, so the pointer conversions are valid.
func hostSelect(n int, r, w, x fdSet, timeout *syscall.Timeval) error {
	p := func(s fdSet) *syscall.FdSet { return (*syscall.FdSet)(unsafe.Pointer(unsafe.SliceData(s))) }
	_, err := syscall.Select(n, p(r), p(w), p(x), timeout)
	return err
}

// host TCP keepalive idle/interval options (seconds)
const hostTCPKeepIdle, hostTCPKeepIntvl = syscall.TCP_KEEPIDLE, syscall.TCP_KEEPINTVL
