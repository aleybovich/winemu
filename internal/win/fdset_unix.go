//go:build darwin || linux

package win

import (
	"syscall"
	"unsafe"
)

// fdSet is a select(2) descriptor set sized for the descriptors it holds.
// The kernels read and write only the words below the nfds passed to
// select, so - unlike syscall.FdSet, which stops at FD_SETSIZE (1024) - it
// has no upper limit: a process with thousands of open files and sockets
// polls its high descriptors like any other.
type fdSet []fdWord

// newFdSet returns an empty set for descriptors 0..maxFd. It is never
// smaller than syscall.FdSet.
func newFdSet(maxFd int) fdSet {
	return make(fdSet, max(maxFd/fdWordBits+1, int(unsafe.Sizeof(syscall.FdSet{})/unsafe.Sizeof(fdWord(0)))))
}

func (s fdSet) set(fd int) { s[fd/fdWordBits] |= 1 << (uint(fd) % fdWordBits) }

func (s fdSet) isSet(fd int) bool { return s[fd/fdWordBits]&(1<<(uint(fd)%fdWordBits)) != 0 }
