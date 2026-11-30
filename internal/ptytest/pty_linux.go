package ptytest

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

const getTermios = syscall.TCGETS

func unlock(m *os.File) (string, error) {
	var lock, n int32
	if err := ioctl(m, syscall.TIOCSPTLCK, unsafe.Pointer(&lock)); err != nil {
		return "", err
	}
	if err := ioctl(m, syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		return "", err
	}
	return "/dev/pts/" + strconv.Itoa(int(n)), nil
}
