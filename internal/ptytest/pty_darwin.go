package ptytest

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

const getTermios = syscall.TIOCGETA

func unlock(m *os.File) (string, error) {
	var name [128]byte
	for _, c := range []struct {
		req uintptr
		arg unsafe.Pointer
	}{{syscall.TIOCPTYGRANT, nil}, {syscall.TIOCPTYUNLK, nil}, {syscall.TIOCPTYGNAME, unsafe.Pointer(&name)}} {
		if err := ioctl(m, c.req, c.arg); err != nil {
			return "", err
		}
	}
	return string(name[:bytes.IndexByte(name[:], 0)]), nil
}
