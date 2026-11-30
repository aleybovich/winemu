package win

import (
	"os"
	"syscall"
)

const ufHidden = 0x8000 // UF_HIDDEN: what the Finder hides

// hostHidden reports whether the host marks a file hidden.
func hostHidden(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s != nil && s.Flags&ufHidden != 0
}

// setHostHidden sets or clears that mark (FILE_ATTRIBUTE_HIDDEN).
func setHostHidden(host string, st os.FileInfo, on bool) error {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s == nil || (s.Flags&ufHidden != 0) == on {
		return nil
	}
	return syscall.Chflags(host, int(s.Flags^ufHidden))
}
