//go:build !linux && !darwin

package win

import "os"

// hangSignals are the signals that request a hang dump (hangdump.go): none
// on this host; WINEMU_HANGDUMP still works.
var hangSignals = map[os.Signal]string{}
