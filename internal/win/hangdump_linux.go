package win

import (
	"os"
	"syscall"
)

// hangSignals are the signals that request a hang dump (hangdump.go).
var hangSignals = map[os.Signal]string{syscall.SIGQUIT: "SIGQUIT"}
