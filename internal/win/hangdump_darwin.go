package win

import (
	"os"
	"syscall"
)

// hangSignals are the signals that request a hang dump (hangdump.go).
// SIGINFO is what Ctrl-T sends.
var hangSignals = map[os.Signal]string{syscall.SIGQUIT: "SIGQUIT", syscall.SIGINFO: "SIGINFO"}
