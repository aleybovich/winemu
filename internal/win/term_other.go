//go:build !linux && !darwin

package win

import (
	"os"
	"time"
)

var winchSignal os.Signal

type termState struct{}

func selectRead(f *os.File, d time.Duration) bool { return true }
func inputReady(f *os.File) bool                  { return false }
func getTerm(f *os.File) (*termState, bool)       { return nil, false }
func setTerm(f *os.File, t *termState)            {}
func isTerminal(f *os.File) bool                  { return false }
func typeInto(f *os.File, b []byte) int           { return 0 }
func flushInput(f *os.File)                       {}
func hostPending(f *os.File) (int, bool)          { return 0, false }
func termSize(f *os.File) (int, int, bool)        { return 0, 0, false }

func consoleTerm(t termState, raw, echo, processed bool) *termState { return &t }
