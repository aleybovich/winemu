//go:build !unix

package jit

// No persistent templates on this host (tplfile.go): the ownership and mode
// checks and the mapping are Unix ones, and the JIT exists only on
// darwin/arm64.

import (
	"errors"
	"os"
)

var errTplUnsupported = errors.New("not supported on this host")

func tplOpenNoFollow(string) (*os.File, error) { return nil, errTplUnsupported }
func tplTrusted(os.FileInfo, bool) error       { return errTplUnsupported }
func tplMap(*os.File, int) ([]byte, error)     { return nil, errTplUnsupported }
func tplUnmap([]byte) error                    { return errTplUnsupported }
