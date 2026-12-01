//go:build !(darwin && arm64)

package jit

// Available reports whether this host can run generated code.
const Available = false

func jitWriteProtect(bool) {}

func icacheInvalidate(uintptr, uintptr) {}

func mapJIT(int) ([]byte, uintptr, error) { return nil, 0, ErrUnavailable }

func unmapJIT([]byte) error { return ErrUnavailable }

// Call is unavailable on this host: no arena can be created, so there is no
// code to enter. It panics with ErrUnavailable.
func Call(code, state uintptr) (ret uintptr) { panic(ErrUnavailable) }

// CallFP is unavailable like Call.
func CallFP(code, state uintptr) (ret, fpsr uintptr) { panic(ErrUnavailable) }
