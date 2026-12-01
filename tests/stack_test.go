package tests

import (
	"strings"
	"testing"
)

// TestEngineStackGuard: guest thread stacks end in an uncommitted guard area
// (testdata/src/c/engine_stack.c; docs/engine.md "Thread stacks"). Endless
// recursion raises STATUS_STACK_OVERFLOW, which a vectored or frame-based
// handler catches with room to run; _resetstkoflw arms the guard again;
// unhandled, or a second time without re-arming, it ends the process with
// 0xC00000FD. Runs under every WINEMU_ENGINE.
func TestEngineStackGuard(t *testing.T) {
	const overflow = 0xFD // the low byte of 0xC00000FD
	twice := "start\ncaught 1 code 0xc00000fd deep 1 limit+0x1000\nrearmed limit+0x3000\ncaught 2 code 0xc00000fd deep 1 limit+0x1000\nok\n"
	for _, where := range []string{"main", "thread", "fiber"} {
		for _, tc := range []struct {
			mode, frame string
			code        int
			out         string
		}{
			{"none", "64", overflow, "start\n"},
			{"none", "20000", overflow, "start\n"},
			{"veh", "64", 0, twice},
			{"veh", "20000", 0, twice},
			{"seh", "64", 0, "caught 1 code 0xc00000fd deep 1 limit+0x1000\ncaught 2 code 0xc00000fd deep 1 limit+0x1000\nok\n"},
			{"norearm", "64", overflow, "start\ncaught 1 code 0xc00000fd deep 1 limit+0x1000\n"},
			{"nested", "64", 0, "start\ncaught 1 code 0xc00000fd deep 1 limit+0x1000\nok\n"},
			{"limits", "64", 0, ""},
		} {
			t.Run(where+"/"+tc.mode+"/"+tc.frame, func(t *testing.T) {
				r := runGuest(t, "engine_stack.exe", guestOpts{Args: []string{where, tc.mode, tc.frame}})
				out := strings.ReplaceAll(r.Stdout, "\r\n", "\n")
				if tc.mode == "limits" {
					reserve := map[string]string{"main": "0x300000", "thread": "0x40000", "fiber": "0x80000"}[where]
					tc.out = "reserve " + reserve + " guard 0x3000 local 1\nguarantee 0x8000 guard 0xa000\n" +
						"start\ncaught 1 code 0xc00000fd deep 1 limit+0x1000\nok\n"
				}
				if r.Code != tc.code || out != tc.out {
					t.Fatalf("code %#x, want %#x\nstdout %q\nwant   %q\nstderr %s", r.Code, tc.code, out, tc.out, r.Stderr)
				}
				if tc.code == overflow && !strings.Contains(r.Stderr, "stack overflow") {
					t.Errorf("stderr does not name the stack overflow: %s", r.Stderr)
				}
			})
		}
	}
}
