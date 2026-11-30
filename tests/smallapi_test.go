package tests

import (
	"strings"
	"testing"
	"time"
)

// A program linked against msvcrt.dll with the classic MinGW start-up code.
func TestMsvcrtHello(t *testing.T) {
	r := runGuest(t, "hello_msvcrt.exe", guestOpts{Args: []string{"A"}, Timeout: 20 * time.Second})
	want := "Hello from msvcrt, argc=2 argv1=A\r\n" +
		"cmdline has exe: 1, lconv_init 0, point \".\"\r\n" +
		"env 1, float 2.50, OS Windows_NT\r\n" +
		"fmode 8000\r\n" +
		"onexit 1\r\n"
	if r.Code != 7 || strings.ReplaceAll(r.Stdout, "\r\n", "\n") != strings.ReplaceAll(want, "\r\n", "\n") || strings.TrimSpace(r.Stderr) != "to stderr" {
		t.Fatalf("code %d\nstdout:\n%s\nstderr:\n%s", r.Code, r.Stdout, r.Stderr)
	}
}

// APCs, ReadFileEx/WriteFileEx, Toolhelp32, psapi, pool timers and waits.
func TestAPCToolhelp(t *testing.T) {
	r := runGuest(t, "apc_toolhelp.exe", guestOpts{Timeout: 60 * time.Second})
	if r.Code != 0 || !strings.Contains(r.Stdout, "all ok") {
		t.Fatalf("code %d\nstdout:\n%s\nstderr:\n%s", r.Code, r.Stdout, r.Stderr)
	}
	if !strings.Contains(r.Stderr, "0xc0000602") {
		t.Fatalf("no fail-fast report on stderr:\n%s", r.Stderr)
	}
}
