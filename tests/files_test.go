package tests

import (
	"strings"
	"testing"
	"time"
)

// Symbolic links, walks and change notifications in a Go program.
func TestFsLinks(t *testing.T) {
	r := runGuest(t, "fs_links.exe", guestOpts{Timeout: 60 * time.Second})
	if r.Code != 0 || !strings.Contains(r.Stdout, "all ok") {
		t.Fatalf("code %d\nstdout:\n%s\nstderr:\n%s", r.Code, r.Stdout, r.Stderr)
	}
}

// Byte-range locks and share modes between processes.
func TestLockShare(t *testing.T) {
	r := runGuest(t, "lock_share.exe", guestOpts{Timeout: 60 * time.Second})
	if r.Code != 0 || !strings.Contains(r.Stdout, "all ok") {
		t.Fatalf("code %d\nstdout:\n%s\nstderr:\n%s", r.Code, r.Stdout, r.Stderr)
	}
}
