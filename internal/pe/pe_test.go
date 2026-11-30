package pe

import (
	"os"
	"runtime"
	"testing"
	"weak"
)

// A parsed File must not keep the image bytes alive: modules hold their
// File for the life of the process, and the bytes are already copied into
// guest memory.
func TestParseDoesNotRetainData(t *testing.T) {
	src, err := os.ReadFile("../../testdata/bin/hello.exe")
	if err != nil {
		t.Fatal(err)
	}
	buf := new([1 << 20]byte)
	if len(src) > len(buf) {
		t.Fatalf("hello.exe is %d bytes", len(src))
	}
	copy(buf[:], src)
	w := weak.Make(buf)
	f, err := Parse(buf[:len(src)])
	if err != nil {
		t.Fatal(err)
	}
	buf = nil
	runtime.GC()
	runtime.GC()
	if w.Value() != nil {
		t.Fatal("File keeps the image bytes reachable")
	}
	if len(f.Sections) == 0 || f.SizeOfImage == 0 {
		t.Fatalf("parse result looks empty: %+v", f)
	}
	runtime.KeepAlive(f)
}
