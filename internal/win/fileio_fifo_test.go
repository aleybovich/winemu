//go:build unix

package win

import (
	"bytes"
	"os"
	"syscall"
	"testing"

	"winemu/internal/mem"
)

// A host FIFO opened through CreateFile is not a regular file: ReadFile
// returns what one read delivers instead of reading on, chunk by chunk,
// until the buffer is full (which would block).
func TestReadFileHostFIFOSingleRead(t *testing.T) {
	h := newTestEmu(t)
	path := tempFilePath(t, h, "fifo")
	host := h.E.fs.toHost(path)
	if err := syscall.Mkfifo(host, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	fh := h.call(dK32, "CreateFileW", h.wstr(path), qaGenericRW, 3, 0, 3 /*OPEN_EXISTING*/, 0x80, 0)
	if fh == invalidHandle || fh == 0 {
		t.Fatalf("CreateFileW: err %d", h.lastError())
	}
	if regularFile(h.E.fileObj(fh)) {
		t.Fatal("a FIFO counts as a regular file")
	}
	w, err := os.OpenFile(host, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := []byte("7 bytes")
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	// the first chunk piece of the buffer is exactly as long as the data
	buf := chunkBuf(t, h, 2) + mem.ChunkSize - uint64(len(data))
	nread := h.alloc(4)
	if r := h.call(dK32, "ReadFile", fh, buf, 100, nread, 0); r != 1 || h.r32(nread) != uint32(len(data)) {
		t.Fatalf("ReadFile = %d, %d bytes, err %d", r, h.r32(nread), h.lastError())
	}
	if got := h.E.Mem.ReadBytes(buf, len(data)); !bytes.Equal(got, data) {
		t.Fatalf("data %q", got)
	}
	h.call(dK32, "CloseHandle", fh)
}
