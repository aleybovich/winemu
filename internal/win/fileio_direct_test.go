package win

import (
	"bytes"
	"os"
	"testing"

	"winemu/internal/mem"
)

// ReadFile/WriteFile on regular files: sizes, chunk boundaries, short reads,
// EOF, OVERLAPPED offsets, file position, watched code pages, shared memory
// and faulting buffers (pinning the behaviour of the staging-buffer code).

const (
	fileCurrent    = 1
	excAccessViol  = 0xC0000005
	directFileSize = 3*mem.ChunkSize + 100
)

func ioPattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*13) ^ seed
	}
	return b
}

// openTestFile creates name with content and opens it with access.
func openTestFile(t *testing.T, h *testEmu, name string, content []byte, access uint64) (uint64, string) {
	t.Helper()
	path := tempFilePath(t, h, name)
	host := h.E.fs.toHost(path)
	if err := os.WriteFile(host, content, 0o644); err != nil {
		t.Fatal(err)
	}
	fh := h.call(dK32, "CreateFileW", h.wstr(path), access, 3, 0, 3 /*OPEN_EXISTING*/, 0x80, 0)
	if fh == invalidHandle || fh == 0 {
		t.Fatalf("CreateFileW: err %d", h.lastError())
	}
	return fh, host
}

func filePos(t *testing.T, h *testEmu, fh uint64) uint64 {
	t.Helper()
	out := h.alloc(8)
	if h.call(dK32, "SetFilePointerEx", fh, 0, out, fileCurrent) != 1 {
		t.Fatalf("SetFilePointerEx: err %d", h.lastError())
	}
	return h.r64(out)
}

// chunkBuf maps chunks of guest memory at a chunk-aligned base.
func chunkBuf(t *testing.T, h *testEmu, chunks int) uint64 {
	t.Helper()
	r, err := h.E.Mem.Alloc(uint64(chunks)*mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "io test")
	if err != nil {
		t.Fatal(err)
	}
	return r.Base
}

func overlapped(h *testEmu, off uint64) uint64 {
	ov := h.alloc(32)
	h.w64(ov, 0xAAAA)
	h.w64(ov+8, 0xBBBB)
	h.w32(ov+16, uint32(off))
	h.w32(ov+20, uint32(off>>32))
	return ov
}

func TestReadFileRegularSync(t *testing.T) {
	h := newTestEmu(t)
	content := ioPattern(directFileSize, 0x5A)
	fh, _ := openTestFile(t, h, "rd.bin", content, qaGenericRW)
	if !regularFile(h.E.fileObj(fh)) || regularFile(h.E.fileObj(stdOutputHandle)) {
		t.Fatal("regularFile classification")
	}
	base := chunkBuf(t, h, 4)
	buf := base + mem.ChunkSize - 7
	nr := h.alloc(4)
	pos := uint64(0)
	for _, c := range []struct {
		n, want int
	}{
		{0, 0},
		{1, 1},
		{2*mem.ChunkSize + 20, 2*mem.ChunkSize + 20},               // 3 guest chunks
		{2 * mem.ChunkSize, directFileSize - 2*mem.ChunkSize - 21}, // short read
		{10, 0}, // at EOF
	} {
		h.w32(nr, 0xFFFF)
		h.E.Mem.Fill(base, 0xCC, 4*mem.ChunkSize)
		if r := h.call(dK32, "ReadFile", fh, buf, uint64(c.n), nr, 0); r != 1 {
			t.Fatalf("ReadFile(%d) = %d err %d", c.n, r, h.lastError())
		}
		if got := int(h.r32(nr)); got != c.want {
			t.Fatalf("ReadFile(%d) read %d, want %d", c.n, got, c.want)
		}
		if !bytes.Equal(h.read(buf, c.want), content[pos:pos+uint64(c.want)]) {
			t.Fatalf("ReadFile(%d) contents", c.n)
		}
		if h.E.Mem.R8(buf+uint64(c.want)) != 0xCC || h.E.Mem.R8(buf-1) != 0xCC {
			t.Fatalf("ReadFile(%d) wrote outside the read bytes", c.n)
		}
		pos += uint64(c.want)
		if p := filePos(t, h, fh); p != pos {
			t.Fatalf("after ReadFile(%d) pos %d, want %d", c.n, p, pos)
		}
	}
}

func TestReadFileRegularOverlapped(t *testing.T) {
	h := newTestEmu(t)
	content := ioPattern(directFileSize, 0x33)
	fh, _ := openTestFile(t, h, "ov.bin", content, qaGenericRW)
	base := chunkBuf(t, h, 3)
	buf := base + mem.ChunkSize - 3
	size := uint64(directFileSize)
	for _, c := range []struct {
		off  uint64
		n    int
		want int
	}{
		{5, 100, 100},
		{mem.ChunkSize - 3, mem.ChunkSize + 9, mem.ChunkSize + 9},
		{size - 10, 100, 10}, // short
		{size, 10, 0},        // at EOF: ERROR_HANDLE_EOF
		{size + 1000, 10, 0}, // beyond EOF: the same
		{0, 0, 0},
	} {
		ov := overlapped(h, c.off)
		ret, st := uint64(1), uint64(0)
		if c.n > 0 && c.want == 0 {
			ret, st = 0, 0xC0000011
		}
		if r := h.call(dK32, "ReadFile", fh, buf, uint64(c.n), 0, ov); r != ret || r == 0 && h.lastError() != errHandleEOF {
			t.Fatalf("ReadFile(off %d) = %d err %d", c.off, r, h.lastError())
		}
		if h.r64(ov) != st || h.r64(ov+8) != uint64(c.want) {
			t.Fatalf("ReadFile(off %d) Internal %#x InternalHigh %d, want 0, %d", c.off, h.r64(ov), h.r64(ov+8), c.want)
		}
		if c.want > 0 && !bytes.Equal(h.read(buf, c.want), content[c.off:c.off+uint64(c.want)]) {
			t.Fatalf("ReadFile(off %d) contents", c.off)
		}
		if p := filePos(t, h, fh); p != c.off+uint64(c.want) {
			t.Fatalf("after ReadFile(off %d) pos %d, want %d", c.off, p, c.off+uint64(c.want))
		}
	}
}

func TestWriteFileRegular(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "wr.bin", nil, qaGenericRW)
	base := chunkBuf(t, h, 4)
	src := ioPattern(4*mem.ChunkSize, 0x77)
	h.write(base, src)
	var want []byte
	nw := h.alloc(4)
	for _, n := range []int{0, 1, 2*mem.ChunkSize + 20} {
		buf := base + mem.ChunkSize - 7
		h.w32(nw, 0xFFFF)
		if r := h.call(dK32, "WriteFile", fh, buf, uint64(n), nw, 0); r != 1 || h.r32(nw) != uint32(n) {
			t.Fatalf("WriteFile(%d) = %d wrote %d err %d", n, r, h.r32(nw), h.lastError())
		}
		want = append(want, src[mem.ChunkSize-7:mem.ChunkSize-7+n]...)
		if p := filePos(t, h, fh); p != uint64(len(want)) {
			t.Fatalf("after WriteFile(%d) pos %d", n, p)
		}
	}
	// OVERLAPPED: at an offset, past EOF (gap), at the current position
	// (FILE_USE_FILE_POINTER_POSITION) and at the end (offset -1)
	for _, c := range []struct{ off, n uint64 }{{3, 5}, {uint64(len(want)) + 10, 4}, {3, 2}, {^uint64(0) - 1, 4}, {^uint64(0), 6}} {
		ov := overlapped(h, c.off)
		at := c.off
		switch c.off {
		case ^uint64(0) - 1:
			at = filePos(t, h, fh)
		case ^uint64(0):
			at = uint64(len(want))
		}
		if r := h.call(dK32, "WriteFile", fh, base, c.n, 0, ov); r != 1 || h.r64(ov) != 0 || h.r64(ov+8) != c.n {
			t.Fatalf("WriteFile(off %#x) = %d Internal %#x InternalHigh %d", c.off, r, h.r64(ov), h.r64(ov+8))
		}
		if end := at + c.n; end > uint64(len(want)) {
			want = append(want, make([]byte, end-uint64(len(want)))...)
		}
		copy(want[at:], src[:c.n])
		if p := filePos(t, h, fh); p != at+c.n {
			t.Fatalf("after WriteFile(off %#x) pos %d, want %d", c.off, p, at+c.n)
		}
	}
	got, err := os.ReadFile(host)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("file contents differ (len %d, want %d) %v", len(got), len(want), err)
	}
}

func TestWriteFileAppendOverlapped(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "ap.bin", []byte("0123456789"), 0x80000000|fileAppendData)
	data := h.astr("abc")
	for _, ov := range []uint64{0, overlapped(h, 2)} {
		if r := h.call(dK32, "WriteFile", fh, data, 3, 0, ov); r != 1 {
			t.Fatalf("WriteFile append = %d err %d", r, h.lastError())
		}
	}
	if got, _ := os.ReadFile(host); string(got) != "0123456789abcabc" {
		t.Fatalf("append contents %q", got)
	}
	if p := filePos(t, h, fh); p != 16 {
		t.Fatalf("append pos %d", p)
	}
}

func TestReadFileIntoWatchedCode(t *testing.T) {
	h := newTestEmu(t)
	fh, _ := openTestFile(t, h, "code.bin", ioPattern(0x3000, 1), qaGenericRW)
	m := h.E.Mem
	base := chunkBuf(t, h, 1)
	m.W8(base, 0) // materialise
	var hits []uint64
	prev := m.OnCodeWrite
	m.OnCodeWrite = func(p uint64) {
		hits = append(hits, p)
		if prev != nil {
			prev(p)
		}
	}
	defer func() { m.OnCodeWrite = prev }()
	m.WatchCode(base + 0x2000)
	// bytes read end before the watched page: no invalidation
	ov := overlapped(h, 0x3000-0x100)
	if h.call(dK32, "ReadFile", fh, base+0x1F00, 0x1000, 0, ov) != 1 || h.r64(ov+8) != 0x100 || len(hits) != 0 {
		t.Fatalf("short read: got %d hits %v", h.r64(ov+8), hits)
	}
	if h.call(dK32, "ReadFile", fh, base+0x1F00, 0x200, 0, overlapped(h, 0)) != 1 {
		t.Fatal("ReadFile")
	}
	if len(hits) != 1 || hits[0] != base+0x2000 || !m.CodeWritten {
		t.Fatalf("code page hits %v written %v", hits, m.CodeWritten)
	}
}

func TestFileIOSharedMemory(t *testing.T) {
	h := newTestEmu(t)
	content := ioPattern(directFileSize, 0x11)
	fh, host := openTestFile(t, h, "sh.bin", content, qaGenericRW)
	const shBase = 0x43000000
	sec := mem.NewSection(3 * mem.ChunkSize)
	if _, err := h.E.Mem.MapSection(shBase, sec, 0, 3*mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "io shared"); err != nil {
		t.Fatal(err)
	}
	other := mem.New()
	if _, err := other.MapSection(shBase, sec, 0, 3*mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "view"); err != nil {
		t.Fatal(err)
	}
	n := 2*mem.ChunkSize + 30
	buf := uint64(shBase + mem.ChunkSize/2)
	nr := h.alloc(4)
	if h.call(dK32, "ReadFile", fh, buf, uint64(n), nr, 0) != 1 || h.r32(nr) != uint32(n) {
		t.Fatalf("ReadFile shared: %d err %d", h.r32(nr), h.lastError())
	}
	if !bytes.Equal(other.ReadBytes(buf, n), content[:n]) {
		t.Fatal("other view does not see the read bytes")
	}
	other.Write(buf, ioPattern(n, 0x99))
	if h.call(dK32, "WriteFile", fh, buf, uint64(n), nr, overlapped(h, 0)) != 1 || h.r32(nr) != uint32(n) {
		t.Fatalf("WriteFile shared: %d err %d", h.r32(nr), h.lastError())
	}
	if got, _ := os.ReadFile(host); !bytes.Equal(got[:n], ioPattern(n, 0x99)) || !bytes.Equal(got[n:], content[n:]) {
		t.Fatal("file contents after WriteFile from shared memory")
	}
}

// partlyUnmapped returns a buffer whose first 10 bytes are mapped.
func partlyUnmapped(t *testing.T, h *testEmu) uint64 {
	t.Helper()
	const b = 0x44000000
	if !h.E.Mem.IsFree(b, 2*mem.ChunkSize) {
		t.Fatal("test range in use")
	}
	if _, err := h.E.Mem.Map(b, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "edge"); err != nil {
		t.Fatal(err)
	}
	return b + mem.ChunkSize - 10
}

func TestReadFilePartlyUnmappedShortRead(t *testing.T) {
	h := newTestEmu(t)
	fh, _ := openTestFile(t, h, "u1.bin", []byte("abcde"), qaGenericRW)
	buf := partlyUnmapped(t, h)
	nr := h.alloc(4)
	// the bytes read fit in the mapped part: no fault
	if h.call(dK32, "ReadFile", fh, buf, 100, nr, 0) != 1 || h.r32(nr) != 5 || string(h.read(buf, 5)) != "abcde" {
		t.Fatalf("ReadFile = %d err %d", h.r32(nr), h.lastError())
	}
}

func TestReadFilePartlyUnmappedFaults(t *testing.T) {
	h := newTestEmu(t)
	content := ioPattern(200, 3)
	fh, _ := openTestFile(t, h, "u2.bin", content, qaGenericRW)
	buf := partlyUnmapped(t, h)
	_, exited, code := h.tryCall(dK32, "ReadFile", fh, buf, 100, 0, 0)
	if !exited || code != excAccessViol {
		t.Fatalf("ReadFile into partly unmapped buffer: exited %v code %#x", exited, code)
	}
	if !bytes.Equal(h.read(buf, 10), content[:10]) {
		t.Fatal("mapped prefix not written")
	}
}

func TestWriteFilePartlyUnmappedFaults(t *testing.T) {
	h := newTestEmu(t)
	fh, host := openTestFile(t, h, "u3.bin", nil, qaGenericRW)
	buf := partlyUnmapped(t, h)
	_, exited, code := h.tryCall(dK32, "WriteFile", fh, buf, 100, 0, 0)
	if !exited || code != excAccessViol {
		t.Fatalf("WriteFile from partly unmapped buffer: exited %v code %#x", exited, code)
	}
	if st, err := os.Stat(host); err != nil || st.Size() != 0 {
		t.Fatalf("file written before the fault: %v %v", st.Size(), err)
	}
}
