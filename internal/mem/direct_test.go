package mem

import (
	"bytes"
	"testing"
)

// pattern returns n bytes that differ from their neighbours' positions.
func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) + seed
	}
	return b
}

// feed returns a fill/use callback that copies from or to src, recording the
// piece lengths, and stops after limit bytes.
func feed(src []byte, limit int, pieces *[]int, toGuest bool) func([]byte) int {
	off := 0
	return func(p []byte) int {
		*pieces = append(*pieces, len(p))
		k := min(len(p), limit-off)
		if toGuest {
			copy(p[:k], src[off:])
		} else {
			copy(src[off:], p[:k])
		}
		off += k
		return k
	}
}

func TestWriteFuncChunkPieces(t *testing.T) {
	m := New()
	if _, err := m.Map(0x100000, 4*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
		t.Fatal(err)
	}
	a := uint64(0x100000 + ChunkSize - 100) // spans 3 chunks
	n := 2*ChunkSize + 50
	src := pattern(n, 1)
	var pieces []int
	if got := m.WriteFunc(a, n, feed(src, n, &pieces, true)); got != n {
		t.Fatalf("WriteFunc = %d, want %d", got, n)
	}
	if want := []int{100, ChunkSize, ChunkSize - 50}; len(pieces) != 3 || pieces[0] != want[0] || pieces[1] != want[1] || pieces[2] != want[2] {
		t.Fatalf("pieces %v, want %v", pieces, want)
	}
	if !bytes.Equal(m.ReadBytes(a, n), src) {
		t.Fatal("contents differ")
	}
	// short fill: stops in the second piece; nothing past it is touched
	m.Fill(a, 0xEE, uint64(n))
	pieces = nil
	if got := m.WriteFunc(a, n, feed(src, 300, &pieces, true)); got != 300 || len(pieces) != 2 {
		t.Fatalf("short WriteFunc = %d pieces %v", got, pieces)
	}
	if !bytes.Equal(m.ReadBytes(a, 300), src[:300]) || m.R8(a+300) != 0xEE {
		t.Fatal("short write contents")
	}
	// ReadFunc sees the same pieces and bytes
	out := make([]byte, n)
	pieces = nil
	m.Write(a, src)
	if got := m.ReadFunc(a, n, feed(out, n, &pieces, false)); got != n || len(pieces) != 3 || !bytes.Equal(out, src) {
		t.Fatalf("ReadFunc = %d pieces %v", got, pieces)
	}
	if got := m.WriteFunc(a, 0, func([]byte) int { t.Fatal("fill called for n=0"); return 0 }); got != 0 {
		t.Fatal("n=0")
	}
}

func TestWriteFuncWatchedCode(t *testing.T) {
	m, hits := watchedMem(t)
	// stored bytes end before the watched page 0x101000: no hit
	if got := m.WriteFunc(0x100f00, 0x200, func(p []byte) int { return 0x100 }); got != 0x100 || len(*hits) != 0 {
		t.Fatalf("got %d hits %v", got, *hits)
	}
	m.WriteFunc(0x100f00, 0x200, func(p []byte) int { copy(p, pattern(len(p), 3)); return len(p) })
	if len(*hits) != 1 || (*hits)[0] != 0x101000 || !m.CodeWritten {
		t.Fatalf("hits %v", *hits)
	}
}

func TestWriteFuncJournal(t *testing.T) {
	m := New()
	if _, err := m.Map(0x100000, 2*ChunkSize, PageReadWrite, MemPrivate, "t"); err != nil {
		t.Fatal(err)
	}
	a := uint64(0x100000 + ChunkSize - 8)
	m.Write(a, pattern(16, 5))
	m.BeginJournal()
	m.WriteFunc(a, 16, func(p []byte) int { clear(p); p[0] = 0xAB; return len(p) })
	j, _ := m.EndJournal()
	if len(j) != 2 || j[0].Addr != a || j[1].Addr != a+8 {
		t.Fatalf("journal %+v", j)
	}
	m.Undo(j)
	if !bytes.Equal(m.ReadBytes(a, 16), pattern(16, 5)) {
		t.Fatal("undo did not restore")
	}
}

func TestWriteFuncShared(t *testing.T) {
	a, b, _ := twoViews(t, 3*ChunkSize)
	n := 2*ChunkSize + 10
	src := pattern(n, 9)
	var pieces []int
	if got := a.WriteFunc(testBaseA+ChunkSize-5, n-20, feed(src, n, &pieces, true)); got != n-20 {
		t.Fatalf("WriteFunc shared = %d", got)
	}
	if !bytes.Equal(b.ReadBytes(testBaseB+ChunkSize-5, n-20), src[:n-20]) {
		t.Fatal("other view does not see the bytes")
	}
	out := make([]byte, n-20)
	pieces = nil
	if got := b.ReadFunc(testBaseB+ChunkSize-5, n-20, feed(out, n, &pieces, false)); got != n-20 || !bytes.Equal(out, src[:n-20]) {
		t.Fatalf("ReadFunc shared = %d", got)
	}
}

func TestCanAccessAndFault(t *testing.T) {
	m := New()
	r, err := m.Map(0x100000, 2*ChunkSize, PageReadWrite, MemPrivate, "t")
	if err != nil {
		t.Fatal(err)
	}
	end := uint64(0x100000 + 2*ChunkSize)
	for _, c := range []struct {
		a, n uint64
		ok   bool
	}{
		{0x100000, 0, true},
		{0x100000, 2 * ChunkSize, true},
		{end - 10, 10, true},
		{end - 10, 11, false},
		{end, 1, false},
		{0x90000, 0x10001, false},
		{^uint64(0) - 2, 8, false},
	} {
		if got := m.CanAccess(c.a, c.n); got != c.ok {
			t.Errorf("CanAccess(%#x, %#x) = %v, want %v", c.a, c.n, got, c.ok)
		}
	}
	// decommitted, unmaterialised chunk faults; CanAccess agrees
	r.Reserve()
	m.SetCommitted(r, 0x100000, ChunkSize, true)
	if m.CanAccess(0x100000, ChunkSize+1) || !m.CanAccess(0x100000, ChunkSize) {
		t.Fatal("CanAccess commit state")
	}
	defer func() {
		f, ok := recover().(*Fault)
		if !ok || f.Addr != 0x100000+ChunkSize || !f.Write {
			t.Fatalf("recover = %v", f)
		}
		if m.R8(end-ChunkSize-1) != 1 {
			t.Fatal("bytes before the fault not stored")
		}
	}()
	m.WriteFunc(end-ChunkSize-1, 2, func(p []byte) int { clear(p); p[0] = 1; return len(p) })
	t.Fatal("no fault")
}
