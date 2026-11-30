package jit

import (
	"encoding/binary"
	"sync"
	"testing"
)

// TestQAFreeRangeEdges: the edges of the "lies in live slots" check of Write
// and Link around a freed slot between two live ones.
func TestQAFreeRangeEdges(t *testing.T) {
	ar := newArena(t, 1<<14)
	spec := func(op uint32) BlockSpec {
		return BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: op, Retired: 2}}, Body: addCounter(uint64(op))}
	}
	x, y, z := assemble(t, ar, spec(1)), assemble(t, ar, spec(2)), assemble(t, ar, spec(3))
	if err := ar.Free(y.Entry, y.Size); err != nil {
		t.Fatal(err)
	}
	gap := int(y.Entry - x.Entry)
	hole := int(z.Entry - y.Entry)
	nop := func([]byte) {}
	for _, c := range []struct {
		name string
		addr uintptr
		n    int
		ok   bool
	}{
		{"exactly the free range", y.Entry, hole, false},
		{"last byte of the free range", z.Entry - 1, 1, false},
		{"from the free range into the live slot above", z.Entry - 4, 8, false},
		{"from the live slot below into the free range", y.Entry - 4, 8, false},
		{"spanning the free range", x.Entry, gap + hole + 4, false},
		{"zero length in a live slot", x.Entry, 0, false},
		{"zero length at the free range", y.Entry, 0, false},
		{"ending exactly at the free range", x.Entry, gap, true},
		{"starting exactly after the free range", z.Entry, 4, true},
	} {
		if err := ar.Write(c.addr, c.n, nop); (err == nil) != c.ok {
			t.Errorf("Write %s: err = %v, want ok = %v", c.name, err, c.ok)
		}
	}

	// The freed space is reallocated without being written: the slot still
	// holds y's code and the allocation check passes again, so a Link to
	// y's old chained entry is accepted. This is the documented "content
	// undefined until written" state; the test only records it.
	n := y.Size
	p, err := ar.Alloc(n)
	if err != nil || p != y.Entry {
		t.Fatalf("Alloc(%d) = %#x, %v, want the freed slot %#x", n, p, err, y.Entry)
	}
	err = ar.Link(x.Stubs[0].Addr, y.Chain)
	t.Logf("Link to a stale chained entry in a reallocated, not yet rewritten slot: err = %v", err)
	if err == nil {
		if err := ar.Unlink(x.Stubs[0].Addr); err != nil {
			t.Fatal(err)
		}
	}

	// Once the new owner has written other code there, the old chained entry
	// is the middle of a live slot: the allocation check passes and the head
	// signature check rejects it.
	if err := ar.Write(p, n, func(b []byte) {
		for i := 0; i < len(b); i += 4 {
			binary.LittleEndian.PutUint32(b[i:], insRet)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !ar.allocatedLocked(y.Chain, 8) {
		t.Fatal("the old chained entry is not in live space after reallocation")
	}
	if err := ar.Link(x.Stubs[0].Addr, y.Chain); err == nil {
		t.Error("Link to an old chained entry inside a rewritten slot succeeded")
	}
	if err := ar.Link(y.Stubs[0].Addr, z.Chain); err == nil {
		t.Error("Link of an old stub address inside a rewritten slot succeeded")
	}
	if _, _, err := ar.StubTarget(y.Stubs[0].Addr); err == nil {
		t.Error("StubTarget of an old stub address inside a rewritten slot succeeded")
	}
	if got, linked, err := ar.StubTarget(x.Stubs[0].Addr); err != nil || linked {
		t.Errorf("x's stub after the rejected links: %#x, %v, %v", got, linked, err)
	}
}

// TestQAFreeDuringWrite: slots are freed and reallocated while another
// goroutine keeps rewriting and running its own slot (run with -race).
func TestQAFreeDuringWrite(t *testing.T) {
	a := newArena(t, 1<<14)
	low := emit(t, a, movzX0(0), insRet)  // below the churn
	keep := emit(t, a, movzX0(0), insRet) // next to the churn
	var wg sync.WaitGroup
	errc := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 2000 {
			n := 8 + 16*(i%3)
			p, err := a.Alloc(n)
			if err != nil {
				errc <- err
				return
			}
			q, err := a.Alloc(8)
			if err == nil {
				err = a.Free(p, n) // a hole below q
			}
			if err == nil {
				err = a.Free(q, 8) // coalesces and lowers the bump pointer
			}
			if err != nil {
				errc <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 2000 {
			for _, p := range []uintptr{low, keep} {
				k := uint16(i)
				if err := a.Write(p, 4, func(b []byte) { binary.LittleEndian.PutUint32(b, movzX0(k)) }); err != nil {
					errc <- err
					return
				}
				if r := Call(p, 0); r != uintptr(k) {
					t.Errorf("slot %#x returned %d, want %d", p, r, k)
					return
				}
			}
			_ = a.Stats()
		}
	}()
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Error(err)
	}
	if st := a.Stats(); st.LiveSlots != 2 || st.Live != 2*CodeAlign || st.Free != 0 {
		t.Errorf("stats %+v", st)
	}
}
