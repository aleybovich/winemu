package jit

import (
	"fmt"
	"sync"
	"testing"
)

// TestFreeReuseExecutes: code written into a reused slot runs, not the old
// code (the icache is invalidated for the new write).
func TestFreeReuseExecutes(t *testing.T) {
	a := newArena(t, 1<<14)
	p := emit(t, a, movzX0(1), insRet)
	if r := Call(p, 0); r != 1 {
		t.Fatalf("first block returned %d", r)
	}
	if err := a.Free(p, 8); err != nil {
		t.Fatal(err)
	}
	q := emit(t, a, movzX0(2), insRet)
	if q != p {
		t.Fatalf("reused slot at %#x, want %#x", q, p)
	}
	if r := Call(q, 0); r != 2 {
		t.Fatalf("reused slot returned %d, want 2", r)
	}
	if err := a.Free(q, 8); err != nil {
		t.Fatal(err)
	}
	if err := a.Free(q, 8); err == nil {
		t.Error("double Free succeeded")
	}
	if err := a.Free(a.base+uintptr(a.Size()), 8); err == nil {
		t.Error("Free past the arena succeeded")
	}
	if st := a.Stats(); st.Mapped != a.Size() || st.Live != 0 || st.LiveSlots != 0 || st.HighWater != CodeAlign {
		t.Errorf("Stats %+v", st)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Free(q, 8); err == nil {
		t.Error("Free after Close succeeded")
	}
	if st := a.Stats(); st != (ArenaStats{}) {
		t.Errorf("Stats after Close: %+v", st)
	}
}

// TestFreedSlotNotWritableOrLinkable: Write, Link, Unlink and StubTarget
// reject a freed slot, also when it lies below live slots.
func TestFreedSlotNotWritableOrLinkable(t *testing.T) {
	ar := newArena(t, 1<<14)
	x := assemble(t, ar, BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: 1, Retired: 2}}, Body: addCounter(1)})
	y := assemble(t, ar, BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: 2, Retired: 2}}, Body: addCounter(2)})
	z := assemble(t, ar, BlockSpec{Insns: 2, Stubs: []StubSpec{{Op: 3, Retired: 2}}, Body: addCounter(3)})
	if err := ar.Free(y.Entry, y.Size); err != nil {
		t.Fatal(err)
	}
	never := func([]byte) { t.Error("callback ran for a freed range") }
	if err := ar.Write(y.Entry, 4, never); err == nil {
		t.Error("Write into a freed slot succeeded")
	}
	if err := ar.Write(x.Entry, int(y.Entry-x.Entry)+4, never); err == nil {
		t.Error("Write reaching into a freed slot succeeded")
	}
	if err := ar.Link(x.Stubs[0].Addr, y.Chain); err == nil {
		t.Error("Link to a freed block succeeded")
	}
	if err := ar.Link(y.Stubs[0].Addr, z.Chain); err == nil {
		t.Error("Link of a freed stub succeeded")
	}
	if err := ar.Unlink(y.Stubs[0].Addr); err == nil {
		t.Error("Unlink of a freed stub succeeded")
	}
	if _, _, err := ar.StubTarget(y.Stubs[0].Addr); err == nil {
		t.Error("StubTarget of a freed stub succeeded")
	}
	// live neighbours are unaffected
	if err := ar.Link(x.Stubs[0].Addr, z.Chain); err != nil {
		t.Fatalf("Link between live blocks: %v", err)
	}
	if got, want := run(x.Entry, &exitState{Budget: 10}), stubExit(z.Stubs[0]); got != want {
		t.Errorf("chained exit %+v, want %+v", got, want)
	}
}

// TestConcurrentAllocFree: goroutines allocate, write, run and free their
// own slots concurrently (run with -race).
func TestConcurrentAllocFree(t *testing.T) {
	a := newArena(t, 1<<16)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 300 {
				k := uint16(g*1000 + i)
				words := []uint32{movzX0(k), insRet}
				if i%3 == 0 {
					words = []uint32{movzX0(k), insRet, insRet, insRet, insRet, insRet} // other size class
				}
				p, err := emitErr(a, words...)
				if err != nil {
					errs <- err
					return
				}
				if r := Call(p, 0); r != uintptr(k) {
					errs <- fmt.Errorf("goroutine %d: slot %#x returned %d, want %d", g, p, r, k)
					return
				}
				if err := a.Free(p, 4*len(words)); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if st := a.Stats(); st.Live != 0 || st.Bump != 0 {
		t.Errorf("after all frees: %+v", st)
	}
}
