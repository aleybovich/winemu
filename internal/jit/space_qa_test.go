package jit

import (
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// A fault in native code unwinds out of ExecBlock with inNative still set
// (the code cache's state is then unknown). Process exit after it
// (win.runProcess recovers the fault, then endProcess calls cpu.ReleaseCode)
// must not panic over the fault's report: the space is forgotten and its
// arena is left mapped.
func TestReleaseAfterNativeFault(t *testing.T) {
	if !Available {
		t.Skip("JIT unavailable on this host")
	}
	x, err := NewExecutor(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	m := mem.New()
	sp := x.spaceOf(cpu.New(m))
	if sp.ar, err = NewArena(x.arenaSize); err != nil {
		t.Fatal(err)
	}
	ar := sp.ar
	defer ar.Close()
	sp.inNative = true // as after a panic out of Call
	cpu.ReleaseCode(m)
	if _, ok := x.SpaceInfo(m); ok || x.Stats().Released != 1 {
		t.Fatalf("space not released: %+v", x.Stats())
	}
	if _, err := ar.Alloc(16); err != nil {
		t.Fatalf("arena of a space with native code in an unknown state was closed: %v", err)
	}
	// a quiet space is released with its arena
	m = mem.New()
	sp = x.spaceOf(cpu.New(m))
	if sp.ar, err = NewArena(x.arenaSize); err != nil {
		t.Fatal(err)
	}
	ar2 := sp.ar
	cpu.ReleaseCode(m)
	if _, err := ar2.Alloc(16); err != ErrClosed {
		t.Fatalf("arena not closed: %v", err)
	}
}
