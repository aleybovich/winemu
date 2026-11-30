package jit

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// rssKiB is the resident size of this process in KiB (ps), ok false when it
// cannot be read.
func rssKiB() (int, bool) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return n, err == nil
}

// Many arenas of DefaultArenaSize (one per guest process) cost address
// space only: MAP_JIT pages are committed when code is written, so resident
// memory grows by the pages written, not by the arena size.
func TestManyDefaultArenasLazy(t *testing.T) {
	const n = 32
	before, ok := rssKiB()
	ars := make([]*Arena, 0, n)
	defer func() {
		for _, a := range ars {
			_ = a.Close()
		}
	}()
	for range n {
		a, err := NewArena(DefaultArenaSize)
		if err != nil {
			t.Fatalf("NewArena(%d) #%d: %v", DefaultArenaSize, len(ars), err)
		}
		ars = append(ars, a)
		p := emit(t, a, movzX0(uint16(len(ars))), insRet) // one page written
		if r := Call(p, 0); r != uintptr(len(ars)) {
			t.Fatalf("arena %d: code returned %d", len(ars), r)
		}
		if st := a.Stats(); st.Mapped != DefaultArenaSize || st.Live != CodeAlign || st.HighWater != CodeAlign {
			t.Fatalf("arena %d: Stats %+v", len(ars), st)
		}
	}
	if after, ok2 := rssKiB(); ok && ok2 {
		grown := after - before
		t.Logf("%d arenas of %d MiB: resident +%d KiB", n, DefaultArenaSize>>20, grown)
		if limit := DefaultArenaSize / 1024; grown > limit { // all n arenas: less than one arena committed
			t.Fatalf("resident memory grew by %d KiB for %d arenas with one page written each, more than %d KiB", grown, n, limit)
		}
	} else {
		t.Log("resident size not readable (ps): only the arenas' Stats checked")
	}
	for i, a := range ars {
		if err := a.Close(); err != nil {
			t.Fatalf("close arena %d: %v", i, err)
		}
		if st := a.Stats(); st != (ArenaStats{}) {
			t.Fatalf("closed arena %d: Stats %+v", i, st)
		}
	}
	ars = nil
}
