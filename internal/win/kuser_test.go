package win

import (
	"testing"
	"time"
)

// KUSER_SHARED_DATA time fields as guest code reads them from memory.
func kuserTimes(h *testEmu) (interrupt, system, tick uint64) {
	k := uint64(kuserBase)
	r := func(lo uint64) uint64 { return uint64(h.r32(lo)) | uint64(h.r32(lo+4))<<32 }
	return r(k + 0x08), r(k + 0x14), r(k + 0x320)
}

func TestKuserMonotonicAndAdvancing(t *testing.T) {
	h := newTestEmu(t)
	i0, s0, t0 := kuserTimes(h)
	if i0 == 0 || s0 == 0 || t0 == 0 {
		t.Fatalf("page not initialised: %d %d %d", i0, s0, t0)
	}
	pi, ps, pt := i0, s0, t0
	start := time.Now()
	calls := 0
	for time.Since(start) < 20*time.Millisecond {
		h.call(dK32, "GetCurrentThreadId")
		i, s, tk := kuserTimes(h)
		if i < pi || tk < pt || s < ps {
			t.Fatalf("time went backwards after %d calls", calls)
		}
		pi, ps, pt = i, s, tk
		calls++
	}
	// 20 ms of API calls only (no slices): the page must have followed
	if el := time.Duration(pi-i0) * 100; el < 15*time.Millisecond {
		t.Fatalf("interrupt time advanced %v over %d calls", el, calls)
	}
	if pt-t0 < 15 || ps-s0 < 150000 {
		t.Fatalf("tick advanced %d ms, system time %d", pt-t0, ps-s0)
	}
}

func TestKuserFreshAfterTimeAPIs(t *testing.T) {
	h := newTestEmu(t)
	out := h.alloc(8)
	// long enough to cross many tick (ms) boundaries inside the throttle window
	start := time.Now()
	for time.Since(start) < 30*time.Millisecond {
		v := h.call(dK32, "GetTickCount64")
		if _, _, tk := kuserTimes(h); tk < v {
			t.Fatalf("page tick %d older than GetTickCount64 %d", tk, v)
		}
		h.call(dK32, "QueryPerformanceCounter", out)
		// QPC = interrupt time - 9000000 (bases 1000000 vs 10000000, both 100 ns)
		if it, _, _ := kuserTimes(h); it-9000000 < h.r64(out) {
			t.Fatalf("page interrupt time %d older than QPC %d", it, h.r64(out))
		}
		h.call(dK32, "GetSystemTimeAsFileTime", out)
		if _, st, _ := kuserTimes(h); st < h.r64(out) {
			t.Fatalf("page system time %d older than GetSystemTimeAsFileTime %d", st, h.r64(out))
		}
	}
}

// The other tick/clock APIs (ntdll, CRT) refresh the page too: a guest
// comparing their result with the page never sees the page behind.
func TestKuserFreshAfterOtherTimeAPIs(t *testing.T) {
	h := newTestEmu(t)
	tb := h.alloc(16)
	start := time.Now()
	for time.Since(start) < 30*time.Millisecond {
		v := h.call(dNt, "NtGetTickCount")
		if _, _, tk := kuserTimes(h); uint64(uint32(tk)) < v {
			t.Fatalf("page tick %d older than NtGetTickCount %d", tk, v)
		}
		v = h.call(dUcrt, "clock")
		if _, _, tk := kuserTimes(h); uint64(uint32(tk-100000)) < v {
			t.Fatalf("page tick %d older than clock %d", tk-100000, v)
		}
		h.call(dUcrt, "_ftime64", tb)
		ft := (h.r64(tb)*1000+uint64(h.E.Mem.R16(tb+8)))*10000 + 116444736000000000
		if _, st, _ := kuserTimes(h); st < ft {
			t.Fatalf("page system time %d older than _ftime64 %d", st, ft)
		}
	}
}

// setKuserTick replaces the cadence clock of updateKUSER for one test.
// Emus must be created after it: e.kuserAt is in the units of that clock.
func setKuserTick(t *testing.T, tick func() uint64, interval uint64) {
	t.Helper()
	pt, pi := kuserTick, kuserTickInterval
	kuserTick, kuserTickInterval = tick, interval
	t.Cleanup(func() { kuserTick, kuserTickInterval = pt, pi })
}

// Staleness bound of updateKUSER, the check every API call runs (Emu.hyper;
// h.call would not do here, it starts a slice and a slice always refreshes).
// With the counter clock the page is left alone below kuserTickInterval ticks, however much host time passed,
// and rewritten from the real clock at the interval.
func TestKuserCadenceCounter(t *testing.T) {
	const interval = 1200
	now := uint64(1 << 40)
	setKuserTick(t, func() uint64 { return now }, interval)
	h := newTestEmu(t)
	i0, s0, t0 := kuserTimes(h)

	time.Sleep(2 * time.Millisecond)
	now += interval - 1
	h.E.updateKUSER()
	if i, s, tk := kuserTimes(h); i != i0 || s != s0 || tk != t0 {
		t.Fatalf("refreshed inside the interval: %d %d %d, was %d %d %d", i, s, tk, i0, s0, t0)
	}

	now++
	h.E.updateKUSER()
	i1, s1, t1 := kuserTimes(h)
	if el := time.Duration(i1-i0) * 100; el < 2*time.Millisecond {
		t.Fatalf("interrupt time advanced %v at the interval, want >= 2ms", el)
	}
	if s1-s0 < 20000 || t1-t0 < 2 {
		t.Fatalf("system time advanced %d, tick %d ms", s1-s0, t1-t0)
	}

	// the refresh restarted the interval
	time.Sleep(time.Millisecond)
	now += interval - 1
	h.E.updateKUSER()
	if i, _, _ := kuserTimes(h); i != i1 {
		t.Fatalf("refreshed %d ticks after a refresh", interval-1)
	}

	// a counter that stepped backwards refreshes instead of stalling the page
	now -= 10 * interval
	h.E.updateKUSER()
	if i, _, _ := kuserTimes(h); i <= i1 {
		t.Fatalf("no refresh after the counter stepped backwards")
	}
}

// Without a counter the monotonic clock decides.
func TestKuserCadenceFallback(t *testing.T) {
	setKuserTick(t, nil, 0)
	h := newTestEmu(t)
	i0, _, _ := kuserTimes(h)
	time.Sleep(2 * time.Millisecond)
	h.E.updateKUSER()
	i1, _, _ := kuserTimes(h)
	if el := time.Duration(i1-i0) * 100; el < 2*time.Millisecond {
		t.Fatalf("interrupt time advanced %v, want >= 2ms", el)
	}
}

func TestKuserTickInit(t *testing.T) {
	tick := func() uint64 { return 0 }
	for _, c := range []struct {
		tick     func() uint64
		hz, want uint64
	}{
		{tick, 24000000, 1200},
		{tick, 1000000, 50},
		{tick, 1000000000, 50000},
		{tick, 10000000000, 500000},
		{tick, 0, 0},
		{tick, 999999, 0},
		{tick, 10000000001, 0},
		{tick, ^uint64(0), 0},
		{nil, 24000000, 0},
	} {
		f, iv := kuserTickInit(c.tick, c.hz)
		if iv != c.want || (f == nil) != (c.want == 0) {
			t.Errorf("kuserTickInit(nil=%v, %d) = nil=%v, %d, want %d", c.tick == nil, c.hz, f == nil, iv, c.want)
		}
	}
}

func BenchmarkUpdateKUSER(b *testing.B) {
	h := newTestEmu(b)
	for b.Loop() {
		h.E.updateKUSER()
	}
}

func BenchmarkUpdateKUSERFallback(b *testing.B) {
	pt, pi := kuserTick, kuserTickInterval
	kuserTick, kuserTickInterval = nil, 0
	defer func() { kuserTick, kuserTickInterval = pt, pi }()
	h := newTestEmu(b)
	for b.Loop() {
		h.E.updateKUSER()
	}
}
