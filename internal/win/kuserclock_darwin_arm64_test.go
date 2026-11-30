package win

import (
	"testing"
	"time"
)

func TestKuserCounter(t *testing.T) {
	if userTimebaseMode() == 0 {
		t.Skip("counter not readable from user mode")
	}
	hz := cntfrq()
	if hz < 1e6 || hz > 1e10 {
		t.Fatalf("counter frequency %d Hz", hz)
	}
	if kuserTick == nil || kuserTickInterval != hz*50/1000000 {
		t.Fatalf("counter not selected: interval %d ticks at %d Hz", kuserTickInterval, hz)
	}
	prev := cntvct()
	for i := range 1000000 {
		v := cntvct()
		if v < prev {
			t.Fatalf("counter went backwards at read %d: %d after %d", i, v, prev)
		}
		prev = v
	}
	// it runs at the reported frequency
	t0, c0 := time.Now(), cntvct()
	time.Sleep(5 * time.Millisecond)
	el, dc := time.Since(t0), cntvct()-c0
	want := float64(hz) * el.Seconds()
	if r := float64(dc) / want; r < 0.9 || r > 1.1 {
		t.Fatalf("counter advanced %d ticks in %v, want about %.0f", dc, el, want)
	}
}
