package jit

import (
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

// pairsRef is PinSet.pairs as it was before run replaced it.
func pairsRef(p PinSet, f func(x Pin, y *Pin)) {
	for i := 0; i < p.N; i++ {
		x := p.P[i]
		if i+1 < p.N {
			if y := p.P[i+1]; y.Off == x.Off+8 && x.Off <= 63*8 {
				f(x, &y)
				i++
				continue
			}
		}
		f(x, nil)
	}
}

type pinRun struct {
	x, y Pin
	two  bool
}

func runsOf(p PinSet) []pinRun {
	var out []pinRun
	for i := 0; i < p.N; i++ {
		x, y, two := p.run(i)
		out = append(out, pinRun{x, y, two})
		if two {
			i++
		}
	}
	return out
}

func pinSet(ps ...Pin) PinSet {
	var s PinSet
	s.N = copy(s.P[:], ps)
	return s
}

// PinSet.run walks the pins exactly as pairs did: same runs, same order, a
// single pin at the end (odd counts) and after a pair, no pair beyond the
// reach of LDP/STP; the write-back emits one instruction per run.
func TestQAPinRunMatchesPairs(t *testing.T) {
	x := func(i int) a64.Reg { return a64.X9 + a64.Reg(i) }
	sets := map[string]PinSet{
		"none":         {},
		"test":         pinLayout.Pins,
		"guest":        guestPins(&cpu.JITLayout),
		"one":          pinSet(Pin{x(0), 64}),
		"pair":         pinSet(Pin{x(0), 64}, Pin{x(1), 72}),
		"pair+tail":    pinSet(Pin{x(0), 64}, Pin{x(1), 72}, Pin{x(2), 80}),
		"tail+pair":    pinSet(Pin{x(0), 64}, Pin{x(1), 80}, Pin{x(2), 88}),
		"apart":        pinSet(Pin{x(0), 64}, Pin{x(1), 80}, Pin{x(2), 96}),
		"descending":   pinSet(Pin{x(0), 72}, Pin{x(1), 64}),
		"far":          pinSet(Pin{x(0), 512}, Pin{x(1), 520}, Pin{x(2), 528}),
		"last in pair": pinSet(Pin{x(0), 504}, Pin{x(1), 512}, Pin{x(2), 520}),
	}
	r := rand.New(rand.NewSource(3))
	for k := 0; k < 200; k++ {
		var s PinSet
		s.N = r.Intn(MaxPins + 1)
		off := int32(8 * r.Intn(4))
		for i := 0; i < s.N; i++ {
			s.P[i] = Pin{x(i), off}
			off += 8 * int32(1+r.Intn(2))
			if r.Intn(8) == 0 {
				off += 480
			}
		}
		sets[string(rune('A'+k%26))+string(rune('a'+k/26))] = s
	}
	for name, s := range sets {
		var want []pinRun
		pairsRef(s, func(x Pin, y *Pin) {
			if y != nil {
				want = append(want, pinRun{x, *y, true})
			} else {
				want = append(want, pinRun{x: x})
			}
		})
		got := runsOf(s)
		if len(got) != len(want) {
			t.Errorf("%s: %d runs, want %d", name, len(got), len(want))
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s: run %d = %+v, want %+v", name, i, got[i], want[i])
			}
		}
		l := ExitLayout{Pins: s}
		if n := l.WriteBackSize(); n != 4*len(want) {
			t.Errorf("%s: WriteBackSize %d, want %d", name, n, 4*len(want))
		}
		var a, b a64.Asm
		emitPinLoad(&a, l)
		emitWriteBack(&b, l)
		if a.Len() != len(want) || b.Len() != len(want) || a.Err() != nil || b.Err() != nil {
			t.Errorf("%s: pin load %d, write-back %d instructions (%v, %v), want %d", name, a.Len(), b.Len(), a.Err(), b.Err(), len(want))
		}
	}
}
