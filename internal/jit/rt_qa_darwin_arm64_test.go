package jit

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// More hand-assembled words, cross-checked with
// `clang -target arm64-apple-macos -c` + `otool -tv`.
const (
	insAddX2X2X1   = 0x8b010042 // add x2, x2, x1
	insSubsX1One   = 0xf1000421 // subs x1, x1, #1
	insBneBack2    = 0x54ffffc1 // b.ne .-8
	insStrX2X0_8   = 0xf9000402 // str x2, [x0, #8]
	insMovX0X2     = 0xaa0203e0 // mov x0, x2
	insMovnX       = 0x92800000 // movn xN, #0 (xN = all ones); | N
	insMoviV16bFF  = 0x4f07e7e0 // movi vN.16b, #0xff; | N
	insMsrNZCVX1   = 0xd51b4201 // msr nzcv, x1
	insMsrFPSRX1   = 0xd51b4421 // msr fpsr, x1
	insMrsX0FPCR   = 0xd53b4400 // mrs x0, fpcr
	insMrsX0FPSR   = 0xd53b4420 // mrs x0, fpsr
	insStrX1X0Zero = 0xf9000001 // str x1, [x0]
)

// loopState is the state of loopBlock: one call adds N + (N-1) + … + 1 to
// Acc in a native loop of N iterations and returns the new Acc.
type loopState struct{ N, Acc uint64 }

var loopBlock = []uint32{
	insLdrX1X0, insLdrX2X0_8, // x1 = N, x2 = Acc
	insAddX2X2X1, insSubsX1One, insBneBack2, // do { x2 += x1 } while (--x1 != 0)
	insStrX2X0_8, insMovX0X2, insRet,
}

// loopIters keeps one call at a few microseconds: far below the 10 ms
// preemption quantum, and long enough that the goroutine spends nearly all of
// its time with the PC in generated code.
const loopIters = 8192

// nativeLoop calls the loop block until stop is set (at least minCalls
// times) and checks every result. It returns the number of calls.
func nativeLoop(code uintptr, stop *atomic.Bool, minCalls int, yield bool) (int, error) {
	s := &loopState{N: loopIters}
	const per = loopIters * (loopIters + 1) / 2
	var want uint64
	calls := 0
	for calls < minCalls || !stop.Load() {
		want += per
		calls++
		if r := Call(code, uintptr(unsafe.Pointer(s))); uint64(r) != want || s.Acc != want || s.N != loopIters {
			return calls, errors.New("native loop returned a corrupted result")
		}
		if yield {
			runtime.Gosched()
		}
	}
	return calls, nil
}

// TestSignalCPUProfile: SIGPROF arrives while the PC is in generated code.
// The runtime cannot unwind from there (runtime.sigprof: tracebackPCs gives
// 0 frames) and accounts the sample to runtime._ExternalCode; the test
// requires such samples, which proves the signals did land in generated code,
// and that every native result stayed correct.
func TestSignalCPUProfile(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, loopBlock...)
	var prof bytes.Buffer
	if err := pprof.StartCPUProfile(&prof); err != nil {
		t.Skipf("CPU profiling unavailable: %v", err)
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := nativeLoop(code, &stop, 1, false); err != nil {
				errs <- err
			}
		}()
	}
	time.Sleep(600 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
	pprof.StopCPUProfile()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&prof)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("runtime._ExternalCode")) {
		t.Fatal("no CPU profile sample was taken in generated code (no runtime._ExternalCode frame)")
	}
}

// TestSignalPreemptGC: forced GCs (stop-the-world, stack scans: asynchronous
// preemption by SIGURG) and scheduler contention while goroutines sit in
// generated code. Preemption cannot happen inside the block
// (runtime.isAsyncSafePoint: "Not Go code"), so every stop has to wait for
// the block to return; nothing may hang, crash or corrupt a result.
func TestSignalPreemptGC(t *testing.T) {
	for _, c := range []struct {
		name          string
		procs, native int
		yield         bool
	}{
		{"procs1", 1, 2, false},
		{"procs2", 2, 3, false},
		{"procs1-gosched", 1, 4, true},
		{"procs2-gosched", 2, 6, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(c.procs))
			a := newArena(t, 1<<14)
			code := emit(t, a, loopBlock...)
			var stop atomic.Bool
			var wg sync.WaitGroup
			var calls atomic.Int64
			errs := make(chan error, c.native)
			for range c.native {
				wg.Add(1)
				go func() {
					defer wg.Done()
					n, err := nativeLoop(code, &stop, 100, c.yield)
					calls.Add(int64(n))
					if err != nil {
						errs <- err
					}
				}()
			}
			const wantGCs = 6
			start := time.Now()
			var sink [][]byte
			for i := range wantGCs {
				sink = append(sink, make([]byte, 1<<12)) // garbage plus a growing live set
				runtime.GC()
				if i%8 == 7 {
					sink = nil
				}
			}
			stop.Store(true)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			// Seconds, not milliseconds, means the native goroutines were
			// preempted only by chance (Call without a preemption point).
			if el := time.Since(start); el > 15*time.Second {
				t.Fatalf("%d GCs took %v: goroutines in native loops starve the runtime", wantGCs, el)
			}
			t.Logf("%d GCs during %d native calls of %d iterations", wantGCs, calls.Load(), loopIters)
		})
	}
}

// clobberBlock overwrites every register the contract of Call lets generated
// code clobber: R1–R17 and R19–R27 with all ones, V0–V31 with all ones, NZCV
// and FPSR with all ones; R0 becomes the result state+1.
func clobberBlock() []uint32 {
	var w []uint32
	for r := uint32(1); r <= 27; r++ {
		if r != 18 {
			w = append(w, insMovnX|r)
		}
	}
	for v := range uint32(32) {
		w = append(w, insMoviV16bFF|v)
	}
	return append(w, insMsrNZCVX1, insMsrFPSRX1, insAddX0One, insRet)
}

// mix is one step of the computation that TestClobberAllRegisters runs with
// and without native calls in between.
//
//go:noinline
func mix(i uint64, f float64) (uint64, float64) {
	return i*6364136223846793005 + 1442695040888963407, math.Sqrt(f*f+1.5) / 1.0000001
}

// clobberLoop keeps many integer and floating-point values live across call.
func clobberLoop(n int, call func(uintptr) uintptr) (ints [12]uint64, floats [8]float64, calls uintptr) {
	i0, i1, i2, i3, i4, i5 := uint64(1), uint64(2), uint64(3), uint64(4), uint64(5), uint64(6)
	i6, i7, i8, i9, i10, i11 := uint64(7), uint64(8), uint64(9), uint64(10), uint64(11), uint64(12)
	f0, f1, f2, f3, f4, f5, f6, f7 := 0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5
	for k := range n {
		calls = call(calls)
		i0, f0 = mix(i0+i11, f0+f7)
		i1 += i0 ^ uint64(k)
		i2 = i2*3 + i1
		i3 ^= i2 >> 7
		calls = call(calls)
		i4 += i3 * i0
		i5 = i5<<1 | i4>>63
		i6 -= i5
		i7 ^= i6 + i1
		f1 = f1*0.999 + f0/3
		f2 += f1 * f1
		f3 = math.Abs(f3-f2) / 7
		calls = call(calls)
		i8 += i7 &^ i2
		i9 = i9*31 + i8
		i10 ^= i9
		i11 += i10 >> 3
		f4 += f3 / (f2 + 1)
		f5 = f5*0.5 + f4
		f6 -= f5 / 9
		f7 = f7*0.75 + f6*0.25
	}
	return [12]uint64{i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11}, [8]float64{f0, f1, f2, f3, f4, f5, f6, f7}, calls
}

func TestClobberAllRegisters(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, clobberBlock()...)
	fpcr := emit(t, a, insMrsX0FPCR, insRet)
	fpsr := emit(t, a, insMrsX0FPSR, insRet)
	fpcrBefore := Call(fpcr, 0)

	const n = 20000
	wantI, wantF, _ := clobberLoop(n, func(c uintptr) uintptr { return c + 1 })
	gotI, gotF, calls := clobberLoop(n, func(c uintptr) uintptr { return Call(code, c) })
	if calls != 3*n {
		t.Fatalf("%d calls counted, want %d", calls, 3*n)
	}
	if gotI != wantI {
		t.Fatalf("integer state corrupted:\n got %x\nwant %x", gotI, wantI)
	}
	if gotF != wantF {
		t.Fatalf("floating-point state corrupted:\n got %v\nwant %v", gotF, wantF)
	}
	// The block really wrote the status registers (cumulative exception
	// bits IOC..IXC, IDC), and FPCR is as it was.
	Call(code, 0)
	if s := Call(fpsr, 0); s&0x9f != 0x9f {
		t.Fatalf("FPSR=%#x after the clobber block: it did not run as assembled", s)
	}
	if got := Call(fpcr, 0); got != fpcrBefore {
		t.Fatalf("FPCR changed: %#x, was %#x", got, fpcrBefore)
	}
}

func threadID() uintptr {
	id, _, _ := syscall.Syscall(syscall.SYS_THREAD_SELFID, 0, 0, 0)
	return id
}

// TestWriteKeepsThread: the Write callback stays on one OS thread even when
// it yields under contention; otherwise the write window (per thread) would
// be open on a thread other than the one writing.
func TestWriteKeepsThread(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	a := newArena(t, 1<<14)
	p := emit(t, a, movzX0(1), insRet)
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				runtime.Gosched()
			}
		}()
	}
	migrated := false
	err := a.Write(p, 8, func(b []byte) {
		id := threadID()
		for range 20000 {
			runtime.Gosched()
			if threadID() != id {
				migrated = true
				return // the window is not open on this thread: do not write
			}
		}
		b[0] = byte(movzX0(2))
	})
	stop.Store(true)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("the Write callback changed OS thread inside the write window")
	}
	if r := Call(p, 0); r != 2 {
		t.Fatalf("patched block returned %d, want 2", r)
	}
}

// TestWritePanicClosesWindow: when the callback panics, the panic propagates,
// what it wrote before stays, and the window is closed on this very thread
// (generated code is executable again without another Write).
func TestWritePanicClosesWindow(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	a := newArena(t, 1<<14)
	p := emit(t, a, movzX0(1), insRet)
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = a.Write(p, 8, func(b []byte) {
			b[0] = byte(movzX0(2))
			panic("boom")
		})
	}()
	if recovered != "boom" {
		t.Fatalf("recovered %v, want boom", recovered)
	}
	if r := Call(p, 0); r != 2 {
		t.Fatalf("block returned %d, want 2", r)
	}
	// the arena lock was released
	if _, err := a.Alloc(4); err != nil {
		t.Fatal(err)
	}
}

// TestWriteWindowClosedAfterWrite: outside Write the arena is not writable
// on the thread that just wrote. The store faults; run in a child process
// because that fault is fatal by design.
func TestWriteWindowClosedAfterWrite(t *testing.T) {
	if os.Getenv("JIT_WX_CHILD") == "1" {
		runtime.LockOSThread()
		a, err := NewArena(1 << 14)
		if err != nil {
			os.Exit(3)
		}
		store, err := emitErr(a, insStrX1X0Zero, insRet)
		if err != nil {
			os.Exit(3)
		}
		Call(store, store) // store into the arena itself
		os.Exit(0)         // reached only if the arena was left writable
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWriteWindowClosedAfterWrite$")
	cmd.Env = append(os.Environ(), "JIT_WX_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "unexpected fault address") {
		t.Fatalf("child: err=%v, output:\n%s", err, out)
	}
}

func TestArenaBoundaries(t *testing.T) {
	pg := os.Getpagesize()
	a := newArena(t, pg+1)
	if a.Size() != 2*pg {
		t.Fatalf("Size=%d for a request of one page + 1, want %d", a.Size(), 2*pg)
	}
	// one slot may take the whole arena, and all of it is writable
	p, err := a.Alloc(a.Size())
	if err != nil {
		t.Fatalf("Alloc(Size): %v", err)
	}
	if _, err := a.Alloc(1); !errors.Is(err, ErrArenaFull) {
		t.Fatalf("Alloc in a full arena: %v", err)
	}
	wrote := 0
	if err := a.Write(p, a.Size(), func(b []byte) {
		wrote = len(b)
		if cap(b) != len(b) {
			t.Errorf("cap %d > len %d: the slice reaches past the range", cap(b), len(b))
		}
		b[0], b[len(b)-1] = 1, 2
	}); err != nil || wrote != a.Size() {
		t.Fatalf("Write of the whole arena: err=%v, %d bytes", err, wrote)
	}
	end := p + uintptr(a.Size())
	if err := a.Write(end-1, 1, func(b []byte) { b[0] = 3 }); err != nil {
		t.Fatalf("Write of the last byte: %v", err)
	}
	never := func([]byte) { t.Error("callback ran for a bad range") }
	if err := a.Write(end-1, 2, never); err == nil {
		t.Error("Write across the arena end succeeded")
	}
	if err := a.Write(end, 1, never); err == nil {
		t.Error("Write at the arena end succeeded")
	}
	if err := a.Write(p, -1, never); err == nil {
		t.Error("Write with a negative length succeeded")
	}
	if err := a.Write(0, 4, never); err == nil {
		t.Error("Write at address 0 succeeded")
	}
	// Reset frees everything: the old slot is no longer writable
	if err := a.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := a.Write(p, 4, never); err == nil {
		t.Error("Write to a slot freed by Reset succeeded")
	}
	if _, err := a.Alloc(-1); err == nil {
		t.Error("Alloc(-1) succeeded")
	}
	q, err := a.Alloc(CodeAlign + 1)
	if err != nil || q != p {
		t.Fatalf("first Alloc after Reset: %#x, %v; want %#x", q, err, p)
	}
	if err := a.Write(q+CodeAlign, 1, func([]byte) {}); err != nil {
		t.Errorf("Write of the last allocated byte: %v", err)
	}
	if err := a.Write(q+CodeAlign, 2, never); err == nil {
		t.Error("Write one byte past the bump pointer succeeded")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if a.Size() != 0 {
		t.Errorf("Size after Close: %d", a.Size())
	}
	big, err := NewArena(MaxArenaSize)
	if err != nil {
		t.Fatalf("NewArena(MaxArenaSize): %v", err)
	}
	if big.Size() != MaxArenaSize {
		t.Errorf("Size=%d, want %d", big.Size(), MaxArenaSize)
	}
	if err := big.Close(); err != nil {
		t.Fatal(err)
	}
}
