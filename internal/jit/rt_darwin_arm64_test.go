package jit

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// Hand-assembled arm64 instruction words, cross-checked with
// `clang -target arm64-apple-macos -c` + `otool -tv` / `llvm-objdump -d`.
const (
	insRet       = 0xd65f03c0 // ret
	insAddX0One  = 0x91000400 // add x0, x0, #1
	insLdrX0X0   = 0xf9400000 // ldr x0, [x0]
	insLdrX1X0   = 0xf9400001 // ldr x1, [x0]
	insLdrX2X0_8 = 0xf9400402 // ldr x2, [x0, #8]
	insAddX1X1X2 = 0x8b020021 // add x1, x1, x2
	insStrX1X016 = 0xf9000801 // str x1, [x0, #16]
	insMovX0X1   = 0xaa0103e0 // mov x0, x1
	insAddX1One  = 0x91000421 // add x1, x1, #1
	insStrX1X0   = 0xf9000001 // str x1, [x0]
	insMovzX0    = 0xd2800000 // movz x0, #imm16 (imm16 << 5)
)

func movzX0(imm uint16) uint32 { return insMovzX0 | uint32(imm)<<5 }

func newArena(t testing.TB, size int) *Arena {
	t.Helper()
	a, err := NewArena(size)
	if err != nil {
		t.Fatalf("NewArena(%d): %v", size, err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// emit allocates space for words, writes them and returns the entry address.
func emit(t testing.TB, a *Arena, words ...uint32) uintptr {
	t.Helper()
	p, err := emitErr(a, words...)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	return p
}

func emitErr(a *Arena, words ...uint32) (uintptr, error) {
	p, err := a.Alloc(4 * len(words))
	if err != nil {
		return 0, err
	}
	err = a.Write(p, 4*len(words), func(b []byte) {
		for i, w := range words {
			binary.LittleEndian.PutUint32(b[4*i:], w)
		}
	})
	return p, err
}

type addState struct{ A, B, Sum uint64 }

func TestAddFields(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, insLdrX1X0, insLdrX2X0_8, insAddX1X1X2, insStrX1X016, insMovX0X1, insRet)
	s := &addState{A: 40, B: 2}
	ret := Call(code, uintptr(unsafe.Pointer(s)))
	if s.Sum != 42 || ret != 42 {
		t.Fatalf("Sum=%d ret=%d, want 42 42", s.Sum, ret)
	}
}

func TestRoundTrip(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, insAddX0One, insRet)
	const n = 10_000_000
	var x uintptr
	start := time.Now()
	for range n {
		x = Call(code, x)
	}
	el := time.Since(start)
	if x != n {
		t.Fatalf("x=%d, want %d", x, n)
	}
	t.Logf("%d round trips: %.2f ns each", n, float64(el.Nanoseconds())/n)
}

// TestConcurrentExecuteAndEmit runs blocks on several goroutines while
// another goroutine keeps emitting new blocks into the same arena.
func TestConcurrentExecuteAndEmit(t *testing.T) {
	a := newArena(t, 1<<20)
	const blocks = 2000
	var codes [blocks]atomic.Uintptr // codes[k] returns k once published
	var published atomic.Int64
	codes[0].Store(emit(t, a, movzX0(0), insRet))
	published.Store(1)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				n := published.Load()
				k := (int64(i)*7919 + int64(g)) % n
				if r := Call(codes[k].Load(), 0); r != uintptr(k) {
					errs <- errors.New("wrong block result")
					return
				}
			}
		}()
	}
	emitter := make(chan error, 1)
	go func() {
		for k := 1; k < blocks; k++ {
			p, err := emitErr(a, movzX0(uint16(k)), insRet)
			if err != nil {
				emitter <- err
				return
			}
			codes[k].Store(p)
			published.Store(int64(k + 1))
		}
		emitter <- nil
	}()
	if err := <-emitter; err != nil {
		t.Fatalf("emitter: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// TestGCStress forces collections from another goroutine while one goroutine
// makes many short native calls; stop-the-world must get through between calls.
func TestGCStress(t *testing.T) {
	a := newArena(t, 1<<14)
	// ldr x1,[x0]; add x1,x1,#1; str x1,[x0]; mov x0,x1; ret
	code := emit(t, a, insLdrX1X0, insAddX1One, insStrX1X0, insMovX0X1, insRet)
	done := make(chan struct{})
	var gcs atomic.Int64
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
				gcs.Add(1)
			}
		}
	}()
	// Keep calling until 100 collections have completed concurrently with
	// the calls; a hang here would show up as a test timeout.
	const wantGCs = 100
	deadline := time.Now().Add(30 * time.Second)
	s := new(uint64)
	var n uintptr
	var sink []byte
	for gcs.Load() < wantGCs && time.Now().Before(deadline) {
		for range 1000 {
			n++
			if r := Call(code, uintptr(unsafe.Pointer(s))); r != n {
				close(done)
				t.Fatalf("call %d returned %d", n, r)
			}
		}
		sink = make([]byte, 1<<10) // allocate so the GC has work
	}
	close(done)
	_ = sink
	if uintptr(*s) != n {
		t.Fatalf("counter %d, want %d", *s, n)
	}
	if g := gcs.Load(); g < wantGCs {
		t.Fatalf("only %d GCs completed in 30 s during native calls", g)
	}
	t.Logf("%d GCs completed during %d native calls", gcs.Load(), n)
}

func callRecover(code, state uintptr) (err error) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		re, ok := r.(runtime.Error)
		if !ok {
			panic(r)
		}
		err = re
	}()
	Call(code, state)
	return nil
}

// TestFaultNilPage: a load from address 0 in a frameless leaf block becomes
// the ordinary recoverable nil-dereference panic, without SetPanicOnFault.
func TestFaultNilPage(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, insLdrX0X0, insRet)
	err := callRecover(code, 0)
	if err == nil || !strings.Contains(err.Error(), "nil pointer dereference") {
		t.Fatalf("got %v, want nil pointer dereference runtime error", err)
	}
	// the arena and Call still work afterwards
	if r := Call(emit(t, a, movzX0(7), insRet), 0); r != 7 {
		t.Fatalf("after fault: %d", r)
	}
}

// faultAddr is unmapped and above the 0x1000 nil-page threshold of
// runtime.sigpanic (inside the 4 GiB __PAGEZERO of a darwin/arm64 binary).
const faultAddr = 0x10000

// TestFaultPanicOnFault: any other faulting address is recoverable only with
// debug.SetPanicOnFault(true) on the calling goroutine.
func TestFaultPanicOnFault(t *testing.T) {
	a := newArena(t, 1<<14)
	code := emit(t, a, insLdrX0X0, insRet)
	old := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(old)
	err := callRecover(code, faultAddr)
	if err == nil {
		t.Fatal("no panic")
	}
	type addresser interface{ Addr() uintptr }
	ae, ok := err.(addresser)
	if !ok || ae.Addr() != faultAddr {
		t.Fatalf("got %v (%T), want fault at %#x", err, err, faultAddr)
	}
}

// TestFaultWithoutPanicOnFaultIsFatal documents the converse in a child
// process: without SetPanicOnFault the same fault kills the process.
func TestFaultWithoutPanicOnFaultIsFatal(t *testing.T) {
	if os.Getenv("JIT_FAULT_CHILD") == "1" {
		a, err := NewArena(1 << 14)
		if err != nil {
			os.Exit(3)
		}
		code, err := emitErr(a, insLdrX0X0, insRet)
		if err != nil {
			os.Exit(3)
		}
		_ = callRecover(code, faultAddr)
		os.Exit(0) // not reached when the fault is fatal
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFaultWithoutPanicOnFaultIsFatal$")
	cmd.Env = append(os.Environ(), "JIT_FAULT_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "unexpected fault address") {
		t.Fatalf("child: err=%v, output:\n%s", err, out)
	}
}

func TestArenaExhaustResetClose(t *testing.T) {
	a := newArena(t, 1)
	size := a.Size()
	if size != os.Getpagesize() {
		t.Fatalf("Size=%d, want one page (%d)", size, os.Getpagesize())
	}
	// fill with 8-byte blocks (16-byte slots)
	var n int
	for {
		_, err := emitErr(a, movzX0(uint16(n)), insRet)
		if errors.Is(err, ErrArenaFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != size/CodeAlign {
		t.Fatalf("%d blocks fit, want %d", n, size/CodeAlign)
	}
	if err := a.Reset(); err != nil {
		t.Fatal(err)
	}
	p := emit(t, a, movzX0(99), insRet)
	if p != a.base {
		t.Fatalf("after Reset, slot at %#x, want arena start %#x", p, a.base)
	}
	if r := Call(p, 0); r != 99 {
		t.Fatalf("reused slot returned %d", r)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Alloc(8); !errors.Is(err, ErrClosed) {
		t.Fatalf("Alloc after Close: %v", err)
	}
	if err := a.Write(p, 8, func([]byte) { t.Fatal("callback ran") }); !errors.Is(err, ErrClosed) {
		t.Fatalf("Write after Close: %v", err)
	}
	if err := a.Reset(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Reset after Close: %v", err)
	}
	if err := a.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("second Close: %v", err)
	}
}

func TestArenaBounds(t *testing.T) {
	for _, sz := range []int{0, -1, MaxArenaSize + 1} {
		if _, err := NewArena(sz); err == nil {
			t.Errorf("NewArena(%d) succeeded", sz)
		}
	}
	a := newArena(t, 1<<14)
	if _, err := a.Alloc(0); err == nil {
		t.Error("Alloc(0) succeeded")
	}
	if _, err := a.Alloc(a.Size() + 1); !errors.Is(err, ErrArenaFull) {
		t.Errorf("oversized Alloc: %v", err)
	}
	p, err := a.Alloc(5)
	if err != nil {
		t.Fatal(err)
	}
	if p%CodeAlign != 0 {
		t.Errorf("slot %#x not aligned", p)
	}
	q, err := a.Alloc(4)
	if err != nil {
		t.Fatal(err)
	}
	if q != p+CodeAlign {
		t.Errorf("second slot %#x, want %#x", q, p+CodeAlign)
	}
	never := func([]byte) { t.Error("callback ran for a bad range") }
	for _, c := range []struct {
		addr uintptr
		n    int
	}{
		{p, 0},                  // empty
		{p - 4, 4},              // before the arena
		{q, 8},                  // past the bump pointer
		{q + 4, 4},              // starts at the bump pointer
		{p, int(^uint(0) >> 1)}, // huge
	} {
		if err := a.Write(c.addr, c.n, never); err == nil {
			t.Errorf("Write(%#x, %d) succeeded", c.addr, c.n)
		}
	}
	// a panicking callback restores write protection: executing still works
	func() {
		defer func() { _ = recover() }()
		_ = a.Write(p, 4, func(b []byte) { panic("boom") })
	}()
	r := emit(t, a, movzX0(5), insRet)
	if got := Call(r, 0); got != 5 {
		t.Fatalf("after panicking Write: %d", got)
	}
}
