package cpu_test

// QA tests of the EngineJIT run loop (plan-jit.md J2d2): the per-block
// executor handle (executor identity, generation) and the executor's shared
// state under concurrent CPUs.

import (
	"sync"
	"testing"

	"winemu/internal/cpu"
)

// storeLoop: loop: mov [rbx], rax ; mov rcx, [rbx] ; add rax, 1 ; dec edx ; jnz loop ; hyper 0
var storeLoop = cpu.Cat([]byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B, 0x48, 0x83, 0xC0, 0x01, 0xFF, 0xCA, 0x75, 0xF2}, cpu.Stop())

// A handle cached on a block by another executor, or by the same executor
// before its cache was dropped (SetCountMem: another generation), must not
// be executed: the block is translated again by the executor in charge.
func TestJITEngineHandleOwnerAndGeneration(t *testing.T) {
	x, y := newExec(t, 16<<20), newExec(t, 16<<20)
	y.SetCountMem(true)
	defer cpu.RegisterBlockExecutor(nil)
	setup := func(c *cpu.CPU) { c.R[3], c.R[0], c.R[2] = cpu.TData+0x100, 7, 1<<30 }
	ref := cpu.TMachine(t, cpu.EngineInterp, storeLoop, setup)
	c := cpu.TMachine(t, cpu.EngineJIT, storeLoop, setup)
	const slice = 400 // 80 iterations of the 5-instruction loop
	run := func(what string) {
		t.Helper()
		ref.Run(slice)
		c.Run(slice)
		if c.R != ref.R || c.RIP != ref.RIP || c.ICount != ref.ICount || c.Mem.R64(cpu.TData+0x100) != ref.Mem.R64(cpu.TData+0x100) {
			t.Fatalf("%s: jit rip %#x rax %#x icount %d, reference rip %#x rax %#x icount %d", what, c.RIP, c.R[0], c.ICount, ref.RIP, ref.R[0], ref.ICount)
		}
	}

	cpu.RegisterBlockExecutor(x)
	run("x, no counters")
	s := x.Stats()
	if s.Translated != 1 || s.NativeInstrs < slice/2 || s.FastStores != 0 {
		t.Fatalf("x without counters: %+v", s)
	}
	run("x, same generation")
	if s = x.Stats(); s.Translated != 1 || s.NativeInstrs < slice {
		t.Fatalf("x, handle of the same generation not reused: %+v", s)
	}

	x.SetCountMem(true) // new generation: the handle on the block is stale
	run("x, new generation")
	if s = x.Stats(); s.Translated != 2 || s.FastStores < 40 || s.FastLoads < 40 {
		t.Fatalf("x after SetCountMem ran the translation of the old generation: %+v", s)
	}

	cpu.RegisterBlockExecutor(y) // the block carries x's handle
	xs := x.Stats()
	run("y")
	if s = y.Stats(); s.Translated != 1 || s.NativeInstrs < slice/2 || s.FastStores < 40 {
		t.Fatalf("y did not run its own translation: %+v", s)
	}
	if x.Stats() != xs {
		t.Fatalf("x's code ran under y: %+v, was %+v", x.Stats(), xs)
	}

	cpu.RegisterBlockExecutor(x) // and back: the block carries y's handle
	run("x again")
	if s = x.Stats(); s.Translated != 2 || s.NativeInstrs < xs.NativeInstrs+slice/2 || s.FastStores < xs.FastStores+40 {
		t.Fatalf("x after y: %+v, was %+v", s, xs)
	}
}

// Several CPUs (each its own address space and goroutine) run under
// EngineJIT with one executor while its cache is dropped and its counters are
// read: the executor's shared state (cache, generation, statistics) and the
// block handles are free of data races, and every CPU computes the
// reference's result.
func TestJITEngineConcurrentCPUs(t *testing.T) {
	x := newExec(t, 64<<20)
	cpu.RegisterBlockExecutor(x)
	defer cpu.RegisterBlockExecutor(nil)
	// loop: call f ; mov [rbx], rax ; add rdx, [rbx] ; dec ecx ; jnz loop ; hyper 0 ; f: add rax, 3 ; push rax ; pop rsi ; ret
	code := cpu.Cat([]byte{0xE8, 0x10, 0, 0, 0, 0x48, 0x89, 0x03, 0x48, 0x03, 0x13, 0xFF, 0xC9, 0x75, 0xF1}, cpu.Stop(),
		[]byte{0x48, 0x83, 0xC0, 0x03, 0x50, 0x5E, 0xC3})
	const iters = 3000
	setup := func(c *cpu.CPU) { c.R[3], c.R[1], c.R[0], c.R[2] = cpu.TData+0x100, iters, 0, 0 }
	ref := cpu.TMachine(t, cpu.EngineInterp, code, setup)
	ref.Run(1 << 30)
	if !ref.Stop {
		t.Fatal("reference did not stop")
	}
	const workers = 6
	cs := make([]*cpu.CPU, workers)
	for i := range cs {
		cs[i] = cpu.TMachine(t, cpu.EngineJIT, code, setup)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() { // drops the cache and reads the counters while the CPUs run
		defer wg.Done()
		for on := true; ; on = !on {
			select {
			case <-stop:
				return
			default:
			}
			x.SetCountMem(on)
			_ = x.Stats()
			_ = x.UntranslatedKinds()
		}
	}()
	var run sync.WaitGroup
	for i, c := range cs {
		run.Add(1)
		go func() {
			defer run.Done()
			for n := 0; !c.Stop && n < 20000; n++ { // ~1600 slices; bounded for a broken engine
				c.Run(17 + 31*i) // slices that cut the blocks differently per CPU
			}
		}()
	}
	run.Wait()
	close(stop)
	wg.Wait()
	for i, c := range cs {
		if c.R != ref.R || c.RIP != ref.RIP || c.ICount != ref.ICount {
			t.Errorf("cpu %d: rip %#x rdx %#x icount %d, reference rip %#x rdx %#x icount %d", i, c.RIP, c.R[2], c.ICount, ref.RIP, ref.R[2], ref.ICount)
		}
	}
	if s := x.Stats(); s.NativeInstrs == 0 || s.Translated < 3 {
		t.Fatalf("too little native execution: %+v", s)
	}
}
