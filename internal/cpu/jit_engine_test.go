package cpu_test

// Tests of the EngineJIT run loop (plan-jit.md J2d2): complete outcomes of
// Run under EngineJIT with the native executor against the reference
// interpreter, in slices, with native stores live (no checker).

import (
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

// both() of package cpu also runs EngineJIT with this executor, so every
// block-engine test built on it (the block fuzz corpus included) checks the
// run loop too.
func init() {
	if !jit.Available {
		return
	}
	x, err := jit.NewExecutor(jit.DefaultArenaSize)
	if err != nil {
		panic(err)
	}
	cpu.SetJITEngine(x) // without the access counters: the code EngineJIT runs by default
}

func engineCase(t *testing.T, x *jit.Executor, name string, code []byte, setup func(c *cpu.CPU), budgets []int) {
	t.Helper()
	if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
		t.Errorf("%s: %s", name, d)
	}
}

// loopProgram is 1 to 4 random blocks of the JIT generators' forms, the
// last one jumping back to the first (an endless loop: the budgets end it),
// so that blocks are re-entered with warm lookup tables.
func loopProgram(r *rand.Rand, kind int) []byte {
	var code []byte
	for range 1 + r.Intn(4) {
		switch kind {
		case 0:
			for range 1 + r.Intn(10) {
				code = append(code, genInstr(r)...)
			}
		case 1:
			for range 1 + r.Intn(10) {
				if r.Intn(2) == 0 {
					code = append(code, genMemInstr(r)...)
				} else {
					code = append(code, genInstr(r)...)
				}
			}
		default:
			b := genBranchBlock(r)
			code = append(code, b[:len(b)-len(cpu.Stop())]...)
		}
		if r.Intn(3) == 0 {
			code = append(code, 0x48, 0x85, 0xC0, 0x75, 0x00) // test rax, rax; jnz +0: a block end on both paths
		}
	}
	d := -(len(code) + 5)
	return cpu.Cat(code, []byte{0xE9, byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)}, cpu.Stop())
}

func TestJITEngineFuzz(t *testing.T) {
	x := newExec(t, 256<<20)
	x.SetCountMem(true)
	n := 3000
	if testing.Short() || cpu.RaceOn {
		n = 600
	}
	for _, seed := range []int64{1001, 2002} {
		cpu.JITEngineFuzz(t, x, n, seed)
	}
	corpus := x.Stats()
	t.Logf("block corpus (%d cases): %+v", 2*n, corpus)
	fails, cases := 0, 0
	for _, seed := range []int64{3003, 4004, 5005, 6006, 7007, 8008} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			kind := i % 3
			code := loopProgram(r, kind)
			setup := fuzzMemSetup(r.Int63(), true)
			if kind == 0 {
				setup = qaSetup(r.Int63(), r.Intn(2) == 0)
			}
			budgets := cpu.RandBudgets(r)
			if r.Intn(2) == 0 { // long slices: the loop runs many times with warm tables
				for j := range budgets {
					budgets[j] *= 1 + r.Intn(20)
				}
			}
			cases++
			if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
				t.Errorf("seed %d case %d code % x: %s", seed, i, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("jit engine fuzz (%d + %d cases): %+v; untranslated by kind %v", 2*n, cases, st, x.UntranslatedKinds())
	if st.NativeInstrs < uint64(20*cases) || st.FastStores < uint64(2*cases) || st.FastLoads < uint64(2*cases) ||
		st.SlowPath == 0 || st.Ext == 0 || st.Untranslated == 0 || st.SideExits == 0 || st.BudgetExits == 0 ||
		st.Links == 0 || st.ChainedCalls == 0 { // chaining on (J2d3)
		t.Fatalf("too little native execution: %+v", st)
	}
}

// Loops whose pointer registers also point into a shared-section chunk:
// the slice runs in shared mode; aligned accesses to the shared chunk run
// natively through the shared-chunk table (acquire/release) once Go filled
// it, the others take the Go slow path.
func TestJITEngineSharedSlices(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	n := 1500
	if testing.Short() || cpu.RaceOn {
		n = 300
	}
	r := rand.New(rand.NewSource(9009))
	for i := range n {
		code := loopProgram(r, 1)
		s := r.Int63()
		reg := []int{3, 5, 6, 7}[r.Intn(4)]
		setup := func(c *cpu.CPU) {
			fuzzMemSetup(s, true)(c)
			sharedSetup(c)
			c.R[reg] = tShared + uint64(s&0xff0)
		}
		if d := cpu.CompareEngineJIT(t, x, code, setup, cpu.RandBudgets(r)); d != "" {
			t.Fatalf("case %d code % x: %s", i, code, d)
		}
	}
	if st := x.Stats(); st.FastStores == 0 || st.SlowPath == 0 || st.FastShared == 0 {
		t.Fatalf("too little native execution: %+v", st)
	}
}

// every budget from 1 to past the end, in one slice and in equal slices
func allBudgets(t *testing.T, x *jit.Executor, name string, code []byte, setup func(c *cpu.CPU), max int) {
	t.Helper()
	for n := 1; n <= max; n++ {
		engineCase(t, x, fmt.Sprintf("%s budget %d", name, n), code, setup, []int{n})
		engineCase(t, x, fmt.Sprintf("%s slices of %d", name, n), code, setup, []int{n, n, n, n, n})
	}
}

// A native store into the code being executed misses (the code chunk is
// never in the store table), takes the Go route and the modified code runs
// with its new behaviour in the next iteration.
func TestJITEngineSelfModifying(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	// start: mov eax, imm32 ; add ecx, eax ; mov [rbx], edx (rbx = start+1: the imm) ; inc edx ; jmp start
	code := cpu.Cat([]byte{0xB8, 1, 0, 0, 0, 0x01, 0xC1, 0x89, 0x13, 0xFF, 0xC2, 0xEB, 0xF3}, cpu.Stop())
	setup := func(c *cpu.CPU) { c.R[3] = cpu.TCode + 1; c.R[1], c.R[2] = 0, 5 }
	allBudgets(t, x, "smc loop", code, setup, 40)
	engineCase(t, x, "smc loop long", code, setup, []int{1000, 7, 1000})
	// the same with the patched instruction in the next block (call/ret around it)
	// start: mov [rbx], edx ; inc edx ; call f ; add ecx, eax ; jmp start ; f: mov eax, imm32 ; ret
	code = cpu.Cat([]byte{0x89, 0x13, 0xFF, 0xC2, 0xE8, 0x04, 0, 0, 0, 0x01, 0xC1, 0xEB, 0xF3, 0xB8, 1, 0, 0, 0, 0xC3}, cpu.Stop())
	setup = func(c *cpu.CPU) {
		c.R[3] = cpu.TCode + 14
		c.R[1], c.R[2], c.R[4] = 0, 5, cpu.TData+0x8000
	}
	allBudgets(t, x, "smc next block", code, setup, 40)
	engineCase(t, x, "smc next block long", code, setup, []int{2000})
}

// call/ret chains on a warm stack: pushes, calls and rets on the native
// store fast path after the first iteration.
func TestJITEngineCallRet(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	// start: call f1 ; dec ecx ; jnz start ; hyper 0
	// f1: push rax ; call f2 ; pop rax ; add rdx, rax ; ret ; f2: add rax, 1 ; mov [rsp+8], rax ; ret
	code := cpu.Cat([]byte{0xE8, 0x0A, 0, 0, 0, 0xFF, 0xC9, 0x75, 0xF7}, cpu.Stop(),
		[]byte{0x50, 0xE8, 0x05, 0, 0, 0, 0x58, 0x48, 0x01, 0xC2, 0xC3},
		[]byte{0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x44, 0x24, 0x08, 0xC3})
	setup := func(c *cpu.CPU) { c.R[0], c.R[1], c.R[2], c.R[4] = 3, 50, 0, cpu.TData+0x8000 }
	allBudgets(t, x, "call/ret", code, setup, 30)
	before := x.Stats()
	engineCase(t, x, "call/ret long", code, setup, []int{100000})
	if st := x.Stats(); st.FastStores-before.FastStores < 100 {
		t.Fatalf("stack stores not native: %+v", st)
	}
}

// A chunk whose store table entry is warm (native stores into it) and then
// gets code decoded: later stores into it must miss.
func TestJITEngineStoreThenDecode(t *testing.T) {
	x := newExec(t, 64<<20)
	const extra = 0x600000
	// tCode: loop: mov [rbx], eax ; mov [rbx+0x2000], eax ; dec ecx ; jnz loop ; call rdi ; mov [rbx], eax ; call rdi ; hyper 0
	// extra: mov dword [rip+1], 7 (the imm of the next) ; mov eax, imm32 (1) ; add esi, eax ; mov dword [rip-21], 9 (the imm of the first) ; ret
	code := cpu.Cat([]byte{0x89, 0x03, 0x89, 0x83, 0x00, 0x20, 0, 0, 0xFF, 0xC9, 0x75, 0xF4, 0xFF, 0xD7, 0x89, 0x03, 0xFF, 0xD7}, cpu.Stop())
	ext := []byte{0xC7, 0x05, 0x01, 0, 0, 0, 7, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x01, 0xC6, 0xC7, 0x05, 0xEB, 0xFF, 0xFF, 0xFF, 9, 0, 0, 0, 0xC3}
	setup := func(c *cpu.CPU) {
		if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
			t.Fatal(err)
		}
		c.Mem.Write(extra, ext)
		c.R[3], c.R[7], c.R[0], c.R[1], c.R[6], c.R[4] = extra+0x100, extra, 0x55, 5, 0, cpu.TData+0x8000
	}
	allBudgets(t, x, "store then decode", code, setup, 40)
}

// unmap / decommit by a hypercall between blocks after native accesses to
// the chunk: the next access is the reference's (fault, zero).
func TestJITEngineUnmapBetweenBlocks(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	const extra = 0x600000
	for _, hc := range []byte{2, 3} {
		// loop: mov [rbx], rax ; mov rcx, [rbx] ; dec esi ; jnz loop ; hyper hc ; mov rdx, [rbx] ; mov [rbx], rax ; mov rbp, [rbx] ; hyper 0
		code := cpu.Cat([]byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B, 0xFF, 0xCE, 0x75, 0xF6}, []byte{0x0F, 0x04, hc, 0, 0, 0},
			[]byte{0x48, 0x8B, 0x13, 0x48, 0x89, 0x03, 0x48, 0x8B, 0x2B}, cpu.Stop())
		setup := func(c *cpu.CPU) {
			if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
				t.Fatal(err)
			}
			c.R[3], c.R[7], c.R[0], c.R[6], c.R[2] = extra+0x100, extra, 0x1234, 4, 0x77
		}
		allBudgets(t, x, fmt.Sprintf("hypercall %d", hc), code, setup, 25)
	}
	if st := x.Stats(); st.FastStores == 0 || st.FastLoads == 0 {
		t.Fatalf("no native accesses: %+v", st)
	}
}

// unmap between two Run calls (another thread or process): Run's Sync at
// entry covers the native tables too.
func TestJITEngineUnmapBetweenRuns(t *testing.T) {
	x := newExec(t, 64<<20)
	const extra = 0x600000
	// loop: mov [rbx], rax ; mov rcx, [rbx] ; jmp loop
	code := []byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B, 0xEB, 0xF8}
	for _, n := range []int{2, 3, 4, 20, 21} {
		var outs []string
		for _, eng := range []cpu.Engine{cpu.EngineInterp, cpu.EngineJIT} {
			func() {
				cpu.RegisterBlockExecutor(x)
				defer cpu.RegisterBlockExecutor(nil)
				c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
					if _, err := c.Mem.Map(extra, mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "extra"); err != nil {
						t.Fatal(err)
					}
					c.R[3], c.R[0] = extra+0x100, 0x1234
				})
				c.Run(n)
				c.Mem.Unmap(extra)
				var r any
				func() {
					defer func() { r = recover() }()
					c.Run(5)
				}()
				f, _ := r.(*mem.Fault)
				if f == nil {
					outs = append(outs, fmt.Sprintf("no fault: %v", r))
					return
				}
				outs = append(outs, fmt.Sprintf("fault %#x ip0 %#x icount %d rcx %#x", f.Addr, c.IP0, c.ICount, c.R[1]))
			}()
		}
		if outs[0] != outs[1] || outs[0][:5] != "fault" {
			t.Errorf("budget %d: reference %s, jit %s", n, outs[0], outs[1])
		}
	}
}

// Stop set by a hypercall with budget left; repeated slices continue after it.
func TestJITEngineStop(t *testing.T) {
	x := newExec(t, 64<<20)
	// loop: add rax, rcx ; mov [rbx], rax ; hyper 0 ; inc rcx ; jmp loop
	code := cpu.Cat([]byte{0x48, 0x01, 0xC8, 0x48, 0x89, 0x03}, cpu.Stop(), []byte{0x48, 0xFF, 0xC1, 0xEB, 0xEF})
	setup := func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x40 }
	allBudgets(t, x, "stop", code, setup, 12)
	engineCase(t, x, "stop long", code, setup, []int{1000, 1000, 1000, 2, 1000})
}

// Block boundaries ±1: a loop over one block (8 instructions with a folded
// jmp and a fused cmp+jne side exit back to the start, then the hypercall)
// cut at every budget, in one slice and in equal slices.
func TestJITEngineBudgetBoundaries(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	// start: mov rax, [rbx] ; add rax, rcx ; mov [rbx+8], rax ; lea rcx, [rcx+1] ; jmp +0 (folded) ;
	// push rax ; pop rdx ; cmp rcx, 100 ; jne start ; hyper 0
	code := cpu.Cat([]byte{0x48, 0x8B, 0x03, 0x48, 0x01, 0xC8, 0x48, 0x89, 0x43, 0x08, 0x48, 0x8D, 0x49, 0x01, 0xEB, 0x00},
		[]byte{0x50, 0x5A, 0x48, 0x83, 0xF9, 0x64, 0x75, 0xE8}, cpu.Stop())
	setup := func(c *cpu.CPU) { c.R[3], c.R[1] = cpu.TData+0x80, 0 }
	allBudgets(t, x, "boundaries", code, setup, 40)
	engineCase(t, x, "boundaries to the end", code, setup, []int{1000})
	if st := x.Stats(); st.BudgetExits == 0 || st.FastStores == 0 {
		t.Fatalf("too little native execution: %+v", st)
	}
}

// A fault in the Go tail after a slow-path exit: IP0, registers and memory
// as the reference leaves them.
func TestJITEngineFaultAfterSlowPath(t *testing.T) {
	x := newExec(t, 64<<20)
	// loop: mov rax, [rbx] ; mov rdx, [rsi] ; mov [rbx+8], rdx ; add rsi, 0x8000 ; inc ecx ; jmp loop
	// rsi walks off the data chunk on the third iteration (slow path, then fault in the handler)
	code := []byte{0x48, 0x8B, 0x03, 0x48, 0x8B, 0x16, 0x48, 0x89, 0x53, 0x08, 0x48, 0x81, 0xC6, 0x00, 0x80, 0, 0, 0xFF, 0xC1, 0xEB, 0xEB}
	setup := func(c *cpu.CPU) { c.R[3], c.R[6] = cpu.TData+0x80, cpu.TData+0x7000 }
	allBudgets(t, x, "fault after slow path", code, setup, 20)
	// division by zero in the tail after native ops (div is not translated)
	// loop: mov rax, [rbx] ; add rax, 1 ; mov [rbx], rax ; xor edx, edx ; div rcx ; dec ecx (rcx: 2, 1, 0) ; jmp loop
	code = []byte{0x48, 0x8B, 0x03, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x03, 0x31, 0xD2, 0x48, 0xF7, 0xF1, 0xFF, 0xC9, 0xEB, 0xED}
	setup = func(c *cpu.CPU) { c.R[3], c.R[1] = cpu.TData+0x80, 2 }
	allBudgets(t, x, "div0 in tail", code, setup, 20)
}

// A hypercall that runs a nested Run on the same CPU (an API callback into
// the guest) between native blocks.
func TestJITEngineNestedRun(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	const cb = cpu.TCode + 0x100
	// outer: loop: mov [rbx], rcx ; hyper 4 (callback) ; add rcx, [rbx+8] ; jmp loop
	code := cpu.Cat([]byte{0x48, 0x89, 0x0B}, []byte{0x0F, 0x04, 4, 0, 0, 0}, []byte{0x48, 0x03, 0x4B, 0x08, 0xEB, 0xF1})
	code = append(code, make([]byte, 0x100-len(code))...)
	// callback: mov rax, [rbx] ; add rax, 3 ; mov [rbx+8], rax ; push rax ; pop rdx ; hyper 0
	code = cpu.Cat(code, []byte{0x48, 0x8B, 0x03, 0x48, 0x83, 0xC0, 0x03, 0x48, 0x89, 0x43, 0x08, 0x50, 0x5A}, cpu.Stop())
	setup := func(c *cpu.CPU) {
		c.R[3], c.R[1] = cpu.TData+0x80, 1
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			switch idx {
			case 0:
				c.Stop = true
			case 4:
				rip, rsp := c.RIP, c.R[4]
				c.RIP = cb
				c.Run(1000)
				c.RIP, c.R[4], c.Stop = rip, rsp, false
			}
		}
	}
	allBudgets(t, x, "nested run", code, setup, 20)
	engineCase(t, x, "nested run long", code, setup, []int{5000})
}
