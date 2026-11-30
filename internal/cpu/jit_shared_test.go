package cpu_test

// Tests of the inline shared-section path (J4b, plan-jit.md rule 11,
// docs/jit.md "Shared memory"): naturally aligned accesses to a chunk in the
// CPU's shared-chunk table run natively with LDAR*/STLR*, everything else
// exits to Go; the table is invalidated with the others and stays empty
// under the checker.

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

// sharedAccess is one instruction with a single memory operand [rbx] of n
// bytes (accesses: 1 load or store, 2 for a read-modify-write).
type sharedAccess struct {
	code string
	n    uint64
}

var sharedAccesses = []sharedAccess{
	{"48 8b 03", 8},             // mov rax, [rbx]
	{"8b 03", 4},                // mov eax, [rbx]
	{"0f b7 03", 2},             // movzx eax, word [rbx]
	{"0f b6 03", 1},             // movzx eax, byte [rbx]
	{"48 0f be 03", 1},          // movsx rax, byte [rbx]
	{"48 0f bf 03", 2},          // movsx rax, word [rbx]
	{"66 0f be 03", 1},          // movsx ax, byte [rbx]
	{"48 63 03", 4},             // movsxd rax, [rbx]
	{"8a 23", 1},                // mov ah, [rbx]
	{"66 8b 03", 2},             // mov ax, [rbx]
	{"48 89 03", 8},             // mov [rbx], rax
	{"89 03", 4},                // mov [rbx], eax
	{"66 89 03", 2},             // mov [rbx], ax
	{"88 03", 1},                // mov [rbx], al
	{"88 23", 1},                // mov [rbx], ah
	{"48 c7 03 80 ff ff ff", 8}, // mov qword [rbx], -0x80
	{"c7 03 78 56 34 12", 4},    // mov dword [rbx], 0x12345678
	{"66 c7 03 34 12", 2},       // mov word [rbx], 0x1234
	{"c6 03 5a", 1},             // mov byte [rbx], 0x5a
	{"48 01 03", 8},             // add [rbx], rax
	{"29 03", 4},                // sub [rbx], eax
	{"66 31 03", 2},             // xor [rbx], ax
	{"00 03", 1},                // add [rbx], al
	{"48 83 03 05", 8},          // add qword [rbx], 5
	{"83 23 f0", 4},             // and dword [rbx], -16
	{"48 39 03", 8},             // cmp [rbx], rax
	{"80 3b 7f", 1},             // cmp byte [rbx], 0x7f
	{"48 85 03", 8},             // test [rbx], rax
	{"66 f7 03 01 80", 2},       // test word [rbx], 0x8001
	{"48 ff 03", 8},             // inc qword [rbx]
	{"ff 0b", 4},                // dec dword [rbx]
	{"fe 03", 1},                // inc byte [rbx]
	{"48 03 03", 8},             // add rax, [rbx]
	{"2b 03", 4},                // sub eax, [rbx]
	{"48 3b 03", 8},             // cmp rax, [rbx]
}

// sharedFill maps a one-chunk section at tShared with random contents.
func sharedFill(s int64) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		sharedSetup(c)
		buf := make([]byte, mem.ChunkSize)
		rand.New(rand.NewSource(s)).Read(buf)
		c.Mem.Write(tShared, buf)
	}
}

// Each access at every offset of the first and last 16 bytes of the shared
// chunk, with the shared table warm: native (one native call reaching the
// stop, the shared counter moving) exactly when the access is naturally
// aligned, a slow-path exit otherwise; the outcome (shared memory included)
// is the reference's.
func TestJITSharedAlignment(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	native, slow := 0, 0
	for _, tc := range sharedAccesses {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for _, off := range []uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
			0xfff0, 0xfff1, 0xfff2, 0xfff3, 0xfff4, 0xfff5, 0xfff6, 0xfff7, 0xfff8, 0xfff9, 0xfffa, 0xfffb, 0xfffc, 0xfffd, 0xfffe, 0xffff} {
			ea := tShared + off
			setup := memSetup(3, func(c *cpu.CPU) {
				sharedFill(int64(off))(c)
				c.R[3] = ea
			})
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, code, setup, 100, func(c *cpu.CPU) { cpu.WarmShared(c, tShared) }, false)
			sh := x.Stats().FastShared - st0.FastShared
			want := cpu.BlockExit{Reason: cpu.ExitSlowPath}
			if off%tc.n == 0 {
				want = cpu.BlockExit{Reason: cpu.ExitExt, Op: 1, Retired: 1}
				native++
			} else {
				slow++
			}
			if d != "" || res.First != want || (sh != 0) != (off%tc.n == 0) {
				t.Errorf("%s at offset %#x: %+v %s (shared accesses %d)", tc.code, off, res.First, d, sh)
			}
		}
	}
	t.Logf("%d native, %d slow", native, slow)
}

// Without a table entry (cold, or the fill disabled as under the checker)
// an aligned shared access exits to Go.
func TestJITSharedCold(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	for _, tc := range sharedAccesses {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		setup := memSetup(4, func(c *cpu.CPU) { sharedFill(4)(c); c.R[3] = tShared + 0x40 })
		st0 := x.Stats()
		res, d := cpu.CompareDirect(t, x, code, setup, 100, nil, false)
		if d != "" || res.First != (cpu.BlockExit{Reason: cpu.ExitSlowPath}) || x.Stats().FastShared != st0.FastShared {
			t.Errorf("%s: %+v %s", tc.code, res.First, d)
		}
	}
}

// Every memory form of the J2c/J2e1 corpus with its pointers into the warm
// shared chunk at several offsets: the reference's outcome; push and pop
// (no shared variant) always exit.
func TestJITSharedKinds(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	for _, tc := range memCases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for _, off := range []uint64{0, 3, 8, 0x100, 0x7ff9, 0xffe8, 0xfff8} {
			tw := func(c *cpu.CPU) {
				sharedFill(int64(off) + 7)(c)
				c.R[3], c.R[6], c.R[4] = tShared+off, tShared+off+8, tShared+off+0x10
				c.FSBase, c.GSBase = tShared+off&^0xff, tShared+off&^0xff
			}
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, code, memSetup(5, tw), 100, func(c *cpu.CPU) { cpu.WarmShared(c, tShared) }, false)
			if d != "" {
				t.Errorf("%v %s at %#x: %+v %s", tc.kind, tc.code, off, res.First, d)
			}
			if (tc.kind == cpu.KindPush || tc.kind == cpu.KindPushI || tc.kind == cpu.KindPop) && x.Stats().FastShared != st0.FastShared {
				t.Errorf("%s: stack op used the shared table", tc.code)
			}
		}
	}
	if st := x.Stats(); st.FastShared == 0 {
		t.Fatalf("no native shared access: %+v", st)
	}
}

// runJIT runs c (EngineJIT, x registered) for n instructions per slice until
// it stops, at most slices times.
func runJIT(t *testing.T, x *jit.Executor, c *cpu.CPU, n, slices int) {
	t.Helper()
	for range slices {
		c.Run(n)
		if c.Stop {
			return
		}
	}
	t.Fatalf("no stop after %d slices of %d", slices, n)
}

func withExecutor(t *testing.T, x cpu.BlockExecutor) {
	cpu.RegisterBlockExecutor(x)
	t.Cleanup(func() { cpu.RegisterBlockExecutor(nil) })
}

// asm helpers for the loops below
func movImm32(reg byte, v uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte{0xb8 + reg}, v)
}

// jnzBack is "dec ecx; jnz <start>" for a loop body of n bytes before it.
func jnzBack(n int) []byte {
	d := -(n + 2 + 6)
	return binary.LittleEndian.AppendUint32([]byte{0xff, 0xc9, 0x0f, 0x85}, uint32(int32(d)))
}

// Two address spaces on one section: stores of every size from native code
// of one are seen by the other (Go accessors), and loads see the other's
// stores; the loop runs natively after the first fill.
func TestJITSharedTwoSpaces(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	withExecutor(t, x)
	sec := mem.NewSection(mem.ChunkSize)
	other := mem.New()
	const otherAt = 0x30000000
	if _, err := other.MapSection(otherAt, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
		t.Fatal(err)
	}
	other.W64(otherAt+0x40, 0x0102030405060708)
	// loop (ecx times): mov [rbx], rax; mov [rbx+8], eax; mov [rbx+12], ax;
	// mov [rbx+15], al; add [rbx+16], eax; mov rdx, [rbx+0x40]; inc rax
	body := hexBytes("48 89 03 89 43 08 66 89 43 0c 88 43 0f 01 43 10 48 8b 53 40 48 ff c0")
	code := cpu.Cat(body, jnzBack(len(body)), cpu.Stop())
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(c *cpu.CPU) {
		if _, err := c.Mem.MapSection(tShared, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
			t.Fatal(err)
		}
		c.R[3], c.R[1], c.R[0] = tShared, 1000, 0x1111111111111100
	})
	defer cpu.ReleaseCode(c.Mem)
	st0 := x.Stats()
	runJIT(t, x, c, 100000, 10)
	last := uint64(0x1111111111111100 + 999)
	sum := uint32(0)
	for i := range uint64(1000) {
		sum += uint32(0x1111111111111100 + i)
	}
	if got := other.R64(otherAt); got != last {
		t.Errorf("qword %#x, want %#x", got, last)
	}
	if got := other.R32(otherAt + 8); got != uint32(last) {
		t.Errorf("dword %#x", got)
	}
	if got := other.R16(otherAt + 12); got != uint16(last) {
		t.Errorf("word %#x", got)
	}
	if got := other.R8(otherAt + 15); got != uint8(last) {
		t.Errorf("byte %#x", got)
	}
	if got := other.R32(otherAt + 16); got != sum {
		t.Errorf("sum %#x, want %#x", got, sum)
	}
	if c.R[2] != 0x0102030405060708 {
		t.Errorf("rdx %#x", c.R[2])
	}
	st := x.Stats()
	if d := st.FastShared - st0.FastShared; d < 6*900 || cpu.SharedEntries(c) == 0 {
		t.Errorf("too few native shared accesses: %d (entries %d)", d, cpu.SharedEntries(c))
	}
}

// The view is unmapped by a hypercall after the loop filled the table, then
// (second program) a different section is mapped at the same address: the
// next native access must miss and see what the reference sees (a fault,
// then the new contents). Compared with the reference in random slices.
func TestJITSharedInvalidation(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	remap := func(c *cpu.CPU) {
		h := c.Hyper
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			if idx != 4 {
				h(c, idx)
				return
			}
			// unmap the view at rdi and map a new section there (0x5a.. contents)
			c.Mem.Unmap(c.R[7])
			s := mem.NewSection(mem.ChunkSize)
			if _, err := c.Mem.MapSection(c.R[7], s, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "new"); err != nil {
				panic(err)
			}
			for i := uint64(0); i < 0x100; i += 8 {
				c.Mem.W64(c.R[7]+i, 0x5a5a5a5a00000000+i)
			}
		}
	}
	hyper := func(n byte) []byte { return []byte{0x0f, 0x04, n, 0, 0, 0} }
	// loop: mov rax, [rbx+8]; mov [rbx+0x10], rax; add rdx, rax ; then the hypercall, then the same loop again
	body := hexBytes("48 8b 43 08 48 89 43 10 48 01 c2")
	loop := cpu.Cat(movImm32(1, 50), body, jnzBack(len(body)))
	for _, h := range []byte{2, 4} {
		code := cpu.Cat(loop, movImm32(7, tShared), hyper(h), loop, cpu.Stop())
		r := rand.New(rand.NewSource(int64(h)))
		for i := range 40 {
			setup := func(c *cpu.CPU) {
				memSetup(6, nil)(c)
				sharedFill(int64(i))(c)
				remap(c)
				c.R[3] = tShared + uint64(i)*8
			}
			budgets := cpu.RandBudgets(r)
			budgets = append(budgets, 1000, 1000)
			if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
				t.Fatalf("hypercall %d case %d: %s", h, i, d)
			}
		}
	}
	if x.Stats().FastShared == 0 {
		t.Fatal("no native shared access")
	}
}

// Go-side unmap and remap between two Runs of one CPU and between Runs of
// two CPUs of one address space (a sibling thread's API call): the next Run
// syncs, the old chunk is never accessed again.
func TestJITSharedRemapBetweenRuns(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	withExecutor(t, x)
	// loop: mov rax, [rbx]; mov [rbx+8], rax; jmp loop (endless: the budget ends it)
	code := hexBytes("48 8b 03 48 89 43 08 eb f7")
	old := mem.NewSection(mem.ChunkSize)
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(c *cpu.CPU) {
		if _, err := c.Mem.MapSection(tShared, old, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "old"); err != nil {
			t.Fatal(err)
		}
		c.R[3] = tShared
		c.Mem.W64(tShared, 0x1111)
	})
	defer cpu.ReleaseCode(c.Mem)
	sib := cpu.New(c.Mem)
	sib.Engine, sib.RIP, sib.R[3] = cpu.EngineJIT, cpu.TCode, tShared
	oldView := mem.New()
	if _, err := oldView.MapSection(tShared, old, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "old"); err != nil {
		t.Fatal(err)
	}
	for round := range 4 {
		st0 := x.Stats()
		c.Run(5000)
		sib.Run(5000)
		if x.Stats().FastShared == st0.FastShared || cpu.SharedEntries(c) == 0 || cpu.SharedEntries(sib) == 0 {
			t.Fatalf("round %d: no native shared access", round)
		}
		want := uint64(0x1111 + round)
		if got := c.Mem.R64(tShared + 8); got != want {
			t.Fatalf("round %d: copied %#x, want %#x", round, got, want)
		}
		// replace the view (Go side, between slices)
		if !c.Mem.Unmap(tShared) {
			t.Fatal("unmap")
		}
		s := mem.NewSection(mem.ChunkSize)
		if _, err := c.Mem.MapSection(tShared, s, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "new"); err != nil {
			t.Fatal(err)
		}
		c.Mem.W64(tShared, want+1)
		oldView.W64(tShared+8, 0xdead) // the replaced section: must never be read or written again
	}
	if got := oldView.R64(tShared + 8); got != 0xdead {
		t.Fatalf("an unmapped section was written: %#x", got)
	}
	// unmapped without replacement: the next native access faults as the reference does
	c.Mem.Unmap(tShared)
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("no fault after unmap")
			} else if f, ok := r.(*mem.Fault); !ok || f.Addr != tShared {
				t.Fatalf("panic %v", r)
			}
		}()
		c.Run(100)
	}()
}

// Under the checker the shared table stays empty (every shared access goes
// through Go), also after a CPU ran under EngineJIT first.
func TestJITSharedCheckerEmpty(t *testing.T) {
	x := newExec(t, 16<<20)
	withExecutor(t, x)
	body := hexBytes("48 8b 03 48 89 43 08 88 43 11 48 01 43 18")
	code := cpu.Cat(movImm32(1, 200), body, jnzBack(len(body)), cpu.Stop())
	setup := func(c *cpu.CPU) { sharedFill(9)(c); c.R[3] = tShared + 0x80 }
	for _, first := range []cpu.Engine{cpu.EngineCheckJIT, cpu.EngineJIT} {
		c := cpu.TMachine(t, first, code, setup)
		c.Run(300)
		if first == cpu.EngineJIT {
			if cpu.SharedEntries(c) == 0 {
				t.Fatal("jit filled no entry")
			}
			c.Engine = cpu.EngineCheckJIT
		}
		c.Run(100000)
		if !c.Stop || cpu.SharedEntries(c) != 0 {
			t.Fatalf("after %v: stop %v, %d shared entries under checkjit", first, c.Stop, cpu.SharedEntries(c))
		}
		cpu.ReleaseCode(c.Mem)
	}
	if d := cpu.CompareCheckJIT(t, x, code, setup, 2000); d != "" {
		t.Fatal(d)
	}
}

// Real concurrency: two address spaces on one section, each on its own
// goroutine running native loops. Adjacent bytes / words of one 8-byte word
// written by the two sides with a read-back check (a word-granular store
// would lose the neighbour's update), and plain native loads of a counter
// that the other side increments with LOCK (Go path): never decreasing.
func TestJITSharedConcurrent(t *testing.T) {
	x := newExec(t, 32<<20)
	x.SetCountMem(true)
	withExecutor(t, x)
	const iters = 200000
	hyperBad := []byte{0x0f, 0x04, 5, 0, 0, 0}
	// store a counter at [rbx], read it back, compare; size by prefix
	storeLoop := func(st, ld, cmp string) []byte {
		body := cpu.Cat(hexBytes("ff c0"), hexBytes(st), hexBytes(ld), hexBytes(cmp), []byte{0x75, byte(len(jnzBack(0)) + 6)})
		return cpu.Cat(movImm32(1, iters), body, jnzBack(len(body)), cpu.Stop(), hyperBad, cpu.Stop())
	}
	byteLoop := storeLoop("88 03", "0f b6 13", "38 d0")       // inc eax; mov [rbx], al; movzx edx, byte [rbx]; cmp al, dl
	wordLoop := storeLoop("66 89 03", "0f b7 13", "66 39 d0") // ax / word
	dwordLoop := storeLoop("89 03", "8b 13", "39 d0")         // eax / dword
	// LOCK side: lock inc qword [rbx] (ecx times)
	lockBody := hexBytes("f0 48 ff 03")
	lockLoop := cpu.Cat(movImm32(1, iters/4), lockBody, jnzBack(len(lockBody)), cpu.Stop())
	// reader: mov rax, [rbx]; cmp rax, rdx; jb bad; mov rdx, rax (ecx times)
	rdBody := cpu.Cat(hexBytes("48 8b 03 48 39 d0"), []byte{0x72, byte(len(jnzBack(0)) + 3 + 6)}, hexBytes("48 89 c2"))
	readLoop := cpu.Cat(movImm32(1, iters), rdBody, jnzBack(len(rdBody)), cpu.Stop(), hyperBad, cpu.Stop())

	type side struct {
		code []byte
		off  uint64
	}
	for _, tc := range []struct {
		name string
		a, b side
		lock bool
	}{
		{"adjacent bytes", side{byteLoop, 0x101}, side{byteLoop, 0x102}, false},
		{"bytes of one word", side{byteLoop, 0x100}, side{byteLoop, 0x107}, false},
		{"adjacent halfwords", side{wordLoop, 0x200}, side{wordLoop, 0x202}, false},
		{"dwords of one qword", side{dwordLoop, 0x300}, side{dwordLoop, 0x304}, false},
		{"lock inc vs plain loads", side{lockLoop, 0x400}, side{readLoop, 0x400}, true},
	} {
		sec := mem.NewSection(mem.ChunkSize)
		var wg sync.WaitGroup
		cs := make([]*cpu.CPU, 2)
		bad := make([]bool, 2)
		for i, sd := range []side{tc.a, tc.b} {
			c := cpu.TMachine(t, cpu.EngineJIT, sd.code, func(c *cpu.CPU) {
				if _, err := c.Mem.MapSection(tShared, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
					t.Fatal(err)
				}
				c.R[3] = tShared + sd.off
			})
			h := c.Hyper
			c.Hyper = func(c *cpu.CPU, idx uint32) {
				if idx == 5 {
					bad[i] = true
					idx = 0
				}
				h(c, idx)
			}
			cs[i] = c
		}
		st0 := x.Stats()
		var errs [2]string
		start := make(chan struct{})
		for i, c := range cs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				defer func() {
					if r := recover(); r != nil {
						errs[i] = fmt.Sprint(r)
					}
				}()
				for range 200 {
					c.Run(1 << 20)
					if c.Stop {
						return
					}
				}
				errs[i] = "no stop"
			}()
		}
		close(start)
		wg.Wait()
		for i, c := range cs {
			if errs[i] != "" || bad[i] {
				t.Errorf("%s: side %d: %q, check failed %v (rcx %d rax %#x rdx %#x)", tc.name, i, errs[i], bad[i], c.R[1], c.R[0], c.R[2])
			}
			cpu.ReleaseCode(c.Mem)
		}
		if tc.lock {
			if got := cs[1].Mem.R64(tShared + 0x400); got != iters/4 {
				t.Errorf("%s: counter %d, want %d", tc.name, got, iters/4)
			}
		} else {
			if got, want := cs[0].Mem.R32(tShared+tc.a.off)&0xff, uint32(iters)&0xff; got != want {
				t.Errorf("%s: side 0 final low byte %#x, want %#x", tc.name, got, want)
			}
			if got, want := cs[0].Mem.R32(tShared+tc.b.off)&0xff, uint32(iters)&0xff; got != want {
				t.Errorf("%s: side 1 final low byte %#x, want %#x", tc.name, got, want)
			}
		}
		if d := x.Stats().FastShared - st0.FastShared; d < iters/2 {
			t.Errorf("%s: only %d native shared accesses", tc.name, d)
		}
	}
}

// Differential fuzz (≥ 20,000 cases): the J2 memory-form loops with their
// pointer registers and FS/GS in a shared view (random, also unaligned,
// offsets), engine jit against the reference in random slices; shared
// memory is part of the compared outcome.
func TestJITSharedFuzz(t *testing.T) {
	x := newExec(t, 256<<20)
	x.SetCountMem(true)
	n := 20000
	if testing.Short() || cpu.RaceOn {
		n = 2000
	}
	r := rand.New(rand.NewSource(4242))
	fails := 0
	for i := range n {
		code := loopProgram(r, 1)
		s := r.Int63()
		regs := r.Intn(16)
		fsgs := r.Intn(4)
		al := []uint64{0, 0, 0xf, 0x7, 0x3}[r.Intn(5)]
		setup := func(c *cpu.CPU) {
			fuzzMemSetup(s, true)(c)
			sharedFill(s)(c)
			q := rand.New(rand.NewSource(s ^ 0x5a5a))
			ptr := func() uint64 {
				if q.Intn(8) == 0 {
					return tShared + 0x10000 - uint64(q.Intn(0x120))
				}
				return tShared + 0x200 + uint64(q.Intn(0xf000))&^al
			}
			for j, reg := range []int{3, 5, 6, 7} {
				if regs&(1<<j) != 0 {
					c.R[reg] = ptr()
				}
			}
			if fsgs&1 != 0 {
				c.FSBase = ptr()
			}
			if fsgs&2 != 0 {
				c.GSBase = ptr()
			}
		}
		budgets := cpu.RandBudgets(r)
		if r.Intn(2) == 0 {
			for j := range budgets {
				budgets[j] *= 1 + r.Intn(20)
			}
		}
		if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
			t.Errorf("case %d code % x: %s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	t.Logf("shared fuzz (%d cases): %+v", n, st)
	if st.FastShared < uint64(n) || st.SlowPath == 0 || st.SharedFills == 0 {
		t.Fatalf("too few native shared accesses: %+v", st)
	}
}

// QA (J4b review): a CPU that filled its shared table under EngineJIT and
// then runs under EngineCheckJIT must not perform one shared access in
// native code (the checker's journal would not see it, and the reference
// would repeat it): the shared counter stands still, and the outcome
// (registers and the shared chunk, with a read-modify-write in the loop) is
// the reference's.
func TestJITSharedThenCheckJIT(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	withExecutor(t, x)
	// mov rax, [rbx]; mov [rbx+8], rax; mov [rbx+0x11], al; add [rbx+0x18], rax; inc dword [rbx+0x20]
	body := hexBytes("48 8b 03 48 89 43 08 88 43 11 48 01 43 18 ff 43 20")
	code := cpu.Cat(movImm32(1, 200), body, jnzBack(len(body)), cpu.Stop())
	setup := func(c *cpu.CPU) { sharedFill(11)(c); c.R[3] = tShared + 0x80 }
	const first = 301
	ref := cpu.TMachine(t, cpu.EngineInterp, code, setup)
	ref.Run(first)
	ref.Run(100000)
	c := cpu.TMachine(t, cpu.EngineJIT, code, setup)
	defer cpu.ReleaseCode(c.Mem)
	st0 := x.Stats()
	c.Run(first)
	if cpu.SharedEntries(c) == 0 || x.Stats().FastShared == st0.FastShared {
		t.Fatal("jit made no native shared access")
	}
	c.Engine = cpu.EngineCheckJIT
	st1 := x.Stats()
	c.Run(100000)
	st2 := x.Stats()
	if st2.FastShared != st1.FastShared {
		t.Errorf("%d native shared accesses under checkjit", st2.FastShared-st1.FastShared)
	}
	if st2.Native == st1.Native {
		t.Error("checkjit ran no native code")
	}
	if cpu.SharedEntries(c) != 0 {
		t.Errorf("%d shared entries under checkjit", cpu.SharedEntries(c))
	}
	if !c.Stop || !ref.Stop || c.R != ref.R || c.RIP != ref.RIP || c.ICount != ref.ICount {
		t.Errorf("stop %v/%v rip %#x/%#x icount %d/%d\n jit %x\n ref %x", c.Stop, ref.Stop, c.RIP, ref.RIP, c.ICount, ref.ICount, c.R, ref.R)
	}
	if got, want := c.Mem.ReadBytes(tShared, mem.ChunkSize), ref.Mem.ReadBytes(tShared, mem.ChunkSize); string(got) != string(want) {
		t.Error("shared chunk differs from the reference")
	}
	// and back: the table fills again under jit
	c2 := cpu.TMachine(t, cpu.EngineCheckJIT, code, setup)
	defer cpu.ReleaseCode(c2.Mem)
	c2.Run(first)
	c2.Engine = cpu.EngineJIT
	c2.Run(100000)
	if !c2.Stop || c2.R != ref.R || string(c2.Mem.ReadBytes(tShared, mem.ChunkSize)) != string(ref.Mem.ReadBytes(tShared, mem.ChunkSize)) {
		t.Error("checkjit then jit: outcome differs from the reference")
	}
}

// QA (J4b review): a maximal block (64 ops) of the largest memory forms
// (16-bit read-modify-write with a flag record, access counting on), whose
// code is emitted twice: the branches from the inline code to the
// out-of-line shared variants and slow exits must still reach (a range
// error would decline the block), and the block runs natively on the shared
// chunk with the reference's outcome.
func TestJITSharedMaxBlock(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	for _, op := range []string{
		"66 81 83 %02x 01 00 00 34 92",       // add word [rbx+0x1NN], 0x9234
		"66 ff 83 %02x 01 00 00",             // inc word [rbx+0x1NN]
		"66 01 83 %02x 01 00 00",             // add [rbx+0x1NN], ax
		"48 81 a3 %02x 01 00 00 f0 ff ff 7f", // and qword [rbx+0x1NN], 0x7ffffff0
	} {
		var code []byte
		for i := range 63 {
			code = append(code, hexBytes(fmt.Sprintf(op, i%16*8))...)
		}
		code = cpu.Cat(code, cpu.Stop())
		setup := memSetup(2, func(c *cpu.CPU) { sharedFill(21)(c); c.R[3] = tShared + 0x4000 })
		st0 := x.Stats()
		res, d := cpu.CompareDirect(t, x, code, setup, 1000, func(c *cpu.CPU) { cpu.WarmShared(c, tShared) }, false)
		want := cpu.BlockExit{Reason: cpu.ExitExt, Op: 63, Retired: 63}
		if sh := x.Stats().FastShared - st0.FastShared; d != "" || res.First != want || sh != 126 {
			t.Errorf("%s: %+v %s (%d shared accesses)", op, res.First, d, sh)
		}
	}
}
