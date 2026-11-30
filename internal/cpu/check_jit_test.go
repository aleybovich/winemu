package cpu

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"winemu/internal/mem"
)

// A reference BlockExecutor that runs the block's ops through the existing
// handlers (correct by construction), with optional deliberate bugs, to test
// the checkjit checker (check_jit.go).

type execBug int

const (
	bugNone         execBug = iota
	bugReg                  // wrong register result (RAX bit 0 flipped)
	bugFlag                 // wrong flag (CF flipped)
	bugDropStore            // a memory write is lost
	bugRetired              // reports one instruction too few
	bugLate                 // executes ops[1] but reports a stop before it
	bugExt                  // executes the block's ext op
	bugDirtyDecline         // declines after changing a register
	bugBadOp                // reports an op index outside the block
	bugExtReason            // reports ExitExt before an op that is not ext
	bugOverBudget           // reports more instructions than the budget
)

type testExec struct {
	bug     execBug
	slowMem bool // stop before every memory op after the first op (ExitSlowPath)
	decline bool // decline every other call
	calls   int

	// further deliberate bugs (TestCheckJITDetectsBrokenExecutors2)
	mut      func(c *CPU, b *Block, e *BlockExit) // applied to the state and the result after a correct run
	onFault  func(c *CPU, b *Block, r any) any    // rewrites a guest fault before it is re-raised
	noBudget bool                                 // ignores the budget
	smc      bool                                 // continues after a store into decoded code
	noFault  bool                                 // a load from unmapped memory reads 0 instead of faulting
	ran      int                                  // calls not declined
}

// resumeRIP is the RIP of a stop before ops[i] (BlockExit contract).
func resumeRIP(b *Block, i int) uint64 {
	if i == 0 {
		return b.ip
	}
	return b.ops[i-1].next
}

func (x *testExec) stop(c *CPU, b *Block, i int, r ExitReason) BlockExit {
	c.RIP = resumeRIP(b, i)
	return BlockExit{Reason: r, Op: i, Retired: b.cntBefore(i)}
}

func (x *testExec) left(c *CPU, b *Block, i int) BlockExit {
	return BlockExit{Reason: ExitLeft, Op: i, Retired: int(b.ops[i].cnt)}
}

func (x *testExec) ExecBlock(c *CPU, b *Block, budget int) BlockExit {
	x.calls++
	if x.decline && x.calls%2 == 0 {
		return BlockExit{}
	}
	if x.bug == bugDirtyDecline {
		c.R[RAX] ^= 1
		return BlockExit{}
	}
	x.ran++
	if x.onFault != nil {
		defer func() {
			if r := recover(); r != nil {
				panic(x.onFault(c, b, r))
			}
		}()
	}
	e := x.exec(c, b, budget)
	if x.mut != nil {
		x.mut(c, b, &e)
	}
	switch x.bug {
	case bugBadOp:
		e.Op = len(b.ops)
	case bugExtReason:
		c.RIP = b.ip
		return BlockExit{Reason: ExitExt}
	case bugOverBudget:
		e.Reason, e.Op, e.Retired = ExitLeft, 0, budget+1
	case bugReg:
		c.R[RAX] ^= 1
	case bugFlag:
		c.flags()
		c.Flags ^= FlagCF
	case bugRetired:
		e.Retired--
	}
	return e
}

func (x *testExec) exec(c *CPU, b *Block, budget int) BlockExit {
	ops := b.ops
	for i := range ops {
		o := &ops[i]
		switch {
		case o.ext && x.bug != bugExt:
			return x.stop(c, b, i, ExitExt)
		case int(o.cnt) > budget && !o.ext && !x.noBudget:
			return x.stop(c, b, i, ExitBudget)
		case x.slowMem && o.mem && i > 0:
			return x.stop(c, b, i, ExitSlowPath)
		case x.bug == bugLate && i == 1:
			if o.fn(c, o) {
				return x.left(c, b, i)
			}
			return x.stop(c, b, i, ExitSlowPath)
		}
		var old []byte
		var ea uint64
		if x.bug == bugDropStore && o.mem {
			if ea = c.opEA(o); c.Mem.Valid(ea) && c.Mem.Valid(ea+7) {
				old = c.Mem.ReadBytes(ea, 8)
			}
		}
		if x.noFault && o.mem && !c.Mem.Valid(c.opEA(o)) {
			c.R[o.r] = 0
			continue
		}
		left := o.fn(c, o)
		if x.smc && left && i+1 < len(ops) {
			continue
		}
		if old != nil {
			c.Mem.Write(ea, old) // undo the store: as if it never happened
		}
		if left {
			return x.left(c, b, i)
		}
	}
	c.RIP = ops[len(ops)-1].next
	return x.left(c, b, len(ops)-1)
}

// withExecutor registers x for the rest of the test.
func withExecutor(t testing.TB, x BlockExecutor) {
	prev := blockExecutor
	RegisterBlockExecutor(x)
	t.Cleanup(func() { RegisterBlockExecutor(prev) })
}

// CheckJITFuzz runs n cases of the block fuzz generator (seeds offset by seed)
// under EngineCheckJIT with x registered (nil: none) and compares every
// outcome with the reference interpreter; a checker divergence shows up as a
// panic difference. Exported for package cpu_test, so that tests of an
// executor package (which imports cpu) can drive it from a file in this
// directory: package cpu_test; import the executor; cpu.CheckJITFuzz(t, x, n, s).
func CheckJITFuzz(t *testing.T, x BlockExecutor, n int, seed int64) {
	t.Helper()
	withExecutor(t, x)
	r := rand.New(rand.NewSource(seed + *fuzzSeed))
	fails := 0
	for i := range n * *fuzzMult {
		code := fuzzCode(r)
		s := r.Int63()
		budget := 1 + r.Intn(64)
		if timeDependent(code) {
			continue
		}
		ref := runOutcome(tMachine(t, EngineInterp, code, fuzzSetup(s)), budget)
		got := runOutcome(tMachine(t, EngineCheckJIT, code, fuzzSetup(s)), budget)
		if d := diffOutcome(ref, got); d != "" {
			t.Errorf("checkjit case %d code % x budget %d: ref/checkjit differ:%s", i, code, budget, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
}

func TestParseEngineJIT(t *testing.T) {
	for _, e := range []Engine{EngineBlock, EngineInterp, EngineCheck, EngineJIT, EngineCheckJIT} {
		if got := parseEngine(e.String()); got != e {
			t.Errorf("parseEngine(%q) = %v", e.String(), got)
		}
	}
}

// Without a registered executor jit is the block engine and checkjit the
// checker.
func TestEngineJITWithoutExecutor(t *testing.T) {
	withExecutor(t, nil)
	r := rand.New(rand.NewSource(11 + *fuzzSeed))
	for i := range 2000 * *fuzzMult {
		code := fuzzCode(r)
		s := r.Int63()
		budget := 1 + r.Intn(64)
		if timeDependent(code) {
			continue
		}
		for _, pair := range [][2]Engine{{EngineBlock, EngineJIT}, {EngineCheck, EngineCheckJIT}} {
			a := runOutcome(tMachine(t, pair[0], code, fuzzSetup(s)), budget)
			b := runOutcome(tMachine(t, pair[1], code, fuzzSetup(s)), budget)
			if d := diffOutcome(a, b); d != "" {
				t.Fatalf("case %d code % x: %v/%v differ:%s", i, code, pair[0], pair[1], d)
			}
		}
	}
}

// The correct executor, also with slow-path stops and declines, passes on
// the fuzz corpus and actually runs blocks.
func TestCheckJITFuzzCorrect(t *testing.T) {
	n := 5000
	if testing.Short() {
		n = 1000
	}
	for _, x := range []*testExec{{}, {slowMem: true}, {decline: true}} {
		t.Run(fmt.Sprintf("slow=%v decline=%v", x.slowMem, x.decline), func(t *testing.T) {
			CheckJITFuzz(t, x, n, 21)
			if x.ran == 0 {
				t.Fatal("the executor never ran a block")
			}
		})
	}
}

// Every broken executor is caught, with the jit block and the wrong item in
// the message.
func TestCheckJITDetectsBrokenExecutors(t *testing.T) {
	addEaxEcx := cat([]byte{0x01, 0xC8}, stop()) // add eax, ecx ; stop
	movEaxEcx := cat([]byte{0xB8, 1, 0, 0, 0, 0xB9, 2, 0, 0, 0}, stop())
	store := cat([]byte{0x48, 0x89, 0x03}, stop())                        // mov [rbx], rax ; stop
	pxor := cat([]byte{0xB8, 1, 0, 0, 0, 0x66, 0x0F, 0x50, 0xC0}, stop()) // movmskpd: a fallback op (pxor is a block op since J8a, paddd since J8b)
	setup := func(c *CPU) { c.R[RAX], c.R[RCX], c.R[RBX] = 0x1234, 0x10, tData }
	for _, tc := range []struct {
		name string
		bug  execBug
		code []byte
		want string
	}{
		{"register", bugReg, addEaxEcx, "jit/reference: R0=0x1245/0x1244"},
		{"flag", bugFlag, addEaxEcx, "jit/reference: RFLAGS="},
		{"store", bugDropStore, store, "mem[0x500000]=0x0/0x34"},
		{"retired", bugRetired, addEaxEcx, "stopped before op 1: retired 0, want 1"},
		{"late", bugLate, movEaxEcx, "exit slowpath at op 1/3 retired 1 (op 0x400005: opMovRI32"},
		{"late diff", bugLate, movEaxEcx, "jit/reference: R1=0x2/0x10"},
		{"retired left", bugRetired, []byte{0x01, 0xC8, 0xE9, 0, 0x10, 0, 0}, "left after op 1: retired 1, want 2"},
		{"hypercall", bugExt, movEaxEcx, "executor ran hypercall 0"},
		{"fallback", bugExt, pxor, "left the block through an ext op"},
		{"dirty decline", bugDirtyDecline, addEaxEcx, "declined but changed state (executor/before): R0=0x1235/0x1234"},
		{"bad op", bugBadOp, addEaxEcx, "invalid exit"},
		{"ext reason", bugExtReason, addEaxEcx, "ext exit at an op that is not ext"},
		{"over budget", bugOverBudget, addEaxEcx, "retired 2 > budget 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := &testExec{bug: tc.bug}
			withExecutor(t, x)
			o := runOutcome(tMachine(t, EngineCheckJIT, tc.code, setup), 100)
			if !strings.Contains(o.panicked, "jit block 0x400000") || !strings.Contains(o.panicked, tc.want) {
				t.Fatalf("panic %q, want a divergence containing %q", o.panicked, tc.want)
			}
			t.Log(o.panicked)
		})
	}
	// the same programs pass with the correct executor
	for _, code := range [][]byte{addEaxEcx, movEaxEcx, store, pxor} {
		withExecutor(t, &testExec{})
		ref := runOutcome(tMachine(t, EngineInterp, code, setup), 100)
		got := runOutcome(tMachine(t, EngineCheckJIT, code, setup), 100)
		if d := diffOutcome(ref, got); d != "" {
			t.Errorf("code % x: correct executor rejected:%s", code, d)
		}
	}
}

// Blocks that touch shared-section memory are run once, unchecked, as by the
// block-engine checker: the executor's attempt is rolled back.
func TestCheckJITSharedMemory(t *testing.T) {
	sec := mem.NewSection(mem.ChunkSize)
	setup := func(c *CPU) {
		if _, err := c.Mem.MapSection(tExtra, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
			t.Fatal(err)
		}
		c.R[RBX], c.R[RAX] = tExtra, 0x1234
	}
	// mov [rbx], rax ; mov rcx, [rbx] ; inc rcx ; stop
	code := cat([]byte{0x48, 0x89, 0x03, 0x48, 0x8B, 0x0B, 0x48, 0xFF, 0xC1}, stop())
	x := &testExec{}
	withExecutor(t, x)
	ref := runOutcome(tMachine(t, EngineInterp, code, setup), 100)
	got := runOutcome(tMachine(t, EngineCheckJIT, code, setup), 100)
	if d := diffOutcome(ref, got); d != "" || ref.R[RCX] != 0x1235 {
		t.Fatalf("ref/checkjit differ:%s (ref rcx=%#x)", d, ref.R[RCX])
	}
	if x.ran == 0 {
		t.Fatal("the executor never ran")
	}
}

// Broken executors beyond the first table: vector/x87/segment state, lazy
// flags, RIP, store sets, faults, the budget, self-modifying code and the
// state an executor must not touch.
func TestCheckJITDetectsBrokenExecutors2(t *testing.T) {
	andEaxEcx := cat([]byte{0x21, 0xC8}, stop())                    // and eax, ecx ; stop
	store := cat([]byte{0x48, 0x89, 0x03}, stop())                  // mov [rbx], rax ; stop
	load := cat([]byte{0xB9, 2, 0, 0, 0, 0x48, 0x8B, 0x03}, stop()) // mov ecx, 2 ; mov rax, [rbx] ; stop
	two := cat([]byte{0xB8, 1, 0, 0, 0, 0xB9, 2, 0, 0, 0}, stop())  // mov eax, 1 ; mov ecx, 2 ; stop
	smc := cat([]byte{0x88, 0x03, 0xB9, 2, 0, 0, 0}, stop())        // mov [rbx], al ; mov ecx, 2 ; stop
	jmp := []byte{0x01, 0xC8, 0xE9, 0, 0x10, 0, 0}                  // add eax, ecx ; jmp +0x1000
	setup := func(c *CPU) { c.R[RAX], c.R[RCX], c.R[RBX] = 0x1234, 0x13, tData }
	unmapped := func(c *CPU) { setup(c); c.R[RBX] = tData + 0x10000 }
	intoCode := func(c *CPU) { setup(c); c.R[RBX] = tCode + 0x800 }
	refault := func(f func(c *CPU, b *Block, v *mem.Fault) any) func(*CPU, *Block, any) any {
		return func(c *CPU, b *Block, r any) any {
			if v, ok := r.(*mem.Fault); ok {
				return f(c, b, v)
			}
			return r
		}
	}
	for _, tc := range []struct {
		name   string
		x      *testExec
		code   []byte
		setup  func(c *CPU)
		budget int
		want   string
	}{
		{"xmm", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.X[3][5] ^= 1 }}, andEaxEcx, setup, 100, "jit/reference: XMM/MXCSR"},
		{"mxcsr", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.MXCSR ^= 0x40 }}, andEaxEcx, setup, 100, "jit/reference: XMM/MXCSR"},
		{"x87 reg", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.FPU.Regs[2] = 1.5 }}, andEaxEcx, setup, 100, "jit/reference: x87"},
		{"x87 ctl", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.FPU.Top ^= 1 }}, andEaxEcx, setup, 100, "jit/reference: x87ctl"},
		{"gs base", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.GSBase += 8 }}, andEaxEcx, setup, 100, "jit/reference: FS/GS/Stop"},
		{"rip", &testExec{mut: func(c *CPU, _ *Block, e *BlockExit) {
			if e.Reason == ExitLeft {
				c.RIP++
			}
		}}, jmp, setup, 100, "jit/reference: RIP=0x401008/0x401007"},
		{"lazy PF", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.lf.r ^= 1 }}, andEaxEcx, setup, 100, "jit/reference: RFLAGS=0x206/0x202"},
		{"pending over materialised", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) {
			c.flags()
			c.lf = lazyFlags{kind: lfLogic, sz: 4} // a stale record left pending: ZF/PF
		}}, andEaxEcx, setup, 100, "jit/reference: RFLAGS="},
		{"store address", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) {
			c.Mem.W64(tData, 0)
			c.Mem.W64(tData+8, 0x1234)
		}}, store, setup, 100, "jit/reference: mem[0x50000"},
		{"extra store, same value", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.Mem.W8(tData+0x40, c.Mem.R8(tData+0x40)) }},
			andEaxEcx, setup, 100, "jit/reference: store[0x500040] by the executor only"},
		{"missing fault", &testExec{noFault: true}, load, unmapped, 100, `panic=""/"fault addr=0x510000 write=false"`},
		{"fault IP0", &testExec{onFault: refault(func(c *CPU, b *Block, v *mem.Fault) any { c.IP0 = b.ip; return v })}, load, unmapped, 100,
			"panicked at 0x400000 (op 0x400000: opMovRI32"},
		{"fault IP0 diff", &testExec{onFault: refault(func(c *CPU, b *Block, v *mem.Fault) any { c.IP0 = b.ip; return v })}, load, unmapped, 100,
			"jit/reference: RIP=0x400000/0x400005"},
		{"fault IP0 outside", &testExec{onFault: refault(func(c *CPU, _ *Block, v *mem.Fault) any { c.IP0++; return v })}, load, unmapped, 100,
			"fault with IP0 0x400006, which is not an instruction of the block"},
		{"fault write flag", &testExec{onFault: refault(func(_ *CPU, _ *Block, v *mem.Fault) any { return &mem.Fault{Addr: v.Addr, Write: true} })},
			load, unmapped, 100, `panic="fault addr=0x510000 write=true"/"fault addr=0x510000 write=false"`},
		{"fault address", &testExec{onFault: refault(func(_ *CPU, _ *Block, v *mem.Fault) any { return &mem.Fault{Addr: v.Addr + 1} })},
			load, unmapped, 100, `panic="fault addr=0x510001 write=false"/"fault addr=0x510000 write=false"`},
		{"state before fault", &testExec{onFault: refault(func(c *CPU, _ *Block, v *mem.Fault) any { c.R[RAX] = 0; return v })}, load, unmapped, 100,
			"jit/reference: R0=0x0/0x1234"},
		{"icount", &testExec{mut: func(c *CPU, _ *Block, e *BlockExit) { c.ICount += uint64(e.Retired) }}, andEaxEcx, setup, 100, "executor changed ICount/Stop/slice mode"},
		{"stop", &testExec{mut: func(c *CPU, _ *Block, _ *BlockExit) { c.Stop = true }}, andEaxEcx, setup, 100, "executor changed ICount/Stop/slice mode"},
		{"budget ignored", &testExec{noBudget: true}, two, setup, 1, "retired 2 > budget 1"},
		{"smc", &testExec{smc: true}, smc, intoCode, 100, "instruction 1 stored into decoded code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withExecutor(t, tc.x)
			o := runOutcome(tMachine(t, EngineCheckJIT, tc.code, tc.setup), tc.budget)
			if !strings.Contains(o.panicked, "jit block 0x400000") || !strings.Contains(o.panicked, tc.want) {
				t.Fatalf("panic %q, want a divergence containing %q", o.panicked, tc.want)
			}
		})
		t.Run(tc.name+"/correct", func(t *testing.T) {
			withExecutor(t, &testExec{})
			ref := runOutcome(tMachine(t, EngineInterp, tc.code, tc.setup), tc.budget)
			got := runOutcome(tMachine(t, EngineCheckJIT, tc.code, tc.setup), tc.budget)
			if d := diffOutcome(ref, got); d != "" {
				t.Errorf("correct executor rejected:%s", d)
			}
		})
	}
}

type panicExec struct{}

func (panicExec) ExecBlock(c *CPU, b *Block, budget int) BlockExit {
	c.R[RAX] = 99
	c.Mem.W8(tData, 7)
	panic("boom")
}

// A panic of the executor that is not a guest fault propagates as it is,
// after the executor's changes are rolled back and with Hyper restored.
func TestCheckJITExecutorPanicPropagates(t *testing.T) {
	withExecutor(t, panicExec{})
	c := tMachine(t, EngineCheckJIT, cat([]byte{0x01, 0xC8}, stop()), func(c *CPU) { c.R[RAX] = 1 })
	o := runOutcome(c, 100)
	if o.panicked != "boom" || o.R[RAX] != 1 || o.data[0] != 0 {
		t.Fatalf("panic %q rax %d data %d, want the executor's panic and the state before it", o.panicked, o.R[RAX], o.data[0])
	}
	withExecutor(t, &testExec{})
	c.RIP = tCode
	if o = runOutcome(c, 100); o.panicked != "" || !o.stopped {
		t.Fatalf("after the panic: %q stopped %v, want the hypercall to run", o.panicked, o.stopped)
	}
}

// The slice ends inside a block: the executor gets the remaining budget and
// the reference finishes the slice.
func TestCheckJITBudgetInsideBlock(t *testing.T) {
	code := cat([]byte{0xB8, 1, 0, 0, 0, 0xB9, 2, 0, 0, 0, 0x01, 0xC8}, stop())
	for budget := 1; budget <= 4; budget++ {
		x := &testExec{}
		withExecutor(t, x)
		ref := runOutcome(tMachine(t, EngineInterp, code, nil), budget)
		got := runOutcome(tMachine(t, EngineCheckJIT, code, nil), budget)
		if d := diffOutcome(ref, got); d != "" || x.ran == 0 {
			t.Errorf("budget %d: ref/checkjit differ:%s (ran %d)", budget, d, x.ran)
		}
	}
}
