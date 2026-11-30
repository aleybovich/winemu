package cpu_test

// Hardening of the JIT's failure paths (plan-jit.md H1, review findings 1.2
// to 1.4): a translator-internal error and a missing arena degrade to the
// block engine instead of ending the session or passing unnoticed, and a
// dropped translation is not kept by its dead block.

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// hardenBudgets cut the ring program in the middle of blocks and run it to
// its stop.
var hardenBudgets = []int{7, 100, 3, 1 << 20}

// A translator-internal error (injected after the code is in its slot, the
// latest and leakiest place): the block is declined for good and runs on the
// block engine with the reference's results, the slot goes back to the arena,
// the error is counted per block and reported once.
func TestJITTranslateErrorDeclines(t *testing.T) {
	x := newExec(t, 16<<20)
	var warnings bytes.Buffer
	defer jit.CaptureWarnings(&warnings)()
	x.SetBroken(jit.BrokenTranslate)
	code := ringOfPages(6, 8)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 30 }
	if d := cpu.CompareEngineJIT(t, x, code, setup, hardenBudgets); d != "" {
		t.Fatalf("failing translator: %s", d)
	}
	st := x.Stats()
	if st.TranslateErrors == 0 || st.Translated != 0 || st.Native != 0 || st.TemplatesStored != 0 {
		t.Fatalf("failing translator: %+v", st)
	}
	// a machine of our own, to look at its space afterwards
	withExecutor(t, x)
	c := cpu.TMachine(t, cpu.EngineJIT, code, setup)
	defer cpu.ReleaseCode(c.Mem)
	c.Run(1 << 20)
	if !c.Stop {
		t.Fatal("the program did not run to its stop")
	}
	blocks := len(cpu.CachedBlocks(c.Mem))
	// 30 rounds of the ring: a block retried at every execution would count
	// about 180 errors
	if n := x.Stats().TranslateErrors - st.TranslateErrors; n == 0 || n > uint64(blocks) {
		t.Fatalf("%d translator errors for %d blocks: a failed block is tried again", n, blocks)
	}
	info, ok := x.SpaceInfo(c.Mem)
	if !ok || info.Arena == nil {
		t.Fatalf("no space or arena: %+v %v", info, ok)
	}
	if as := info.Arena.Stats(); as.Live != 0 || as.LiveSlots != 0 || info.Translations != 0 || info.Links != 0 {
		t.Fatalf("failed translations left their slots: arena %+v, space %+v", as, info)
	}
	if s := warnings.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "translator error") {
		t.Fatalf("want one warning line for %d errors, got %q", x.Stats().TranslateErrors, s)
	}
	// the executor is not harmed: with the fault gone new blocks translate
	// (the failed ones of c stay declined) and run natively, exactly
	x.SetBroken(jit.BrokenNone)
	before := x.Stats()
	if d := cpu.CompareEngineJIT(t, x, code, setup, hardenBudgets); d != "" {
		t.Fatalf("after the fault: %s", d)
	}
	if after := x.Stats(); after.Translated == before.Translated || after.Native == before.Native || after.TranslateErrors != before.TranslateErrors {
		t.Fatalf("after the fault: no native execution: %+v", after)
	}
	c2 := cpu.TMachine(t, cpu.EngineJIT, code, setup)
	defer cpu.ReleaseCode(c2.Mem)
	c2.Run(1 << 20)
	if c2.R != c.R || c2.RIP != c.RIP || c2.ICount != c.ICount {
		t.Fatalf("native run and fallback run differ: %v / %v", c2, c)
	}
	if strings.Count(warnings.String(), "\n") != 1 {
		t.Fatalf("more warnings: %q", warnings.String())
	}
}

// Without an arena (NewArena failed) a process runs on the block engine,
// exactly; that is counted per address space and reported once.
func TestJITArenaFailureFallsBack(t *testing.T) {
	x := newExec(t, 16<<20)
	var warnings bytes.Buffer
	defer jit.CaptureWarnings(&warnings)()
	calls := 0
	x.SetArenaSource(func(int) (*jit.Arena, error) { calls++; return nil, errors.New("mmap: out of memory (test)") })
	code := ringOfPages(6, 8)
	setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 30 }
	for i := 1; i <= 3; i++ { // three address spaces
		if d := cpu.CompareEngineJIT(t, x, code, setup, hardenBudgets); d != "" {
			t.Fatalf("no arena: %s", d)
		}
		if st := x.Stats(); st.ArenaFailures != uint64(i) || calls != i || st.Translated != 0 || st.Native != 0 || st.TranslateErrors != 0 {
			t.Fatalf("space %d: %d arena requests, %+v", i, calls, st)
		}
	}
	if s := warnings.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "no code arena") || !strings.Contains(s, "out of memory (test)") {
		t.Fatalf("want one warning line, got %q", s)
	}
	// with arenas again the next process runs natively
	x.SetArenaSource(jit.NewArena)
	if d := cpu.CompareEngineJIT(t, x, code, setup, hardenBudgets); d != "" {
		t.Fatal(d)
	}
	if st := x.Stats(); st.Native == 0 || st.ArenaFailures != 3 {
		t.Fatalf("with arenas: %+v", st)
	}
}

// A code write drops the translations of the page's blocks (BlockDead); the
// dead blocks must not keep them as their handles (finding 1.4): whoever
// still holds such a block would keep the translation, its exit records and
// links, alive. They carry the executor's shared marker instead, as blocks
// do after a flush.
func TestJITDropForgetsHandle(t *testing.T) {
	x := newExec(t, 1<<20)
	withExecutor(t, x)
	var code []byte
	for i := range 3 { // three blocks at +0, +0x100, +0x200, on one page
		code = append(code, make([]byte, i*0x100-len(code))...)
		code = append(code, cpu.Cat(hexBytes("48 83 c0 01"), cpu.Stop())...)
	}
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
	defer cpu.ReleaseCode(c.Mem)
	var blocks [3]*cpu.Block
	var old [3]any
	for i := range blocks {
		b := cpu.NextBlock(c, cpu.TCode+uint64(i)*0x100)
		c.RIP = b.IP()
		if e := x.ExecBlock(c, b, 100); e.Reason == cpu.ExitDeclined {
			t.Fatalf("block %d declined", i)
		}
		blocks[i], old[i] = b, b.ExecHandle()
		if old[i] == nil || i > 0 && old[i] == old[i-1] {
			t.Fatalf("block %d: handle %v is not its own translation", i, old[i])
		}
	}
	// a flushed block's handle: the marker to compare with
	x.SetCountMem(false)
	fresh := cpu.NextBlock(c, cpu.TCode+0x200)
	c.RIP = fresh.IP()
	x.ExecBlock(c, blocks[0], 100) // flushes, then translates block 0 again
	gone := blocks[1].ExecHandle()
	if gone == old[1] || gone != blocks[2].ExecHandle() {
		t.Fatalf("flush: handles %v %v, before %v", gone, blocks[2].ExecHandle(), old[1])
	}
	live := blocks[0].ExecHandle()
	if live == old[0] || live == gone {
		t.Fatalf("block 0 after the flush: handle %v (old %v, marker %v)", live, old[0], gone)
	}
	c.Mem.Write(cpu.TCode, code[:4]) // kills the page's blocks: block 0's translation is dropped
	if info, ok := x.SpaceInfo(c.Mem); !ok || info.Translations != 0 || info.Arena.Stats().LiveSlots != 0 {
		t.Fatalf("after the code write: %+v %v", info, ok)
	}
	if !blocks[0].Dead() {
		t.Fatal("block 0 is not dead")
	}
	if h := blocks[0].ExecHandle(); h != gone {
		t.Fatalf("the dead block keeps a handle that is not the marker: %v (its dropped translation: %v)", h, h == live)
	}
	if e := x.ExecBlock(c, blocks[0], 100); e.Reason != cpu.ExitDeclined {
		t.Fatalf("dead block executed: %+v", e)
	}
}
