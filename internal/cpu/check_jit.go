package cpu

// Differential checker, third participant (WINEMU_ENGINE=checkjit): the
// registered BlockExecutor runs the block on a snapshot with the write
// journal on; state and memory are rolled back; the reference runs the same
// number of instructions; registers, flags, stores, fault and the retired
// count must agree. Where the executor stopped early, the rest of the block
// goes through the existing block-engine checker (check.go).

import (
	"fmt"

	"winemu/internal/mem"
)

// extExecuted is raised by the checker's Hyper stand-in: the executor ran a
// hypercall op, which it must leave to the caller.
type extExecuted struct{ idx uint32 }

// cntBefore is the number of the block's instructions before ops[i] (and
// before the no-ops folded into it).
func (b *block) cntBefore(i int) int {
	o := &b.ops[i]
	return int(o.cnt) - 1 - int(o.extra) - int(o.pre)
}

// writtenDiff reports bytes stored by only one of the two runs (the final
// values are compared by memDiff): the executor performs exactly the
// reference's stores, also those that do not change a value.
func writtenDiff(j1, j2 []mem.JournalEntry) string {
	set := func(j []mem.JournalEntry) map[uint64]bool {
		m := map[uint64]bool{}
		for _, e := range j {
			for i := range e.Old {
				m[e.Addr+uint64(i)] = true
			}
		}
		return m
	}
	w1, w2 := set(j1), set(j2)
	for a := range w1 {
		if !w2[a] {
			return fmt.Sprintf(" store[%#x] by the executor only", a)
		}
	}
	for a := range w2 {
		if !w1[a] {
			return fmt.Sprintf(" store[%#x] by the reference only", a)
		}
	}
	return ""
}

// checkBlockJIT checks one ExecBlock call on b with a budget of lim
// instructions (the slice may end inside b: the executor must then stop at
// the budget). ok is false when the executor declined or touched shared
// memory: nothing was kept and the caller checks the block as before.
func (c *CPU) checkBlockJIT(x BlockExecutor, b *block, lim int) (int, bool) {
	ops := b.ops
	k := len(ops)
	if ops[k-1].ext {
		k--
	}
	if k == 0 { // only a hypercall/fallback op: the executor has nothing to do
		return 0, false
	}
	budget := min(int(ops[k-1].cnt), lim)
	s0 := c.snapshot()
	hyper := c.Hyper
	c.Hyper = func(_ *CPU, idx uint32) { panic(extExecuted{idx}) }
	var res BlockExit
	var hit []uint64 // code pages the executor stored into (they are unwatched by that)
	onWrite := c.Mem.OnCodeWrite
	c.Mem.OnCodeWrite = func(page uint64) {
		hit = append(hit, page)
		if onWrite != nil {
			onWrite(page)
		}
	}
	c.Mem.BeginJournalPrivate()
	s1 := c.runCaught(func() { res = x.ExecBlock(c, b, budget) })
	j1, _ := c.Mem.EndJournal()
	c.Hyper, c.Mem.OnCodeWrite = hyper, onWrite
	fail := func(format string, args ...any) {
		where := fmt.Sprintf("panicked at %#x", s1.RIP)
		o := &ops[0]
		for i := range ops {
			if ops[i].ip == s1.RIP {
				o = &ops[i]
				break
			}
		}
		if s1.panicked == nil {
			o = &ops[min(max(res.Op, 0), len(ops)-1)]
			where = fmt.Sprintf("exit %v at op %d/%d retired %d", res.Reason, res.Op, len(ops), res.Retired)
		}
		panic(&Divergence{Msg: fmt.Sprintf("jit block %#x, %s (op %#x: %s, bytes % x): ",
			b.ip, where, o.ip, describe(o), c.codeBytes(o.ip)) + fmt.Sprintf(format, args...)})
	}
	switch p := s1.panicked.(type) {
	case mem.SharedAccess: // shared memory: the block engine path runs it unchecked
		c.Mem.Undo(j1)
		c.restore(s0)
		return 0, false
	case extExecuted:
		c.Mem.Undo(j1)
		c.restore(s0)
		fail("executor ran hypercall %d (ext ops are never executed by the executor)", p.idx)
	case nil, *mem.Fault, *Exception:
	default: // not a guest fault (a bug in the executor's Go code): propagate
		c.Mem.Undo(j1)
		c.restore(s0)
		panic(p)
	}
	if s1.ICount != s0.ICount || s1.sharedSlice != s0.sharedSlice || s1.Stop != s0.Stop {
		fail("executor changed ICount/Stop/slice mode (ICount %d/%d Stop %v/%v)", s1.ICount, s0.ICount, s1.Stop, s0.Stop)
	}
	n := 0
	if s1.panicked != nil { // a fault: IP0 names an instruction the executor may run
		i := 0
		for i < len(ops) && ops[i].ip != s1.RIP {
			i++
		}
		switch {
		case i == len(ops):
			fail("fault with IP0 %#x, which is not an instruction of the block", s1.RIP)
		case ops[i].ext:
			fail("fault in an ext op (ext ops are never executed by the executor)")
		case int(ops[i].cnt) > budget:
			fail("fault in instruction %d > budget %d", ops[i].cnt, budget)
		}
		n = budget // the reference runs until it faults, at most to the end of the block
	} else {
		switch {
		case res.Reason == ExitDeclined:
			if d := s1.diff(&s0); d != "" || len(j1) > 0 {
				c.Mem.Undo(j1)
				c.restore(s0)
				fail("declined but changed state (executor/before):%s stores=%d", d, len(j1))
			}
			return 0, false
		case res.Block != nil && res.Block != b || res.Chained != 0:
			fail("chained exit (block %p, %d instructions before it) under checkjit", res.Block, res.Chained)
		case res.Reason > ExitBudget || res.Op < 0 || res.Op >= len(ops):
			fail("invalid exit")
		case res.Reason == ExitLeft && ops[res.Op].ext:
			fail("left the block through an ext op (ext ops are never executed by the executor)")
		case res.Retired > budget:
			fail("retired %d > budget %d", res.Retired, budget)
		case res.Reason == ExitLeft && res.Retired != int(ops[res.Op].cnt):
			fail("left after op %d: retired %d, want %d", res.Op, res.Retired, ops[res.Op].cnt)
		case res.Reason == ExitExt && !ops[res.Op].ext:
			fail("ext exit at an op that is not ext")
		case res.Reason != ExitLeft && res.Retired != b.cntBefore(res.Op):
			fail("stopped before op %d: retired %d, want %d", res.Op, res.Retired, b.cntBefore(res.Op))
		}
		n = res.Retired
	}
	eng := journalBytes(c.Mem, j1)
	c.Mem.Undo(j1)
	c.restore(s0)
	if len(hit) > 0 { // watch them again, so that the reference's store is seen too
		for _, page := range hit {
			c.Mem.WatchCode(page)
		}
		c.mc.Sync(c.Mem)
	}
	c.Mem.BeginJournalPrivate()
	smc := 0 // the instruction (1-based) whose store hit decoded code, 0: none
	s2 := c.runCaught(func() {
		cw := c.Mem.CodeWritten
		c.Mem.CodeWritten = false
		defer func() { c.Mem.CodeWritten = c.Mem.CodeWritten || cw }()
		for i := range n {
			c.refStep()
			if c.Mem.CodeWritten && smc == 0 {
				smc = i + 1
				if s1.panicked != nil {
					return // the block would have been left here (stored)
				}
			}
		}
	})
	j2, _ := c.Mem.EndJournal()
	if d := s1.diff(&s2) + memDiff(c.Mem, j1, j2, eng) + writtenDiff(j1, j2); d != "" {
		fail("jit/reference:%s", d)
	}
	if smc != 0 && s1.panicked == nil && (smc != n || res.Reason != ExitLeft) {
		fail("instruction %d stored into decoded code: the block must be left after it (ExitLeft)", smc)
	}
	if s2.panicked != nil {
		panic(s2.panicked)
	}
	if res.Reason == ExitLeft {
		return n, true
	}
	// stopped before ops[res.Op]: check the rest as the block engine would run it
	if b.n > lim { // the slice ends inside the block: the reference finishes it
		return n + c.refSteps(lim-n), true
	}
	if res.Op < k {
		m, left := c.checkOps(b, ops[res.Op:k], false)
		if n += m; left {
			return n, true
		}
	}
	if k < len(ops) {
		m, _ := c.execOps(ops[k:])
		n += m
	}
	return n, true
}
