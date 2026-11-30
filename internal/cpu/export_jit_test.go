package cpu

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/mem"
)

// Test hooks for executor tests in package cpu_test (which may import the
// executor's package, e.g. internal/jit, without an import cycle).

// TCode is the code address of TMachine, TData its 64 KiB data region
// (TData+mem.ChunkSize is unmapped).
const (
	TCode = tCode
	TData = tData
)

// TMachine is tMachine (code at TCode, data region, Hyper 0 stops).
func TMachine(t testing.TB, eng Engine, code []byte, setup func(c *CPU)) *CPU {
	return tMachine(t, eng, code, setup)
}

// Stop is the hypercall that stops the machine; Cat concatenates code.
func Stop() []byte               { return stop() }
func Cat(parts ...[]byte) []byte { return cat(parts...) }

// CompareCheckJIT runs code with budget instructions under the reference and
// under EngineCheckJIT with x registered and returns their differences ("" if
// none; a checker divergence shows up as a panic difference).
func CompareCheckJIT(t *testing.T, x BlockExecutor, code []byte, setup func(c *CPU), budget int) string {
	t.Helper()
	withExecutor(t, x)
	ref := runOutcome(tMachine(t, EngineInterp, code, setup), budget)
	m := tMachine(t, EngineCheckJIT, code, setup)
	defer ReleaseCode(m.Mem) // the executor's arena of this address space
	got := runOutcome(m, budget)
	if d := diffOutcome(ref, got); d != "" {
		return d + " checkjit panic: " + got.panicked
	}
	return ""
}

// DecodeBlock decodes the block at c.RIP.
func DecodeBlock(c *CPU) *Block { return c.decodeBlock(c.RIP) }

// SetPendingAdd leaves a pending ADD record (sz 8) for operands a and b.
func SetPendingAdd(c *CPU, a, b uint64) {
	c.lf = lazyFlags{kind: lfAdd, sz: 8, a: a, b: b, r: a + b}
}

// SetPending leaves a valid pending record of kind (LazyNone: none, Flags
// as they are) and size sz for operands a, b, as the handlers write it:
// operands and result masked to sz; INC/DEC: a = the operand, cf = CF of
// b&1; SHIFT (shiftL): op 4..7 from b&3, count 1 + (b>>8)%31 (never 0 after masking).
func SetPending(c *CPU, kind, sz uint8, a, b uint64) {
	m := sizeMask[sz&15]
	a &= m
	switch kind {
	case lfNone:
		c.lf.kind = lfNone
	case lfAdd:
		c.lf = lazyFlags{kind: lfAdd, sz: sz, a: a, b: b & m, r: (a + b) & m}
	case lfSub:
		c.lf = lazyFlags{kind: lfSub, sz: sz, a: a, b: b & m, r: (a - b) & m}
	case lfLogic:
		c.lf = lazyFlags{kind: lfLogic, sz: sz, r: (a ^ b) & m}
	case lfInc:
		c.lf = lazyFlags{kind: lfInc, sz: sz, a: a, r: (a + 1) & m, cf: b & FlagCF}
	case lfDec:
		c.lf = lazyFlags{kind: lfDec, sz: sz, a: a, r: (a - 1) & m, cf: b & FlagCF}
	case lfShift:
		var s CPU
		s.shiftL(uint8(4+b&3), a, 1+(b>>8)%31, sz)
		c.lf = s.lf
	}
}

// SetShiftRecord leaves the SHIFT record shiftL writes for op (4..7) on a
// by count n at size sz (none when the masked count is 0).
func SetShiftRecord(c *CPU, op uint8, a, n uint64, sz uint8) {
	var s CPU
	s.shiftL(op, a, n, sz)
	c.lf = s.lf
}

// Carry is c.carry() (it materialises a pending shift record).
func Carry(c *CPU) uint64 { return c.carry() }

// LazyKind is the kind of the pending lazy-flag record.
func LazyKind(c *CPU) uint8 { return c.lf.kind }

// MaterialisedFlags is c.flags() followed by c.Flags.
func MaterialisedFlags(c *CPU) uint64 { c.flags(); return c.Flags }

// WarmLoad fills c's load table for the chunk of a (a mapped private
// address) through the Go accessor, as a handler's slow path does.
func WarmLoad(c *CPU, a uint64) { c.mc.R8(c.Mem, a) }

// WarmStore fills c's store table for the chunk of a by storing the byte
// at a back unchanged (a must not hold watched code).
func WarmStore(c *CPU, a uint64) { c.mc.W8(c.Mem, a, c.mc.R8(c.Mem, a)) }

// WarmShared enables c's shared-chunk table (as runBlocks does under
// EngineJIT) and fills it for the shared chunk of a through the Go slow path.
func WarmShared(c *CPU, a uint64) { c.mc.SetSharedFill(true); c.mc.R8(c.Mem, a) }

// SharedEntries is the number of filled entries of c's shared-chunk table.
func SharedEntries(c *CPU) int { return c.mc.SharedEntries() }

// Direct is the result of CompareDirect.
type Direct struct {
	First, Rerun BlockExit
	Resumed      bool // the first call stopped before a non-ext op and the block engine ran the rest
}

// CompareDirect calls x.ExecBlock directly (no checker: normal fast writes)
// on a TMachine whose block at TCode is decoded through the block cache
// (its code pages are watched, the cache synced), after warm (if not nil),
// and compares registers, RFLAGS, RIP, the data and code chunks with the
// reference after Retired instructions. When the call stopped before a
// non-ext op, it then runs the rest of the block (without its trailing ext
// op) with the block engine's handlers, as the engines do, and compares
// again, faults included. With rerun (no fault, block still live), it restores the
// registers and flags of the start and calls ExecBlock once more (for
// blocks whose result does not depend on their own stores) and compares
// that call with the reference too.
func CompareDirect(t testing.TB, x BlockExecutor, code []byte, setup func(c *CPU), budget int, warm func(c *CPU), rerun bool) (Direct, string) {
	t.Helper()
	var res Direct
	c := tMachine(t, EngineBlock, code, setup)
	defer ReleaseCode(c.Mem)
	b := cacheOf(c.Mem).next(c, nil, c.RIP)
	if b == nil {
		return res, "no block"
	}
	if warm != nil {
		warm(c)
	}
	r0, f0, lf0 := c.R, c.Flags, c.lf
	cmp := func(what string, e BlockExit, n int, r any) string {
		c.flags()
		got := outcomeOf(c, r)
		ref := tMachine(t, EngineInterp, code, func(c *CPU) { setup(c); c.flags() }) // the interpreter reads Flags only
		want := runOutcome(ref, n)
		got.ICount, want.ICount = 0, 0
		d := diffOutcome(want, got)
		if !bytes.Equal(c.Mem.ReadBytes(tCode, mem.ChunkSize), ref.Mem.ReadBytes(tCode, mem.ChunkSize)) {
			d += " code memory"
		}
		if d != "" {
			return fmt.Sprintf("%s exit %+v (after %d instructions) ref/jit:%s", what, e, n, d)
		}
		return ""
	}
	k := len(b.ops)
	if b.ops[k-1].ext {
		k--
	}
	// run calls ExecBlock and, when it stopped before a non-ext op, the rest
	// of the block on the handlers; it compares both steps
	// (the rerun's state before resuming already holds the first run's
	// stores, so only its end state is compared)
	run := func(what string) (BlockExit, bool, any, string) {
		e := x.ExecBlock(c, b, budget)
		if d := LazyRecordDefect(c); d != "" {
			return e, false, nil, fmt.Sprintf("%s exit %+v: pending record %+v: %s", what, e, c.lf, d)
		}
		final := e.Reason == ExitDeclined || e.Reason == ExitBudget || e.Reason == ExitLeft || b.ops[e.Op].ext
		if final || what != "rerun" {
			if d := cmp(what, e, e.Retired, nil); d != "" || final {
				return e, false, nil, d
			}
		}
		m := 0
		r := func() (r any) {
			defer func() { r = recover() }()
			m, _ = c.execOps(b.ops[e.Op:k])
			return nil
		}()
		n := e.Retired + m
		if r != nil {
			n = b.n // the reference faults at the same instruction
		}
		return e, true, r, cmp(what+" resumed", e, n, r)
	}
	var r any
	var d string
	res.First, res.Resumed, r, d = run("native")
	if d != "" || r != nil || !rerun || b.dead { // a dead block (its code was overwritten) is never run again
		return res, d
	}
	c.R, c.Flags, c.lf, c.RIP = r0, f0, lf0, b.ip
	res.Rerun, _, _, d = run("rerun")
	return res, d
}

// NextBlock fetches the block at a through c's block cache, as the engines
// do (decoding watches its code pages and syncs c's memory cache).
func NextBlock(c *CPU, a uint64) *Block { return cacheOf(c.Mem).next(c, nil, a) }

// SiblingDecode decodes the block at a through the block cache on another
// CPU of c's address space (another guest thread of the process): the
// pages are watched, but only the sibling's memory cache is synced.
func SiblingDecode(c *CPU, a uint64) {
	s := New(c.Mem)
	s.Engine = c.Engine
	cacheOf(c.Mem).next(s, nil, a)
}

// StoreCached reports whether c's store table holds the chunk of a (it
// stores the byte at a back unchanged on a hit).
func StoreCached(c *CPU, a uint64) bool { return c.mc.Put8(a, c.Mem.R8(a)) }

// CompareDirectAfter is CompareDirect (without rerun) for the block reached
// by running pre instructions with the block engine itself (c.Run(pre),
// after warm): whatever those instructions do to the chunk tables (code
// decoded, memory unmapped or decommitted by a hypercall) happens on the
// engine's real paths, with their Cache.Sync points, before the direct
// ExecBlock call. The reference runs pre + the instructions of the call (and
// of the rest of the block on the handlers, when the call stopped before a
// non-ext op).
func CompareDirectAfter(t testing.TB, x BlockExecutor, code []byte, setup func(c *CPU), pre, budget int, warm func(c *CPU)) (BlockExit, string) {
	t.Helper()
	c := tMachine(t, EngineBlock, code, setup)
	defer ReleaseCode(c.Mem)
	cacheOf(c.Mem).next(c, nil, c.RIP) // the first block decoded on the code chunk takes it out of the store table: before warm
	if warm != nil {
		warm(c)
	}
	c.Run(pre)
	b := cacheOf(c.Mem).next(c, nil, c.RIP)
	if b == nil {
		return BlockExit{}, "no block"
	}
	e := x.ExecBlock(c, b, budget)
	if d := LazyRecordDefect(c); d != "" {
		return e, fmt.Sprintf("exit %+v: pending record %+v: %s", e, c.lf, d)
	}
	n := pre + e.Retired
	var r any
	if e.Reason != ExitDeclined && e.Reason != ExitBudget && e.Reason != ExitLeft && !b.ops[e.Op].ext {
		k := len(b.ops)
		if b.ops[k-1].ext {
			k--
		}
		m := 0
		r = func() (r any) {
			defer func() { r = recover() }()
			m, _ = c.execOps(b.ops[e.Op:k])
			return nil
		}()
		if n += m; r != nil {
			n = pre + b.n // the reference faults at the same instruction
		}
	}
	c.flags()
	got := outcomeOf(c, r)
	ref := tMachine(t, EngineInterp, code, setup)
	want := runOutcome(ref, n)
	got.ICount, want.ICount = 0, 0
	d := diffOutcome(want, got)
	if !bytes.Equal(c.Mem.ReadBytes(tCode, mem.ChunkSize), ref.Mem.ReadBytes(tCode, mem.ChunkSize)) {
		d += " code memory"
	}
	if d != "" {
		d = fmt.Sprintf("exit %+v (after %d instructions) ref/jit:%s", e, n, d)
	}
	return e, d
}

// jitEngine is the executor with which both() also runs EngineJIT (nil:
// not). Package cpu_test, which can import the executor's package, sets it
// in an init function (SetJITEngine), so that every test of the block
// engine built on both() — the block fuzz corpus included — also checks the
// JIT run loop.
var jitEngine BlockExecutor

// SetJITEngine sets the executor of both()'s EngineJIT runs.
func SetJITEngine(x BlockExecutor) { jitEngine = x }

// runJITOutcome is runOutcome with jitEngine registered.
func runJITOutcome(c *CPU, n int) outcome {
	prev := blockExecutor
	RegisterBlockExecutor(jitEngine)
	defer RegisterBlockExecutor(prev)
	defer ReleaseCode(c.Mem)
	return runOutcome(c, n)
}

// CompareEngineJIT runs code under the reference and under EngineJIT with x
// registered, calling Run once per element of budgets on the same machine
// (as the scheduler's slices do; a fault ends the sequence), and compares
// the complete outcomes (registers, RFLAGS, RIP, XMM, data and code chunks,
// fault, ICount, Stop) after every slice ("" if no difference).
func CompareEngineJIT(t testing.TB, x BlockExecutor, code []byte, setup func(c *CPU), budgets []int) string {
	t.Helper()
	prev := blockExecutor
	RegisterBlockExecutor(x)
	defer RegisterBlockExecutor(prev)
	ref := tMachine(t, EngineInterp, code, setup)
	got := tMachine(t, EngineJIT, code, setup)
	defer ReleaseCode(got.Mem)
	// a setup's pending flag record: the interpreter does not read it, and
	// Run never starts with one (runBlocks materialises at exit)
	ref.flags()
	got.flags()
	for i, n := range budgets {
		a, b := runOutcome(ref, n), runOutcome(got, n)
		if d := diffOutcome(a, b); d != "" {
			return fmt.Sprintf("slice %d of %v: reference/jit differ:%s", i, budgets, d)
		}
		if a.panicked != "" {
			break
		}
	}
	return ""
}

// RaceOn reports a build with the race detector (tests scale down).
const RaceOn = raceOn

// RandBudgets returns 1 to 5 slice budgets: mostly small (they cut blocks
// anywhere), sometimes 1, sometimes large.
func RandBudgets(r *rand.Rand) []int {
	bs := make([]int, 1+r.Intn(5))
	for i := range bs {
		switch r.Intn(8) {
		case 0:
			bs[i] = 1
		case 1:
			bs[i] = 100 + r.Intn(400)
		default:
			bs[i] = 1 + r.Intn(64)
		}
	}
	return bs
}

// JITEngineFuzz runs n cases of the block fuzz generator (seeds offset by
// seed) under EngineJIT with x registered against the reference, in random
// slices (CompareEngineJIT).
func JITEngineFuzz(t *testing.T, x BlockExecutor, n int, seed int64) {
	t.Helper()
	r := rand.New(rand.NewSource(seed + *fuzzSeed))
	fails := 0
	for i := range n * *fuzzMult {
		code := fuzzCode(r)
		s := r.Int63()
		budgets := RandBudgets(r)
		if timeDependent(code) {
			continue
		}
		if d := CompareEngineJIT(t, x, code, fuzzSetup(s), budgets); d != "" {
			t.Errorf("jit engine case %d code % x: %s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
}

// LazyCondsConsistent reports whether lcond on the pending record agrees
// with cond on its materialisation for every condition code (a record whose
// fields are not exactly as cpu.Lazy* lists them, e.g. an unmasked r,
// differs); c is left unchanged.
func LazyCondsConsistent(c *CPU) bool {
	for cc := range uint8(16) {
		lf, f := c.lf, c.Flags
		l := c.lcond(cc)
		c.lf, c.Flags = lf, f
		c.flags()
		m := c.cond(cc)
		c.lf, c.Flags = lf, f
		if l != m {
			return false
		}
	}
	return true
}

// LazyRecordDefect checks the pending record against the rules of cpu.Lazy*
// (jitlayout.go): every field its kind lists exactly as the handlers write
// it (operands and result masked to sz, r recomputed from the operands, cf
// FlagCF or 0, a shift's op and non-zero masked count), and lcond and carry
// on the record equal to cond and CF of its materialisation. It returns ""
// for an exact record, else what is wrong; c is left unchanged.
func LazyRecordDefect(c *CPU) string {
	lf := c.lf
	if lf.kind == lfNone {
		return ""
	}
	if lf.kind > lfShift {
		return "unknown kind"
	}
	if lf.sz != 1 && lf.sz != 2 && lf.sz != 4 && lf.sz != 8 {
		return "size"
	}
	m := sizeMask[lf.sz]
	want := lf.r
	switch lf.kind {
	case lfAdd:
		want = (lf.a + lf.b) & m
	case lfSub:
		want = (lf.a - lf.b) & m
	case lfInc:
		want = (lf.a + 1) & m
	case lfDec:
		want = (lf.a - 1) & m
	case lfShift:
		var s CPU
		if lf.op < 4 || lf.op > 7 || lf.b == 0 || lf.b > 63 || lf.sz != 8 && lf.b > 31 {
			return "shift op or count"
		}
		want = s.shiftL(lf.op, lf.a, lf.b, lf.sz)
	}
	switch {
	case lf.kind != lfLogic && lf.a&^m != 0:
		return "a is not masked"
	case (lf.kind == lfAdd || lf.kind == lfSub) && lf.b&^m != 0:
		return "b is not masked"
	case lf.r&^m != 0:
		return "r is not masked"
	case lf.r != want:
		return fmt.Sprintf("r is not the result %#x of the operands", want)
	case (lf.kind == lfInc || lf.kind == lfDec) && lf.cf != 0 && lf.cf != FlagCF:
		return "cf is neither FlagCF nor 0"
	}
	f := c.Flags
	defer func() { c.lf, c.Flags = lf, f }()
	if !LazyCondsConsistent(c) {
		return "lcond differs from the materialised condition"
	}
	cf := c.carry()
	c.lf, c.Flags = lf, f
	c.flags()
	if cf != c.Flags&FlagCF {
		return "carry differs from the materialised CF"
	}
	return ""
}

// CachedBlocks returns the blocks in m's block cache.
func CachedBlocks(m *mem.Memory) []*Block {
	var out []*Block
	if bc, ok := m.Code.(*blockCache); ok {
		for _, b := range bc.all {
			out = append(out, b)
		}
	}
	return out
}
