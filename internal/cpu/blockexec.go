package cpu

// Seam for an alternative executor of predecoded blocks (the JIT, plan-jit.md
// J2): Run (EngineJIT, runBlocks/jitBlock in block.go) and the checker (EngineCheckJIT,
// check_jit.go) hand it a decoded block; it either declines or executes a
// prefix of the block and says where it stopped. internal/cpu never imports
// the executor's package; the executor registers itself.

import "winemu/internal/mem"

// Block is a predecoded basic block (block.go), named here so that an
// executor in another package can implement BlockExecutor.
type Block = block

// ExitReason says why a BlockExecutor returned.
type ExitReason uint8

const (
	// ExitDeclined: the block is not (or cannot be) translated. Nothing was
	// executed and no state changed; the caller runs the block engine.
	ExitDeclined ExitReason = iota

	// ExitLeft: control left the block after ops[Op] (block end, taken
	// branch, store into watched code). RIP is the next guest instruction and
	// Retired == ops[Op].cnt. A store that hit decoded code (Mem.OnCodeWrite
	// fired, Mem.CodeWritten set) must end the call with ExitLeft right
	// after the storing instruction, with Mem.CodeWritten cleared, as the
	// block engine's stored does: the block may be dead by then.
	ExitLeft

	// The remaining reasons stop *before* ops[Op] (and before the no-op
	// instructions folded into it, op.pre): ops[:Op] are retired, Retired ==
	// ops[Op-1].cnt (0 for Op == 0), and RIP == ops[Op-1].next (b.ip for
	// Op == 0). The caller resumes with ops[Op:] on the block engine (or
	// with the reference when the budget is too small for ops[Op]), so
	// ops[Op] must have had no effect at all: an op is abandoned (memory slow
	// path in a read-modify-write, push, call) before its first change to a
	// register, a flag or memory. An op with op.extra (fused cmp+jcc) is
	// never split: it is retired whole or not at all.

	ExitExt          // ops[Op] is a hypercall/fallback op (op.ext): it must never be executed by the executor
	ExitSlowPath     // ops[Op] needs the Go memory slow path (cache miss, watched/shared chunk, unmapped page)
	ExitUntranslated // ops[Op] has no native translation
	ExitBudget       // ops[Op] would exceed the budget, or a preemption request
)

func (r ExitReason) String() string {
	switch r {
	case ExitDeclined:
		return "declined"
	case ExitLeft:
		return "left"
	case ExitExt:
		return "ext"
	case ExitSlowPath:
		return "slowpath"
	case ExitUntranslated:
		return "untranslated"
	case ExitBudget:
		return "budget"
	}
	return "invalid"
}

// BlockExit is a BlockExecutor's result.
//
// Under EngineJIT an executor may chain (plan-jit.md J2d3, docs/jit.md): its
// native code continues from the block it was called with into successor
// blocks without returning. The exit then lies in another block: Block names
// it, Op and Retired place the exit inside Block (as for an unchained exit),
// and Chained counts the instructions retired before Block was entered for
// the last time; Chained + Retired is the total of the call (<= budget).
type BlockExit struct {
	Reason  ExitReason
	Op      int    // index into Block's ops: ExitLeft — the last op executed; otherwise the first op not executed
	Retired int    // guest instructions retired by Block in this call
	Block   *Block // the block the exit lies in; nil: the block passed to ExecBlock
	Chained int    // guest instructions retired by the call before its last entry into Block (0 without chaining)
}

// BlockExecutor executes decoded blocks by other means than the op handlers.
//
// ExecBlock is called with c.RIP == b.ip and budget >= 1 (instructions it may
// retire; Retired <= budget always, an early ExitBudget is allowed).
//
// Flags: RFLAGS is the pair (c.Flags, c.lf): the value c.flags() produces.
// On entry a lazy record may be pending; on return the executor leaves
// either a pending record or c.lf.kind == lfNone with c.Flags complete —
// never a stale record over materialised flags. Callers materialise with
// c.flags() before reading c.Flags.
//
// On every return other than ExitDeclined the architectural state (GPRs,
// RFLAGS, XMM, MXCSR, x87, FS/GS base, memory, RIP) is exactly that of the
// reference after Retired instructions, and the executor has performed
// exactly the reference's stores (same bytes written, also where a store does
// not change the value; no others). IP0 is then unspecified: it is read only
// by code raising a fault, which runs after the instruction's own handler or
// step has set it. The executor never changes ICount, Stop, Hyper or the
// slice mode; the caller accounts Retired.
//
// A guest fault is raised as the block engine's handlers raise it: panic
// with *mem.Fault or *Exception, IP0 = ops[i].ip of the faulting op (an op
// within the budget, never an ext op), and registers, flags and memory
// exactly as the reference leaves them at that fault (ops[:i] retired, the
// reference's partial effects of ops[i], if any). mem.SharedAccess raised
// under the checker's private journal is passed on the same way. Any other
// panic is a bug in the executor and propagates.
//
// Ops with op.ext are never executed (stop with ExitExt). Under
// EngineCheckJIT the executor must not continue into successor blocks (the
// checker compares one block per call), and every store and every access to
// shared-section memory must go through c.Mem's Go slow path, so that the
// write journal and SharedAccess see them.
//
// A chained exit (BlockExit.Block, Chained) is allowed under EngineJIT only:
// every block the call entered was live (not Dead) and the state on return is
// that of the reference after Chained + Retired instructions.
type BlockExecutor interface {
	ExecBlock(c *CPU, b *Block, budget int) BlockExit
}

// ExecSpace is a BlockExecutor's state for one address space (its code
// cache), stored in the address space's block cache with SetExecSpace.
// Package cpu calls it from the goroutine that runs the address space's
// guest code, or from another goroutine holding the process's run lock
// (docs/multiprocess.md), never while native code of the space executes.
type ExecSpace interface {
	// BlockDead is called for every block of the address space that is
	// invalidated (a store into its code, unmap, decommit): b is Dead and
	// never handed to the executor again; its native code must never be
	// entered again (also not through a link).
	BlockDead(b *Block)
	// Release is called once when the address space ends (ReleaseCode); the
	// space is forgotten afterwards.
	Release()
}

type execSlot struct {
	x BlockExecutor
	s ExecSpace
}

// ExecSpaceOf returns the space x stored for m (nil: none).
func ExecSpaceOf(m *mem.Memory, x BlockExecutor) ExecSpace {
	for _, e := range cacheOf(m).xs {
		if e.x == x {
			return e.s
		}
	}
	return nil
}

// SetExecSpace stores s as x's space for m (replacing x's previous one,
// which is not released).
func SetExecSpace(m *mem.Memory, x BlockExecutor, s ExecSpace) {
	bc := cacheOf(m)
	for i := range bc.xs {
		if bc.xs[i].x == x {
			bc.xs[i].s = s
			return
		}
	}
	bc.xs = append(bc.xs, execSlot{x, s})
}

// ReleaseCode ends the code cache of the address space m (process exit): it
// releases every executor space of m. Decoded blocks stay (they are Go data);
// an executor that runs m again creates a new space. No guest code of m may
// run concurrently (the owning goroutine calls it, or another one holding the
// process's run lock).
func ReleaseCode(m *mem.Memory) {
	bc, ok := m.Code.(*blockCache)
	if !ok {
		return
	}
	xs := bc.xs
	bc.xs = nil
	for _, e := range xs {
		e.s.Release()
	}
}

// Dead reports whether b was invalidated (its code was overwritten, unmapped
// or decommitted).
func (b *block) Dead() bool { return b.dead }

// ExecHandle returns the value an executor stored on b with SetExecHandle
// (nil: none). A block's ops never change after decoding, and a block
// invalidated by a store into its code is dead and replaced by a new *Block
// with no handle; whether a handle stays valid otherwise (e.g. across a flush
// of the executor's code cache) is the executor's business. Loads and stores
// are atomic (a test may hand one *Block to CPUs of several goroutines).
func (b *block) ExecHandle() any { return b.xh.Load() }

// SetExecHandle stores h (not nil) on b; an executor must always store the
// same concrete type.
func (b *block) SetExecHandle(h any) { b.xh.Store(h) }

// blockExecutor is the registered executor, nil when none (EngineJIT then
// behaves like EngineBlock, EngineCheckJIT like EngineCheck).
var blockExecutor BlockExecutor

// RegisterBlockExecutor installs x (nil removes it). Call it before any CPU
// runs (package init of the executor); it is not synchronised with Run.
func RegisterBlockExecutor(x BlockExecutor) { blockExecutor = x }
