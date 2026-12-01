package cpu

// Field offsets of CPU for generated code (plan-jit.md rules 3, 5, 8, 10):
// native code addresses the heap-allocated CPU through one pointer, so it
// needs the byte offsets below, the lazy-flag record encoding and the exit
// fields of JITExit. Nothing here is used by the other engines.

import (
	"unsafe"

	"winemu/internal/mem"
)

// JITExit is written by generated code before it returns to Go (and read by
// the Go side of the JIT, which turns it into a BlockExit). The block engine
// and the interpreter never read or write it.
//
// The widths are those of the emitters' exit layout (internal/jit): Reason,
// Op and Retired are stored with 32-bit stores, Aux and Budget with 64-bit
// ones; every field is naturally aligned and within the scaled-offset range
// of one load/store from the CPU pointer (TestJITExitLayout).
type JITExit struct {
	// Budget is the instruction budget left: set by Go before entering native
	// code, decremented by generated code by the instructions a block (or
	// back-edge) is about to retire; when that would make it negative, the
	// code exits with ExitBudget before retiring them.
	Budget int64

	// Aux is the auxiliary value of the exit, defined by the executor
	// (internal/jit: the host address of the exit's code, or the chained
	// entry of the block that could not start; it names the exiting block
	// also inside a chain).
	Aux uint64

	// Loads and Stores count the memory accesses generated code performed
	// on its inline fast path. Only code translated with counting enabled
	// (internal/jit, a debug switch) increments them; nothing resets them.
	Loads, Stores uint64

	// Shared counts the accesses generated code performed through the
	// shared-chunk table (acquire/release, docs/jit.md); counted like Loads.
	Shared uint64

	// IndTable is the host address of the indirect-branch lookup table of
	// the address space whose native code is entered (internal/jit,
	// indirect.go): set by Go before every entry into native code, read by
	// the probe of ret and indirect jmp/call; never written by native code.
	IndTable uint64

	// Paged holds the host addresses of the executor's probes of the
	// paged-chunk table (internal/jit, emitPagedHelper), for loads [0] and
	// stores [1] of up to 1, 2, 4, 8 and 16 bytes: set by Go before an
	// entry into native code, read by the lookups' out-of-line code; never
	// written by native code.
	Paged [2][JITPagedClasses]uint64

	// Lookup holds, in the same order, the executor's complete lookups
	// (both entries of the slot, then the paged table; internal/jit,
	// emitLookupHelper), which the out-of-line full path of a reused
	// access calls; set and used like Paged.
	Lookup [2][JITPagedClasses]uint64

	// Retired is the number of guest instructions retired since entry
	// (BlockExit.Retired); never more than the budget at entry.
	Retired uint32

	// Op is the op index of the exit (BlockExit.Op) in the block that exited.
	Op uint32

	// Reason is the ExitReason, as its numeric value.
	Reason uint32
}

// Lazy-flag record kinds (c.lf.kind; block_flags.go). Native code that leaves
// flags pending writes kind, sz and the fields listed for that kind, as
// aluL/logicL/incdecL/shiftL do. Fields not listed for a kind are never read
// (they may hold anything); the listed ones are all read, by flags(), carry()
// or lcond(), and must be exactly as stated, masked values included:
//
//	LazyNone   Flags is complete; the other fields are ignored
//	LazyAdd    a, b = operands masked to sz; r = (a+b) masked     (ADD)
//	LazySub    a, b = operands masked to sz; r = (a-b) masked     (SUB, CMP; NEG: a = 0)
//	LazyLogic  r = result masked to sz                            (AND, OR, XOR, TEST)
//	LazyInc    a = operand masked; r = (a+1) masked; cf = CF before: exactly FlagCF or 0
//	LazyDec    a = operand masked; r = (a-1) masked; cf = CF before: exactly FlagCF or 0
//	LazyShift  op = shift op (4 SHL, 5 SHR, 6 SAL, 7 SAR); a = operand masked;
//	           b = count masked to 63 for sz 8, else 31; r = result masked
//
// A shift whose masked count is 0 changes no flag: it writes no record (the
// pending one, if any, stays); a LazyShift record with b = 0 is invalid.
// "CF before" of INC/DEC is the CF of the state the instruction started from,
// which may itself be pending: of LazyAdd r < a, of LazySub a < b, of
// LazyLogic 0, of LazyInc/LazyDec its cf, of LazyNone Flags&FlagCF, and of
// LazyShift the CF its materialisation produces (carry()).
//
// sz is the operand size in bytes (1, 2, 4, 8). Bits of RFLAGS other than the
// six arithmetic flags always live in Flags; while a record is pending the
// six arithmetic bits of Flags are ignored. Materialisation (c.flags())
// replaces CF, PF, AF, ZF, SF and OF from the record, with the reference's
// helpers, and sets kind to LazyNone.
const (
	LazyNone  = lfNone
	LazyAdd   = lfAdd
	LazySub   = lfSub
	LazyLogic = lfLogic
	LazyInc   = lfInc
	LazyDec   = lfDec
	LazyShift = lfShift
)

// Constants of the inline memory path (mem.CacheTables documents the
// lookup; see also mem.ChunkBits, mem.ChunkSize).
const (
	JITChunkMask = mem.ChunkSize - 1 // offset of an address inside its chunk
	JITCacheBits = mem.CacheBits     // slot = low JITCacheBits bits of the chunk number (mem.CacheIndex)

	// JITPagedClasses is the number of access widths the paged-table
	// probes of JITExit.Paged come in: class c serves up to 1<<c bytes.
	JITPagedClasses = 5
)

// CPULayout gives byte offsets from the start of a CPU.
type CPULayout struct {
	R      uintptr // [16]uint64, indexed by RAX..R15
	RIP    uintptr // uint64
	Flags  uintptr // uint64 (RFLAGS when LFKind holds LazyNone, see Lazy*)
	X      uintptr // [16]Vec, 16 bytes each, little-endian lanes
	MXCSR  uintptr // uint32
	FSBase uintptr // uint64
	GSBase uintptr // uint64
	IP0    uintptr // uint64

	// lazy-flag record (see Lazy*)
	LFKind, LFSz, LFOp  uintptr // uint8 each
	LFA, LFB, LFR, LFCF uintptr // uint64 each

	// the CPU's mem.Cache tables: slot i of the load table is at
	// LoadTable + i*CacheWays*CacheEntrySize (entry i of the shared table at
	// SharedTable + i*CacheEntrySize); CacheEntries slots per table
	LoadTable, StoreTable                uintptr
	SharedTable                          uintptr // shared-section chunks (mem.CacheLayout.Shared), native code only
	CacheEntrySize, CacheTag, CacheChunk uintptr // see mem.CacheLayout
	CacheEntries                         int

	// JITExit fields
	ExitBudget, ExitAux             uintptr // int64, uint64
	ExitLoads, ExitStores           uintptr // uint64 each (fast-path access counters)
	ExitShared                      uintptr // uint64 (shared-table access counter)
	ExitIndTable                    uintptr // uint64 (indirect-branch lookup table)
	ExitPaged, ExitLookup           uintptr // [2][JITPagedClasses]uint64 each (paged-table probes, complete lookups)
	ExitRetired, ExitOp, ExitReason uintptr // uint32 each

	Size uintptr // unsafe.Sizeof(CPU{})

	// CacheWays is the number of contiguous entries per slot of the load
	// and store tables (mem.CacheWays): slot i of LoadTable is at
	// LoadTable + i*CacheWays*CacheEntrySize. The shared table has one
	// entry per slot.
	CacheWays int

	// the paged-chunk table (mem.CacheLayout.Paged: slots as LoadTable, an
	// entry points at a page record) and the offsets in a page record of
	// the chunk pointer and the uint16 page words for loads and stores
	PagedTable                        uintptr
	PagedChunk, PagedLoad, PagedStore uintptr
}

// JITLayout is the layout of CPU.
var JITLayout = jitLayout()

func jitLayout() CPULayout {
	var c CPU
	lf := unsafe.Offsetof(c.lf)
	mc := unsafe.Offsetof(c.mc)
	ex := unsafe.Offsetof(c.JIT)
	t := mem.CacheTables
	return CPULayout{
		R: unsafe.Offsetof(c.R), RIP: unsafe.Offsetof(c.RIP), Flags: unsafe.Offsetof(c.Flags),
		X: unsafe.Offsetof(c.X), MXCSR: unsafe.Offsetof(c.MXCSR),
		FSBase: unsafe.Offsetof(c.FSBase), GSBase: unsafe.Offsetof(c.GSBase), IP0: unsafe.Offsetof(c.IP0),

		LFKind: lf + unsafe.Offsetof(c.lf.kind), LFSz: lf + unsafe.Offsetof(c.lf.sz), LFOp: lf + unsafe.Offsetof(c.lf.op),
		LFA: lf + unsafe.Offsetof(c.lf.a), LFB: lf + unsafe.Offsetof(c.lf.b),
		LFR: lf + unsafe.Offsetof(c.lf.r), LFCF: lf + unsafe.Offsetof(c.lf.cf),

		LoadTable: mc + t.Load, StoreTable: mc + t.Store, SharedTable: mc + t.Shared,
		CacheEntrySize: t.EntrySize, CacheTag: t.Tag, CacheChunk: t.Chunk, CacheEntries: mem.CacheEntries,

		ExitBudget: ex + unsafe.Offsetof(c.JIT.Budget), ExitAux: ex + unsafe.Offsetof(c.JIT.Aux),
		ExitLoads: ex + unsafe.Offsetof(c.JIT.Loads), ExitStores: ex + unsafe.Offsetof(c.JIT.Stores), ExitIndTable: ex + unsafe.Offsetof(c.JIT.IndTable),
		ExitShared:  ex + unsafe.Offsetof(c.JIT.Shared),
		ExitPaged:   ex + unsafe.Offsetof(c.JIT.Paged),
		ExitLookup:  ex + unsafe.Offsetof(c.JIT.Lookup),
		ExitRetired: ex + unsafe.Offsetof(c.JIT.Retired), ExitOp: ex + unsafe.Offsetof(c.JIT.Op),
		ExitReason: ex + unsafe.Offsetof(c.JIT.Reason),

		Size: unsafe.Sizeof(c),

		CacheWays: mem.CacheWays,

		PagedTable: mc + t.Paged, PagedChunk: t.PagedChunk, PagedLoad: t.PagedLoad, PagedStore: t.PagedStore,
	}
}
