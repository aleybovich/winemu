package jit

// cpu.BlockExecutor backed by the translator (translate.go), plan-jit.md J2b,
// with per-address-space code caches and block chaining (J2d3, space.go,
// docs/jit.md).
//
// The Executor holds what is common to all address spaces: the layout, the
// translation settings (SetBroken, SetCountMem: they bump gen, and a space
// built under another gen flushes itself before its next block) and the
// statistics. Each address space has its own space (cpu.ExecSpace) with its
// own arena.
//
// Per-block handle: the decision for a block (its translation, or x.decline)
// is also stored on the block itself (cpu.Block.SetExecHandle), so that a
// block seen before costs one atomic load and a few compares instead of a
// map lookup. A translation handle is valid for its executor, its space and
// the space's epoch only; one of another executor, space or epoch is ignored
// and replaced.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
	"winemu/internal/mem"
)

// DefaultArenaSize is the arena size per address space of the executor
// installed by Enable. The MAP_JIT mapping costs only address space until
// code is written (macOS commits its pages on first touch), so it is sized
// for the largest process: one PostgreSQL initdb run peaks at 52 MiB in one
// space (with 16 MiB that space flushed 12 times). It stays well below the
// ±128 MiB of a linked stub's B, which must reach any chained entry of the
// same arena (Arena.Link; TestDefaultArenaBranchRange). When it is full the
// space is flushed and retranslates lazily (space.lookup).
const DefaultArenaSize = 96 << 20

// MaxCallBudget caps the budget of one native Call. A linked chain returns to
// Go only through an exit, so the budget is the only bound on the time spent
// in native code without a Go preemption point (plan-jit.md §3.1: well under
// 10 ms, for the GC's stop-the-world and the scheduler): at about 1 ns per
// guest instruction this is about 0.25 ms. A larger slice continues in Go
// (the block that could not start runs on the block engine, the next block
// is a new Call).
const MaxCallBudget = 250_000

// Executor implements cpu.BlockExecutor with native code.
type Executor struct {
	mu        sync.Mutex // guards broken and count (and their gen), and newArena
	arenaSize int
	layout    ExitLayout
	lay       cpu.CPULayout
	broken    Broken
	count     bool // translate with fast-path access counters (SetCountMem)

	// paged and lookup hold the addresses of the paged-table probes and of
	// the complete lookups (emitPagedHelper, emitLookupHelper) in an arena
	// of the executor's own: what cpu.JITExit.Paged and Lookup are set to
	paged, lookup [2][cpu.JITPagedClasses]uint64

	gen     atomic.Uint64 // generation of the settings: bumped (under mu) by SetBroken and SetCountMem
	decline *translation  // the handle of a declined block (entry 0; valid in every space and generation)
	gone    *translation  // the handle of a block whose translation was flushed (valid nowhere: space.forget)

	translated, native, nativeInstrs, budgetExits atomic.Uint64
	exits                                         [cpu.ExitBudget + 1]atomic.Uint64 // native exits per reason
	slowEmpty, fastLoads, fastStores, fastShared  atomic.Uint64
	sideExits                                     atomic.Uint64
	untranslatedKind                              [256]atomic.Uint64 // ExitUntranslated by the kind of the op
	links, unlinks, flushes, released             atomic.Uint64
	chainedCalls, chainedInstrs                   atomic.Uint64
	indExits, indFills, indClears                 atomic.Uint64
	codeBytes, pinBytes                           atomic.Uint64
	retranslated, flushSpaces, maxSpaceFlushes    atomic.Uint64
	maxHighWater                                  atomic.Uint64

	reuse                            atomic.Pointer[tplStore] // the template store (template.go); nil: reuse is off
	tplStored, tplHits, tplEvictions atomic.Uint64
	tplVerified, tplUnverified       atomic.Uint64

	translateErrors, arenaFailures atomic.Uint64
	newArena                       func(size int) (*Arena, error) // NewArena (SetArenaSource; guarded by mu)
}

// warn is the state of the one-line warnings of translateFailed and
// arenaFailed: where they go, and whether each has appeared already (once per
// process, whatever the number of blocks, spaces and executors).
var warn = struct {
	mu               sync.Mutex
	out              io.Writer
	translate, arena bool
	cache            bool // the persistent templates (tplfile.go)
}{out: os.Stderr}

// warnOnce prints the line to warn.out unless *done, and sets it.
func warnOnce(done *bool, format string, args ...any) {
	warn.mu.Lock()
	defer warn.mu.Unlock()
	if *done {
		return
	}
	*done = true
	fmt.Fprintf(warn.out, format, args...) // a diagnostic: nothing to do when stderr fails
}

// CaptureWarnings sends the once-per-process warnings to w and makes each
// due again; restore undoes both (tests).
func CaptureWarnings(w io.Writer) (restore func()) {
	warn.mu.Lock()
	defer warn.mu.Unlock()
	out, tr, ar, ca := warn.out, warn.translate, warn.arena, warn.cache
	warn.out, warn.translate, warn.arena, warn.cache = w, false, false, false
	return func() {
		warn.mu.Lock()
		defer warn.mu.Unlock()
		warn.out, warn.translate, warn.arena, warn.cache = out, tr, ar, ca
	}
}

// SetArenaSource replaces NewArena as the source of the arenas of x's
// spaces created from now on (tests of the path without an arena).
func (x *Executor) SetArenaSource(f func(size int) (*Arena, error)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.newArena = f
}

// translateFailed records that the translator failed on b with an error that
// is not a property of the arena's room (ErrArenaFull) or of a branch's reach
// (a64.ErrRange): a translator bug. The caller declines the block for good,
// so it runs on the Go block engine exactly as an untranslatable one does;
// the session goes on. Counted (Stats.TranslateErrors) and reported once.
func (x *Executor) translateFailed(b *cpu.Block, err error) {
	x.translateErrors.Add(1)
	warnOnce(&warn.translate, "winemu: jit: translator error at block %#x: %v; such blocks run on the block engine (reported once; count: translateErrors in WINEMU_JITSTATS; WINEMU_ENGINE=block turns the JIT off)\n", b.IP(), err)
}

// arenaFailed records that a space got no arena (err from NewArena): that
// address space runs on the Go block engine. Counted (Stats.ArenaFailures)
// and reported once.
func (x *Executor) arenaFailed(err error) {
	x.arenaFailures.Add(1)
	warnOnce(&warn.arena, "winemu: jit: no code arena for a guest process: %v; it runs on the block engine (reported once; count: arenaFailures in WINEMU_JITSTATS)\n", err)
}

// storeMax raises v's value to n when n is larger.
func storeMax(v *atomic.Uint64, n uint64) {
	for m := v.Load(); n > m && !v.CompareAndSwap(m, n); m = v.Load() {
	}
}

// Stats are counters of an Executor.
type Stats struct {
	Translated   uint64 // translations entered into a space: blocks translated, and those installed from a template (TemplateHits)
	Native       uint64 // ExecBlock calls that ran native code (not budget exits at the entered block's head)
	NativeInstrs uint64 // guest instructions retired natively (chains included)
	BudgetExits  uint64 // ExecBlock calls that stopped at the entered block's head for the budget

	// native exits by reason (their sum is Native)
	Left, Ext, Untranslated, SlowPath uint64
	Budget                            uint64 // a chain stopped at a later block's head for the budget
	SlowPathEmpty                     uint64 // slow-path exits at the exiting block's first op
	SideExits                         uint64 // Left exits through a taken jcc (the rest of Left: block ends)

	// accesses on the inline fast path; counted only by code translated
	// after SetCountMem(true) (WINEMU_JITCOUNT=1 for the executor of Enable)
	FastLoads, FastStores uint64
	FastShared            uint64 // of those, through the shared-chunk table (acquire/release); counted separately

	// shared-chunk table entries written by Go (mem.SharedFills: all CPUs
	// of this host process)
	SharedFills uint64

	// chaining (space.go)
	Links         uint64 // stubs patched to branch to another translation
	Unlinks       uint64 // linked stubs patched back because their target died
	Flushes       uint64 // spaces flushed (arena full, settings changed)
	Released      uint64 // spaces released (cpu.ReleaseCode: process exit)
	ChainedCalls  uint64 // native calls that went through at least one link
	ChainedInstrs uint64 // instructions retired by those calls before the exiting block's last entry

	// indirect-branch lookup (indirect.go); hits stay in native code and
	// are not counted
	IndExits  uint64 // exits to Go through the final stub of a ret / indirect jmp / call block (probe misses)
	IndFills  uint64 // lookup entries written
	IndClears uint64 // lookup entries cleared (translation dropped, flush)

	// arena use: bytes of all translations made, and of those the bytes of
	// the pinned-register loads (Call entry) and write-backs (every exit)
	CodeBytes, PinBytes uint64

	// code thrown away by flushes (space.go): Retranslated counts the
	// translations of a block IP that a flush of the same space dropped
	// (at most once per IP and flush: the IP's entry goes with the
	// re-translation; a block that was only invalidated, BlockDead, is not
	// counted); FlushSpaces the spaces flushed at least once and
	// MaxSpaceFlushes the most flushes of one space; MaxArenaHighWater the
	// largest Arena.Stats().HighWater of a space at its release
	Retranslated, FlushSpaces, MaxSpaceFlushes, MaxArenaHighWater uint64

	// reuse of translations across spaces (template.go): templates stored
	// (ever), translations installed from one instead of translating (part
	// of Translated), accounted bytes of the templates stored now, and
	// templates evicted for the cap
	TemplatesStored, TemplateHits, TemplateBytes, TemplateEvictions uint64

	// degraded operation, each reported once per process on stderr:
	// TranslateErrors counts the blocks declined for good because the
	// translator failed on them with an internal error (they run on the block
	// engine), ArenaFailures the address spaces that got no arena (they run
	// on the block engine entirely)
	TranslateErrors, ArenaFailures uint64

	// the persistent templates (tplfile.go; all 0 without WINEMU_JITCACHE):
	// templates handed out from the mapped file (they are part of
	// TemplateHits), lookups it did not answer, the records and the size of
	// the file mapped at the start, files written, and integrity failures
	// (each turned the file off for the rest of the run)
	DiskHits, DiskMisses, DiskRecords, DiskBytes, DiskWrites, DiskFailures uint64

	DiskAged uint64 // records the last write left out because recent runs did not hit them
}

// NewExecutor creates an executor whose address spaces get arenas of
// arenaSize bytes each.
func NewExecutor(arenaSize int) (*Executor, error) {
	lay := cpu.JITLayout
	l := ExitLayout{Reason: int32(lay.ExitReason), Op: int32(lay.ExitOp), Retired: int32(lay.ExitRetired),
		Aux: int32(lay.ExitAux), Budget: int32(lay.ExitBudget), Pins: guestPins(&lay)}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	// the inline memory path addresses table entries and counters with
	// scaled 12-bit offsets and entries by index << log2(entry size)
	for _, o := range []uintptr{lay.LoadTable + lay.CacheTag, lay.LoadTable + lay.CacheChunk,
		lay.StoreTable + lay.CacheTag, lay.StoreTable + lay.CacheChunk, lay.SharedTable + lay.CacheTag, lay.SharedTable + lay.CacheChunk,
		lay.PagedTable + lay.CacheTag, lay.PagedTable + lay.CacheChunk, lay.PagedChunk,
		lay.ExitLoads, lay.ExitStores, lay.ExitShared, lay.ExitIndTable,
		lay.ExitPaged, lay.ExitPaged + 8*(2*cpu.JITPagedClasses-1),
		lay.ExitLookup, lay.ExitLookup + 8*(2*cpu.JITPagedClasses-1)} {
		if o%8 != 0 || o/8 >= 4096 {
			return nil, fmt.Errorf("jit: CPU offset %d not reachable by a scaled 64-bit load", o)
		}
	}
	if es := lay.CacheEntrySize; es == 0 || es&(es-1) != 0 || es > 1<<4 {
		return nil, fmt.Errorf("jit: cache entry size %d", es)
	}
	if lay.PagedLoad%2 != 0 || lay.PagedStore%2 != 0 || lay.PagedLoad > 4096 || lay.PagedStore > 4096 {
		return nil, fmt.Errorf("jit: page word offsets %d, %d", lay.PagedLoad, lay.PagedStore)
	}
	if arenaSize <= 0 || arenaSize > MaxArenaSize {
		return nil, fmt.Errorf("jit: arena size %d out of range (0, %d]", arenaSize, MaxArenaSize)
	}
	if !Available {
		return nil, ErrUnavailable
	}
	x := &Executor{arenaSize: arenaSize, layout: l, lay: lay, newArena: NewArena}
	if err := x.makePaged(); err != nil {
		return nil, err
	}
	x.decline = new(translation)
	x.gone = &translation{entry: ^uintptr(0)}
	x.SetReuse(reuseEnv())
	return x, nil
}

// makePaged assembles the executor's lookup helpers, one per table and
// access width class, into a small arena that lives as long as the
// executor: the paged-table probes and the complete lookups. The code holds
// no address (it reaches the tables through StateReg), so every space and
// every installed template calls the same copy through cpu.JITExit.Paged
// and Lookup.
func (x *Executor) makePaged() error {
	var a a64.Asm
	var pg [2][cpu.JITPagedClasses]a64.Label
	var offs [2][2][cpu.JITPagedClasses]int // paged, lookup
	for k := range pg {
		for c := range pg[k] {
			pg[k][c] = a.NewLabel()
			a.Bind(pg[k][c])
			offs[0][k][c] = a.Offset()
			emitPagedHelper(&a, &x.lay, k, 1<<c)
		}
	}
	for k := range pg {
		for c := range pg[k] {
			offs[1][k][c] = a.Offset()
			emitLookupHelper(&a, &x.lay, k, 1<<c, pg[k][c])
		}
	}
	w, err := a.Finish()
	if err != nil {
		return fmt.Errorf("jit: lookup helpers: %w", err)
	}
	ar, err := NewArena(4 * len(w))
	if err != nil {
		return err
	}
	base, err := ar.Alloc(4 * len(w))
	if err != nil {
		return err
	}
	err = ar.Write(base, 4*len(w), func(b []byte) {
		for i, v := range w {
			binary.LittleEndian.PutUint32(b[4*i:], v)
		}
	})
	if err != nil {
		return err
	}
	for k := range pg {
		for c := range pg[k] {
			x.paged[k][c] = uint64(base) + uint64(offs[0][k][c])
			x.lookup[k][c] = uint64(base) + uint64(offs[1][k][c])
		}
	}
	return nil
}

// SetBroken makes the executor translate with a deliberate bug (tests of the
// checker only); every space flushes its cache before its next block so that
// new translations use it.
func (x *Executor) SetBroken(b Broken) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.broken = b
	x.gen.Add(1)
}

// SetCountMem makes the executor translate with (or without) counters of
// fast-path loads and stores (one load, add and store per access in native
// code: a debug switch); every space flushes its cache before its next block
// so that new translations use it.
func (x *Executor) SetCountMem(on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.count = on
	x.gen.Add(1)
}

// UntranslatedKinds returns the ExitUntranslated exits per kind of the op
// that was not translated (kinds with no exit are left out).
func (x *Executor) UntranslatedKinds() map[cpu.OpKind]uint64 {
	m := map[cpu.OpKind]uint64{}
	for k := range x.untranslatedKind {
		if n := x.untranslatedKind[k].Load(); n != 0 {
			m[cpu.OpKind(k)] = n
		}
	}
	return m
}

// Stats returns the executor's counters.
func (x *Executor) Stats() Stats {
	var tplBytes uint64
	if st := x.reuse.Load(); st != nil {
		tplBytes = uint64(st.bytes.Load())
	}
	ci := x.CacheInfo()
	return Stats{DiskHits: ci.Hits, DiskMisses: ci.Misses, DiskRecords: uint64(ci.Records), DiskBytes: uint64(ci.Bytes), DiskWrites: ci.Writes, DiskFailures: ci.Failures, DiskAged: ci.Aged,
		TemplatesStored: x.tplStored.Load(), TemplateHits: x.tplHits.Load(), TemplateBytes: tplBytes, TemplateEvictions: x.tplEvictions.Load(),
		Translated: x.translated.Load(), Native: x.native.Load(), NativeInstrs: x.nativeInstrs.Load(), BudgetExits: x.budgetExits.Load(),
		Left: x.exits[cpu.ExitLeft].Load(), Ext: x.exits[cpu.ExitExt].Load(), Untranslated: x.exits[cpu.ExitUntranslated].Load(),
		SlowPath: x.exits[cpu.ExitSlowPath].Load(), Budget: x.exits[cpu.ExitBudget].Load(), SlowPathEmpty: x.slowEmpty.Load(), SideExits: x.sideExits.Load(),
		FastLoads: x.fastLoads.Load(), FastStores: x.fastStores.Load(), FastShared: x.fastShared.Load(), SharedFills: mem.SharedFills(),
		Links: x.links.Load(), Unlinks: x.unlinks.Load(), Flushes: x.flushes.Load(), Released: x.released.Load(),
		ChainedCalls: x.chainedCalls.Load(), ChainedInstrs: x.chainedInstrs.Load(),
		IndExits: x.indExits.Load(), IndFills: x.indFills.Load(), IndClears: x.indClears.Load(),
		CodeBytes: x.codeBytes.Load(), PinBytes: x.pinBytes.Load(),
		Retranslated: x.retranslated.Load(), FlushSpaces: x.flushSpaces.Load(), MaxSpaceFlushes: x.maxSpaceFlushes.Load(),
		MaxArenaHighWater: x.maxHighWater.Load(),
		TranslateErrors:   x.translateErrors.Load(), ArenaFailures: x.arenaFailures.Load()}
}

var (
	enabled    *Executor
	enableOnce sync.Once
	enableErr  error
)

// Enable registers an Executor (DefaultArenaSize) with cpu.RegisterBlockExecutor
// and returns it. Call it before any CPU runs. It returns ErrUnavailable
// where Available is false.
func Enable() (*Executor, error) {
	enableOnce.Do(func() {
		if !Available {
			enableErr = ErrUnavailable
			return
		}
		enabled, enableErr = NewExecutor(DefaultArenaSize)
		if enableErr == nil {
			enabled.count = os.Getenv("WINEMU_JITCOUNT") == "1"
			cpu.RegisterBlockExecutor(enabled)
		}
	})
	return enabled, enableErr
}

// ExecBlock implements cpu.BlockExecutor. Under EngineJIT it links: when the
// previous call left through an unlinked stub with a constant target
// (space.pending) and b is the block at that target, the stub is patched to
// branch to b's translation (first time the exit is taken; docs/jit.md), and
// the native code of this call may chain through any links of the space.
// Likewise, when the previous call left through a ret / indirect exit to Go
// and b is the block at the RIP it left with, b's translation is entered
// into the space's indirect lookup table, which native code probes.
func (x *Executor) ExecBlock(c *cpu.CPU, b *cpu.Block, budget int) cpu.BlockExit {
	if b.Dead() { // never run again (its translation, if any, is gone)
		return cpu.BlockExit{Reason: cpu.ExitDeclined}
	}
	sp := x.spaceOf(c)
	if sp.gen != x.gen.Load() {
		sp.flush()
		sp.configure()
	}
	if c.FPExact() || sp.noFP {
		sp.setFP(c.FPExact())
	}
	t := sp.handle(b)
	chain := c.Engine == cpu.EngineJIT
	if p := sp.pending; p != nil {
		sp.pending = nil
		if chain && t != nil && p.target == b.IP() {
			sp.link(p, t)
		}
	}
	if sp.indPending {
		sp.indPending = false
		if chain && t != nil && sp.indRIP == b.IP() {
			sp.indFill(t)
		}
	}
	if t == nil {
		return cpu.BlockExit{Reason: cpu.ExitDeclined}
	}
	n := min(budget, MaxCallBudget)
	c.JIT.Budget = int64(n)
	c.JIT.Reason = ExitReasonNone
	c.JIT.IndTable = uint64(uintptr(unsafe.Pointer(sp.ind)))
	if c.JIT.Paged[0][0] != x.paged[0][0] { // once per CPU and executor
		c.JIT.Paged, c.JIT.Lookup = x.paged, x.lookup
	}
	loads, stores, shared := c.JIT.Loads, c.JIT.Stores, c.JIT.Shared
	sp.inNative = true
	_, fpsr := CallFP(t.entry, uintptr(unsafe.Pointer(c)))
	sp.inNative = false
	if fpsr&fpsrFlags != 0 { // the status flags of the native floating-point code (sse2.go)
		c.MXCSR |= mxcsrOf(fpsr)
	}
	if d := c.JIT.Loads - loads; d != 0 {
		x.fastLoads.Add(d)
	}
	if d := c.JIT.Stores - stores; d != 0 {
		x.fastStores.Add(d)
	}
	if d := c.JIT.Shared - shared; d != 0 {
		x.fastShared.Add(d)
	}
	// the exit: most often one of the entered translation (no link taken),
	// which needs no search for the translation
	rt, r := t, (*exitRec)(nil)
	if d := uintptr(c.JIT.Aux) - t.base; d < uintptr(t.size) {
		r = t.exitAt(uint32(d))
	} else {
		rt, r = sp.exitAt(uintptr(c.JIT.Aux))
	}
	total := int64(n) - c.JIT.Budget
	// bookkeeping guard: the exit is one of this space's, its fields are
	// the record's, the budget difference covers the exiting block's part
	// and exceeds it exactly when the call went through a link or an
	// indirect lookup entry
	if r == nil || r.native() != c.JIT.Reason || int(c.JIT.Op) != int(r.op) || int(c.JIT.Retired) != int(r.retired) ||
		total < int64(r.retired) || total > int64(n) ||
		(rt != t || total != int64(r.retired)) && (sp.links == 0 && sp.indUsed == 0 || total == int64(r.retired) || !chain) {
		panic(fmt.Sprintf("jit: block %#x: exit reason %d aux %#x op %d retired %d budget %d->%d: no such exit or inconsistent with it (%+v)",
			b.IP(), c.JIT.Reason, c.JIT.Aux, c.JIT.Op, c.JIT.Retired, n, c.JIT.Budget, r))
	}
	e := r.exit()
	e.Chained = int(total) - e.Retired
	if rt != t {
		e.Block = rt.b
	}
	if e.Reason == cpu.ExitBudget && total == 0 {
		x.budgetExits.Add(1)
		return e
	}
	x.native.Add(1)
	x.nativeInstrs.Add(uint64(total))
	x.exits[e.Reason].Add(1)
	if e.Chained != 0 {
		x.chainedCalls.Add(1)
		x.chainedInstrs.Add(uint64(e.Chained))
	}
	switch {
	case r.side():
		x.sideExits.Add(1)
	case e.Reason == cpu.ExitUntranslated:
		x.untranslatedKind[r.kind].Add(1)
	case e.Reason == cpu.ExitSlowPath && e.Retired == 0:
		x.slowEmpty.Add(1)
	}
	if chain && r.link != noLink {
		sp.pending = &rt.links[r.link]
	}
	if r.ind() {
		x.indExits.Add(1)
		if chain {
			sp.indPending, sp.indRIP = true, c.RIP
		}
	}
	return e
}

// AppendStats appends one line with the counters of the executor installed by
// Enable ("translated native nativeInstrs budgetExits left ext untranslated
// slowPath slowPathEmpty fastLoads fastStores sideExits budget links unlinks
// flushes released chainedCalls chainedInstrs indExits indFills indClears fastShared sharedFills codeBytes pinBytes retranslated
// flushSpaces maxSpaceFlushes maxArenaHighWater templatesStored templateHits
// templateBytes templateEvictions translateErrors arenaFailures diskHits
// diskMisses diskRecords diskBytes diskWrites diskFailures diskAged") to the file at path,
// and one line "kind count" per untranslated op kind with exits to
// path + ".untranslated"; it does nothing when no executor is installed. cmd/winemu calls it at exit
// when WINEMU_JITSTATS names a file, so that a test run can sum the lines of
// all guest processes.
func AppendStats(path string) error {
	if enabled == nil {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	s := enabled.Stats()
	_, err = fmt.Fprintf(f, "%d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", s.Translated, s.Native, s.NativeInstrs, s.BudgetExits,
		s.Left, s.Ext, s.Untranslated, s.SlowPath, s.SlowPathEmpty, s.FastLoads, s.FastStores, s.SideExits,
		s.Budget, s.Links, s.Unlinks, s.Flushes, s.Released, s.ChainedCalls, s.ChainedInstrs, s.IndExits, s.IndFills, s.IndClears,
		s.FastShared, s.SharedFills, s.CodeBytes, s.PinBytes, s.Retranslated, s.FlushSpaces, s.MaxSpaceFlushes, s.MaxArenaHighWater,
		s.TemplatesStored, s.TemplateHits, s.TemplateBytes, s.TemplateEvictions, s.TranslateErrors, s.ArenaFailures,
		s.DiskHits, s.DiskMisses, s.DiskRecords, s.DiskBytes, s.DiskWrites, s.DiskFailures, s.DiskAged)
	err = errors.Join(err, f.Close())
	kinds := enabled.UntranslatedKinds()
	if len(kinds) == 0 || err != nil {
		return err
	}
	g, err := os.OpenFile(path+".untranslated", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	for k, n := range kinds {
		if _, werr := fmt.Fprintf(g, "%v %d\n", k, n); werr != nil {
			err = werr
			break
		}
	}
	return errors.Join(err, g.Close())
}
