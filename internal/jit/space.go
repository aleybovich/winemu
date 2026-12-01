package jit

// Per-address-space translation cache with block chaining (plan-jit.md
// J2d3; docs/jit.md has the design and the arguments).
//
// A space is the executor's cpu.ExecSpace for one address space (one guest
// process): it owns an arena of x.arenaSize bytes (created at the first
// translation), the translations of the space's blocks, the index of the
// translations by arena offset (exitAt: host address of an exit → its
// translation and record) and the links between translations.
//
// Quiescence invariant: exactly one goroutine runs a process's guest code,
// and another goroutine touches the process's memory (hence calls
// BlockDead through Memory.OnCodeWrite) only under the process's run lock,
// i.e. while that goroutine is at a slice boundary or blocked in an API call
// (docs/multiprocess.md). Native code runs no Go code. So whenever a space is
// modified (translate, link, unlink, free, flush, release) no native code of
// its arena executes, and no thread can be inside, or about to branch into,
// code that is freed: no cross-thread protocol is needed. inNative asserts it
// (assertQuiet panics when a mutation happens during Call).

import (
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
	"winemu/internal/mem"
)

type space struct {
	x     *Executor
	ar    *Arena      // nil until the first translation
	arErr error       // NewArena failed: the space declines everything
	tr    *translator // the translator's scratch state, created with the arena; used only by the goroutine that may modify the space (see translator)

	gen    uint64 // x.gen the configuration below was read under
	broken Broken
	count  bool

	// noFP: a thread of the address space runs in the exact floating-point
	// mode (cpu.CPU.FPExact), so plans end before the kinds whose native code
	// is the default mode's (fpMode in sse2.go); fpSeen is the value of calls
	// when ExecBlock last saw such a thread
	noFP   bool
	calls  uint64
	fpSeen uint64

	epoch   uint64 // bumped by flush: a translation (or handle) of another epoch is gone
	cache   map[*cpu.Block]*translation
	regions [][]slotRef             // the live translations by arena offset: regions[o>>regionShift] holds those whose slot starts in that region, sorted (exitAt)
	recent  [recentExits]recentExit // exits found lately, by address (exitAt); emptied whenever a translation leaves the space
	pending *stubLink               // the last linkable stub exit taken (ExecBlock links it to its successor)
	links   int                     // linked stubs

	ind        *indTable // indirect-branch lookup table (indirect.go); nil once released
	indUsed    int       // its non-empty slots
	indPending bool      // the last exit was a ret / indirect exit to Go: fill indRIP's slot
	indRIP     uint64    // CPU.RIP at that exit (the target)

	flushes int                 // flushes of this space (any cause)
	flushed map[uint64]struct{} // IPs of the translations a flush dropped and not translated since (re-translation counter)

	key  []byte // scratch of the template key and code of the translation in progress (template.go)
	code []byte

	inNative bool // native code of this space is executing (Call)
	released bool
}

func (x *Executor) newSpace() *space {
	sp := &space{x: x, cache: map[*cpu.Block]*translation{}, ind: newIndTable()}
	sp.configure()
	return sp
}

// spaceOf returns the space of c's address space, creating it.
func (x *Executor) spaceOf(c *cpu.CPU) *space {
	if sp, ok := cpu.ExecSpaceOf(c.Mem, x).(*space); ok {
		return sp
	}
	sp := x.newSpace()
	cpu.SetExecSpace(c.Mem, x, sp)
	return sp
}

// configure reads the executor's translation settings.
func (sp *space) configure() {
	x := sp.x
	x.mu.Lock()
	defer x.mu.Unlock()
	sp.gen, sp.broken, sp.count = x.gen.Load(), x.broken, x.count
}

func (sp *space) assertQuiet() {
	if sp.inNative {
		panic("jit: code cache of an address space modified while its native code runs")
	}
}

// handle returns b's translation through the handle cached on b (taking it
// from lookup and storing it on b when b has none valid in this space);
// nil: declined. A declined handle (x.decline) is valid everywhere: the
// block's first op is not translatable, or the block does not fit an empty
// arena.
func (sp *space) handle(b *cpu.Block) *translation {
	if t, _ := b.ExecHandle().(*translation); t != nil {
		if t == sp.x.decline {
			return nil
		}
		if t.sp == sp && t.epoch == sp.epoch {
			return t
		}
	}
	t, decline := sp.lookup(b)
	switch {
	case t != nil:
		b.SetExecHandle(t)
	case decline:
		b.SetExecHandle(sp.x.decline)
	}
	return t
}

// lookup returns b's translation, translating it first; nil: declined
// (decline: for good). It never fails the session for a block it cannot
// translate: the block is declined and runs on the Go block engine. For good
// when the cause is the block (first op not translatable, larger than the
// arena, a branch out of range, a translator-internal error: counted and
// reported once, Executor.translateFailed); for this call only while the
// space has no arena (NewArena failed: Executor.arenaFailed, likewise).
func (sp *space) lookup(b *cpu.Block) (t *translation, decline bool) {
	if b.Len() == 0 || !supported(b.Op(0), flagsUnknown) {
		return nil, true
	}
	if sp.noFP && fpMode(b.Op(0)) { // for as long as the space is in this mode
		return nil, false
	}
	if t := sp.cache[b]; t != nil {
		return t, false
	}
	if sp.arErr != nil {
		return nil, false
	}
	sp.assertQuiet()
	if sp.ar == nil {
		sp.x.mu.Lock()
		newArena := sp.x.newArena
		sp.x.mu.Unlock()
		if sp.ar, sp.arErr = newArena(sp.x.arenaSize); sp.arErr != nil {
			sp.ar = nil
			sp.x.arenaFailed(sp.arErr)
			return nil, false
		}
	}
	if sp.tr == nil {
		sp.tr = new(translator)
	}
	st, h := sp.reuseKey(b)
	if st != nil {
		if tpl := st.get(h, sp.key); tpl != nil { // another translation of the same key: copy it
			t, err := sp.install(tpl, b)
			if errors.Is(err, ErrArenaFull) { // as below
				sp.flush()
				if t, err = sp.install(tpl, b); errors.Is(err, ErrArenaFull) {
					return nil, true
				}
			}
			if err == nil {
				if st.mode == ReuseVerify {
					sp.verify(t, b, sp.plan(b))
				}
				sp.x.tplHits.Add(1)
				sp.register(b, t)
				return t, false
			}
			// any other failure: translate
		}
	}
	p := sp.plan(b)
	t, err := sp.tr.translate(sp.ar, sp.x.layout, &sp.x.lay, b, p, sp.broken, sp.count)
	if errors.Is(err, ErrArenaFull) { // flush everything, then once more
		sp.flush()
		t, err = sp.tr.translate(sp.ar, sp.x.layout, &sp.x.lay, b, p, sp.broken, sp.count)
		if errors.Is(err, ErrArenaFull) { // larger than the whole arena
			return nil, true
		}
	}
	if errors.Is(err, a64.ErrRange) { // a branch of the block cannot reach: run it in Go
		return nil, true
	}
	if err != nil { // a translator-internal error: this block runs in Go for good
		sp.x.translateFailed(b, err)
		return nil, true
	}
	if st != nil { // before anything links it
		sp.capture(st, h, t)
	}
	sp.register(b, t)
	return t, false
}

// plan plans b for the space's settings.
func (sp *space) plan(b *cpu.Block) plan {
	p := sp.tr.plan(b)
	if sp.noFP {
		for i := range p.n {
			if fpMode(p.ops[i]) {
				p.n, p.stop = i, cpu.ExitUntranslated
				break
			}
		}
	}
	return p
}

// fpCalls is the number of ExecBlock calls without a thread in the exact
// floating-point mode after which a space translates the fpMode kinds again.
const fpCalls = 1 << 16

// setFP follows the floating-point mode of the calling thread (exact): a
// space with native floating-point code is flushed before a thread in the
// exact mode runs in it, and one that has not seen such a thread for fpCalls
// calls is flushed back. The mode of a thread cannot change inside native
// code (only LDMXCSR, FXRSTOR, XRSTOR and API code change it, all of them
// exits), so the check at the call is enough.
func (sp *space) setFP(exact bool) {
	sp.calls++
	switch {
	case exact:
		sp.fpSeen = sp.calls
		if !sp.noFP {
			sp.flush()
			sp.noFP = true
		}
	case sp.noFP && sp.calls-sp.fpSeen >= fpCalls:
		sp.flush()
		sp.noFP = false
	}
}

// register enters t, a new translation of b in sp's arena (translated, or
// installed from a template), into the space.
func (sp *space) register(b *cpu.Block, t *translation) {
	t.sp, t.epoch = sp, sp.epoch
	sp.index(t)
	sp.cache[b] = t
	if _, ok := sp.flushed[b.IP()]; ok { // a re-translation of code a flush threw away
		delete(sp.flushed, b.IP())
		sp.x.retranslated.Add(1)
	}
	sp.x.translated.Add(1)
	sp.x.codeBytes.Add(uint64(t.size))
	sp.x.pinBytes.Add(uint64(sp.x.layout.WriteBackSize() + SharedTailSize(sp.x.layout))) // the entry's load, the one shared write-back tail (with its RET)
}

// link patches the stub of r to branch to t's chained entry. r.target ==
// t.b.IP(); both are live translations of sp.
func (sp *space) link(r *stubLink, t *translation) {
	sp.assertQuiet()
	if r.linked != nil || r.t.sp != sp || t.sp != sp || r.t.epoch != sp.epoch || t.epoch != sp.epoch {
		panic(fmt.Sprintf("jit: invalid link of stub %#x to block %#x", r.addr(), t.b.IP()))
	}
	if err := sp.ar.Link(r.addr(), t.chain); err != nil {
		panic(fmt.Sprintf("jit: link stub %#x of block %#x to block %#x: %v", r.addr(), r.t.b.IP(), t.b.IP(), err))
	}
	r.linked = t
	t.in = append(t.in, r)
	sp.links++
	sp.x.links.Add(1)
}

// regionShift is log2 of the arena bytes per region of space.regions: small
// enough that a region holds few translations (a short sorted slice to
// search and to insert into), large enough that the slice headers are small
// against the code (24 bytes per 16 KiB).
const regionShift = 14

// slotRef is a live translation in space.regions: off = t.base - the arena's
// base.
type slotRef struct {
	off uint32
	t   *translation
}

// slotPos returns the number of refs in rg whose off is <= o.
func slotPos(rg []slotRef, o uint32) int {
	lo, hi := 0, len(rg)
	for lo < hi {
		if m := int(uint(lo+hi) >> 1); rg[m].off <= o {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo
}

// index enters t (a new translation in sp's arena) into regions.
func (sp *space) index(t *translation) {
	o := uint32(t.base - sp.ar.base)
	g := int(o >> regionShift)
	for g >= len(sp.regions) {
		sp.regions = append(sp.regions, nil)
	}
	rg := sp.regions[g]
	i := slotPos(rg, o)
	if i > 0 && rg[i-1].off == o {
		panic(fmt.Sprintf("jit: block %#x: arena slot %#x already in use", t.b.IP(), t.base))
	}
	sp.regions[g] = slices.Insert(rg, i, slotRef{o, t})
}

// unindex removes t from regions.
func (sp *space) unindex(t *translation) {
	o := uint32(t.base - sp.ar.base)
	g := int(o >> regionShift)
	if g < len(sp.regions) {
		rg := sp.regions[g]
		if i := slotPos(rg, o); i > 0 && rg[i-1].t == t {
			if rg = slices.Delete(rg, i-1, i); len(rg) == 0 {
				rg = nil
			}
			sp.regions[g] = rg
			return
		}
	}
	panic(fmt.Sprintf("jit: block %#x: arena slot %#x not indexed", t.b.IP(), t.base))
}

// exitAt returns the exit whose address is aux (the Aux native code left
// with: a stub, a slow-path exit or a chained entry for the budget exit) and
// its translation; nil: no exit of a live translation of sp is there. The
// translation is the one with the last slot starting at or below aux (slots
// are disjoint), found in aux's region or, when no slot starts there at or
// below aux, at the end of the nearest non-empty region below.
//
// The exits found lately are remembered in recent (direct-mapped by address):
// a chain keeps leaving through the same few exits. A translation never
// moves and no address gets another exit while its translation lives, so an
// entry is right until its translation is dropped: drop, flush and Release
// empty recent.
func (sp *space) exitAt(aux uintptr) (*translation, *exitRec) {
	e := &sp.recent[(aux>>2^aux>>10)%recentExits] // an exit is an instruction (4-byte aligned); folded: slots are CodeAlign apart
	if e.aux == aux && e.r != nil {
		return e.t, e.r
	}
	t, r := sp.findExit(aux)
	if r != nil {
		*e = recentExit{aux, t, r}
	}
	return t, r
}

// recentExits is the number of entries of space.recent.
const recentExits = 256

type recentExit struct {
	aux uintptr
	t   *translation
	r   *exitRec
}

// findExit is exitAt without the recent exits.
func (sp *space) findExit(aux uintptr) (*translation, *exitRec) {
	if sp.ar == nil || aux < sp.ar.base || aux-sp.ar.base >= MaxArenaSize {
		return nil, nil
	}
	o := uint32(aux - sp.ar.base)
	for g := min(int(o>>regionShift), len(sp.regions)-1); g >= 0; g-- {
		rg := sp.regions[g]
		i := slotPos(rg, o)
		if i == 0 {
			continue
		}
		t := rg[i-1].t
		d := o - rg[i-1].off
		if uint64(d) >= uint64(t.size) {
			return nil, nil
		}
		if r := t.exitAt(d); r != nil {
			return t, r
		}
		return nil, nil
	}
	return nil, nil
}

// exitAt returns t's exit at offset d of its slot; nil: none.
func (t *translation) exitAt(d uint32) *exitRec {
	lo, hi := 0, len(t.exits)
	for lo < hi {
		if m := int(uint(lo+hi) >> 1); t.exits[m].off < d {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == len(t.exits) || t.exits[lo].off != d {
		return nil
	}
	return &t.exits[lo]
}

// BlockDead implements cpu.ExecSpace: it drops b's translation (if any).
func (sp *space) BlockDead(b *cpu.Block) {
	if sp.released {
		return
	}
	t := sp.cache[b]
	if t == nil {
		return
	}
	sp.assertQuiet()
	sp.drop(t)
}

// drop removes t: every stub linked to t is unlinked (the patch runs before
// anything can execute again), its indirect-lookup entry (if any) is
// cleared, t's own links leave their targets' reverse lists, its exits leave
// the exit map, and its slot goes back to the arena (no code of the space
// runs and nothing can reach the slot any more: Arena.Free's requirement),
// and the block's handle, when it is t, becomes x.gone.
func (sp *space) drop(t *translation) {
	sp.indDrop(t)
	for _, r := range t.in {
		if r.t != t { // a stub of t itself goes with t's slot
			if err := sp.ar.Unlink(r.addr()); err != nil {
				panic(fmt.Sprintf("jit: unlink stub %#x of block %#x: %v", r.addr(), r.t.b.IP(), err))
			}
			sp.x.unlinks.Add(1)
		}
		r.linked = nil
		sp.links--
	}
	t.in = nil
	for i := range t.links {
		r := &t.links[i]
		if u := r.linked; u != nil { // a link to another block (self-links went above)
			u.in = slices.DeleteFunc(u.in, func(q *stubLink) bool { return q == r })
			r.linked = nil
			sp.links--
		}
		if sp.pending == r {
			sp.pending = nil
		}
	}
	sp.unindex(t)
	sp.recent = [recentExits]recentExit{}
	delete(sp.cache, t.b)
	if err := sp.ar.Free(t.base, t.size); err != nil {
		panic(fmt.Sprintf("jit: free block %#x: %v", t.b.IP(), err))
	}
	t.epoch = ^uint64(0) // never valid again (also not through a stale handle)
	// the dead block must not keep its dropped translation (and through its
	// exits, links and space the rest) reachable for as long as something
	// still holds the block: as forget does for a flush
	if h, _ := t.b.ExecHandle().(*translation); h == t {
		t.b.SetExecHandle(sp.x.gone)
	}
}

// flush drops every translation at once (arena exhausted, settings
// changed): the arena is reset, links are moot because all code goes.
func (sp *space) flush() {
	sp.assertQuiet()
	if sp.ar != nil {
		if err := sp.ar.Reset(); err != nil {
			panic(fmt.Sprintf("jit: reset arena: %v", err))
		}
	}
	if len(sp.cache) != 0 && sp.flushed == nil {
		sp.flushed = map[uint64]struct{}{}
	}
	for b := range sp.cache {
		sp.flushed[b.IP()] = struct{}{}
	}
	sp.forget()
	clear(sp.cache)
	sp.regions, sp.recent = nil, [recentExits]recentExit{}
	sp.indFlush()
	sp.pending, sp.links = nil, 0
	sp.epoch++
	sp.flushes++
	sp.x.flushes.Add(1)
	if sp.flushes == 1 {
		sp.x.flushSpaces.Add(1)
	}
	storeMax(&sp.x.maxSpaceFlushes, uint64(sp.flushes))
}

// forget replaces the handles of the space's translations on their blocks
// by x.gone, so that a block not run again does not keep its stale
// translation, and through the translation's exits and links the rest of the
// flushed epoch, reachable (flush, Release).
func (sp *space) forget() {
	for b := range sp.cache {
		if t, _ := b.ExecHandle().(*translation); t != nil && t.sp == sp {
			b.SetExecHandle(sp.x.gone)
		}
	}
}

// Release implements cpu.ExecSpace: the address space ended; the arena is
// unmapped. After a fault in native code (the panic left ExecBlock with
// inNative set, and the process ends because of it) the arena stays mapped
// instead: its state is unknown, and a panic here would replace the fault's
// report.
func (sp *space) Release() {
	if sp.released {
		return
	}
	sp.released = true
	if sp.ar != nil {
		storeMax(&sp.x.maxHighWater, uint64(sp.ar.Stats().HighWater))
	}
	if sp.ar != nil && !sp.inNative {
		if err := sp.ar.Close(); err != nil {
			panic(fmt.Sprintf("jit: close arena: %v", err))
		}
	}
	sp.forget()
	sp.cache, sp.regions, sp.pending, sp.links, sp.flushed = nil, nil, nil, 0, nil
	sp.tr, sp.recent = nil, [recentExits]recentExit{}
	sp.key, sp.code = nil, nil
	sp.ind, sp.indUsed, sp.indPending = nil, 0, false
	sp.epoch++
	sp.x.released.Add(1)
}

// SpaceInfo describes the space of an executor for one address space.
type SpaceInfo struct {
	Arena        *Arena // nil before the first translation
	Translations int    // live translations
	Links        int    // linked stubs
	IndEntries   int    // non-empty slots of the indirect-branch lookup table
	Epoch        uint64 // flushes of this space
}

// SpaceInfo returns x's space for m; ok is false when there is none (never
// run, or released by cpu.ReleaseCode). Call it on the goroutine that runs m
// (tests).
func (x *Executor) SpaceInfo(m *mem.Memory) (info SpaceInfo, ok bool) {
	sp, ok := cpu.ExecSpaceOf(m, x).(*space)
	if !ok {
		return SpaceInfo{}, false
	}
	return SpaceInfo{Arena: sp.ar, Translations: len(sp.cache), Links: sp.links, IndEntries: sp.indUsed, Epoch: sp.epoch}, true
}

// SpaceFootprint counts the Go-side records of a space (tests, measurements).
type SpaceFootprint struct {
	Translations                    int
	Final, Side, Bail, Slow, Budget int // exits by kind
	Linkable                        int // stubs that may be linked
	TranslationBytes                int // the translation structs
	ExitBytes                       int // the exit records
	LinkBytes                       int // link records and reverse-link lists
	IndexBytes                      int // the index of the translations by arena offset (exitAt)
}

// Translate translates b into the space of c's address space without running
// it and reports whether it has a translation (tests, measurements).
func (x *Executor) Translate(c *cpu.CPU, b *cpu.Block) bool {
	return x.spaceOf(c).handle(b) != nil
}

// SpaceFootprint returns the footprint of x's space for m (tests; call it on
// the goroutine that runs m).
func (x *Executor) SpaceFootprint(m *mem.Memory) (f SpaceFootprint) {
	sp, ok := cpu.ExecSpaceOf(m, x).(*space)
	if !ok {
		return f
	}
	for _, t := range sp.cache {
		f.Translations++
		f.TranslationBytes += int(unsafe.Sizeof(*t))
		f.ExitBytes += cap(t.exits) * int(unsafe.Sizeof(exitRec{}))
		f.LinkBytes += cap(t.links)*int(unsafe.Sizeof(stubLink{})) + cap(t.in)*int(unsafe.Sizeof(uintptr(0)))
		f.Linkable += len(t.links)
		stubs := 0
		for i := range t.exits {
			switch r := &t.exits[i]; {
			case r.native() == ExitReasonSlow:
				f.Slow++
			case r.native() == ExitReasonBudget:
				f.Budget++
			case r.side():
				f.Side++
			default:
				stubs++
			}
		}
		f.Final++ // the first stub
		f.Bail += stubs - 1
	}
	f.IndexBytes = cap(sp.regions) * int(unsafe.Sizeof([]slotRef(nil)))
	for _, rg := range sp.regions {
		f.IndexBytes += cap(rg) * int(unsafe.Sizeof(slotRef{}))
	}
	return f
}

// ExitEntry describes one exit of a translation as ExecBlock decodes it
// (tests).
type ExitEntry struct {
	Off    uint32        // the exit's address (its Aux) - the translation's slot
	Native uint32        // ExitReasonStub, ExitReasonSlow or ExitReasonBudget
	Exit   cpu.BlockExit // Reason, Op and Retired of an unchained exit
	Side   bool          // a taken jcc
	Ind    bool          // the final stub of a ret / indirect block
	Kind   cpu.OpKind    // ExitUntranslated: the op's kind
	Link   bool          // a linkable stub
	Target uint64        // Link: the guest RIP
}

// ExitTable returns the exits of b's translation in the space of c's address
// space, by address, each looked up from its address as ExecBlock does; nil:
// no translation (tests; Translate makes one).
func (x *Executor) ExitTable(c *cpu.CPU, b *cpu.Block) []ExitEntry {
	sp := x.spaceOf(c)
	t := sp.cache[b]
	if t == nil {
		return nil
	}
	out := make([]ExitEntry, 0, len(t.exits))
	for a := t.base; a < t.base+uintptr(t.size); a++ {
		rt, r := sp.exitAt(a)
		if r == nil {
			continue
		}
		if rt != t {
			panic(fmt.Sprintf("jit: exit at %#x found in another translation", a))
		}
		e := ExitEntry{Off: r.off, Native: r.native(), Exit: r.exit(), Side: r.side(), Ind: r.ind(), Kind: r.kind}
		if r.link != noLink {
			l := &t.links[r.link]
			if l.t != t || l.addr() != a {
				panic(fmt.Sprintf("jit: link record of the stub at %#x is not its own", a))
			}
			e.Link, e.Target = true, l.target
		}
		out = append(out, e)
	}
	if len(out) != len(t.exits) {
		panic(fmt.Sprintf("jit: block %#x: %d of %d exits found by address", b.IP(), len(out), len(t.exits)))
	}
	return out
}
