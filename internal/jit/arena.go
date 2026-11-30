// Package jit holds the native-code runtime for the x86-64 → arm64 JIT
// (plan-jit.md): an executable code arena, the per-thread write window and
// the entry trampoline Call. It is functional only on darwin/arm64
// (Available); elsewhere NewArena returns ErrUnavailable.
package jit

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
)

// CodeAlign is the alignment of every slot returned by Arena.Alloc.
const CodeAlign = 16

// MaxArenaSize bounds the size of one arena.
const MaxArenaSize = 1 << 30

var (
	// ErrUnavailable is returned on hosts without JIT support.
	ErrUnavailable = errors.New("jit: JIT unavailable on " + runtime.GOOS + "/" + runtime.GOARCH)
	// ErrArenaFull is returned by Alloc when the arena has no room left; Reset frees everything.
	ErrArenaFull = errors.New("jit: arena full")
	// ErrClosed is returned by every method of a closed arena.
	ErrClosed = errors.New("jit: arena closed")
)

// Arena is a bounded region of MAP_JIT memory with a slot allocator: Alloc
// reuses space returned by Free (best fit, splitting a larger free range)
// before it bumps into never-used space; Free coalesces adjacent free ranges.
// Alloc, Free, Write, Stats, Reset and Close are safe for concurrent use;
// they are serialised by one mutex. Executing code in the arena (Call) needs
// no lock and no write window; making sure nothing still executes code that
// Free, Reset or Close releases is the caller's job.
type Arena struct {
	mu     sync.Mutex
	mem    []byte // the mapping; nil once closed
	base   uintptr
	slots  slotAlloc // offsets into mem
	closed bool
}

// ArenaStats is a snapshot of an arena's accounting, in bytes and slots.
// Live + Free + (Mapped - Bump) == Mapped: space below Bump is either in a
// live slot or in a free range (slot sizes count rounded up to CodeAlign).
type ArenaStats struct {
	Mapped      int // size of the mapping (Size)
	Bump        int // bump pointer, CodeAlign-rounded: space at and above it was never handed out or was freed back from the top
	HighWater   int // largest Bump since NewArena (Reset does not clear it)
	Live        int // bytes in live slots
	Free        int // bytes in free ranges below Bump, reusable by Alloc
	LiveSlots   int
	FreeSlots   int // number of (coalesced) free ranges
	LargestFree int // largest free range below Bump; Mapped - Bump is not included
}

// NewArena maps an executable arena of size bytes, rounded up to the host
// page size. size must be in (0, MaxArenaSize].
func NewArena(size int) (*Arena, error) {
	if size <= 0 || size > MaxArenaSize {
		return nil, fmt.Errorf("jit: arena size %d out of range (0, %d]", size, MaxArenaSize)
	}
	pg := os.Getpagesize()
	size = (size + pg - 1) &^ (pg - 1)
	mem, base, err := mapJIT(size)
	if err != nil {
		return nil, err
	}
	arenaMapped.Add(int64(size))
	arenaCount.Add(1)
	return &Arena{mem: mem, base: base, slots: newSlotAlloc(size)}, nil
}

var arenaMapped, arenaCount atomic.Int64

// ArenaTotals returns the number and the bytes of the arenas mapped now (all
// executors; diagnostics).
func ArenaTotals() (n, bytes int64) { return arenaCount.Load(), arenaMapped.Load() }

// Size returns the arena size in bytes (after page rounding).
func (a *Arena) Size() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.mem)
}

// Alloc reserves n bytes (n > 0) of code space aligned to CodeAlign and
// returns its address. The slot's content is undefined until written with
// Write: a reused slot still holds the code of its previous owner.
func (a *Arena) Alloc(n int) (uintptr, error) {
	if n <= 0 {
		return 0, fmt.Errorf("jit: alloc size %d must be positive", n)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, ErrClosed
	}
	o, err := a.slots.alloc(n)
	if err != nil {
		return 0, err
	}
	return a.base + uintptr(o), nil
}

// Free returns the slot at addr, obtained from Alloc(n') with n' rounded up
// to CodeAlign equal to n rounded up to CodeAlign, to the arena. It fails,
// changing nothing, for an address that is not the start of a live slot
// (foreign, interior, already freed, freed by Reset), for a wrong size and
// after Close.
//
// Free does not touch the slot's memory, but the range becomes writable and
// reusable by the very next Alloc, possibly on another goroutine, which then
// overwrites the code: before calling Free the caller must make sure that no
// thread executes in the slot or can still enter it (every stub linked to it
// unlinked, and every thread that might have been inside it, or behind a
// stale pre-unlink branch, has since returned to Go — plan-jit.md rule 7).
func (a *Arena) Free(addr uintptr, n int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if addr < a.base || addr-a.base >= uintptr(len(a.mem)) {
		return fmt.Errorf("jit: free %#x: outside the arena [%#x, +%d)", addr, a.base, len(a.mem))
	}
	if err := a.slots.free(int(addr-a.base), n); err != nil {
		return fmt.Errorf("jit: free %#x: %w", addr, err)
	}
	return nil
}

// Stats returns the arena's accounting (zero after Close).
func (a *Arena) Stats() ArenaStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ArenaStats{}
	}
	return a.slots.stats()
}

// allocatedLocked reports whether [addr, addr+n) (n > 0) lies in allocated
// space: below the bump pointer and disjoint from every free range. As
// before slot reuse, it may span several adjacent live slots and the
// alignment padding between them, but not the padding after the topmost slot.
func (a *Arena) allocatedLocked(addr uintptr, n int) bool {
	if a.closed || n <= 0 || addr < a.base {
		return false
	}
	o, off := addr-a.base, uintptr(a.slots.off)
	if o > off || uintptr(n) > off-o {
		return false
	}
	return !a.slots.freeOverlaps(int(o), int(o)+n)
}

// Write opens the write window for [addr, addr+n), which must lie in live
// slots (returned by Alloc and not freed since, nor by Reset), and calls fn with that range as a
// byte slice. Around fn the goroutine is locked to its OS thread and the
// thread's MAP_JIT write protection is lifted; afterwards protection is
// restored (also when fn panics) and the instruction cache is invalidated for
// the range, so the code may then run on any thread. fn runs with the arena
// lock held and must not call methods of the same arena (they would
// deadlock), nor Write of another arena: the window is one switch per thread,
// not per arena and not counted, so the inner Write would close it for the
// rest of fn, whose next store would then be a fatal fault.
//
// Write does not stop other threads: overwriting code that another thread
// may be executing (patching) is safe only when the caller makes it so, for
// example by replacing one aligned 4-byte instruction with another.
func (a *Arena) Write(addr uintptr, n int, fn func(b []byte)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if !a.allocatedLocked(addr, n) {
		return fmt.Errorf("jit: write [%#x, +%d) outside the live slots of [%#x, +%d)", addr, n, a.base, a.slots.off)
	}
	o := int(addr - a.base)
	b := a.mem[o : o+n : o+n]

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Deferred so that what fn wrote before panicking is flushed too.
	defer icacheInvalidate(addr, uintptr(n))
	writeWindow(fn, b)
	return nil
}

// writeWindow runs fn(b) with this thread's JIT write protection lifted.
// The caller holds the goroutine on its OS thread.
func writeWindow(fn func([]byte), b []byte) {
	jitWriteProtect(false)
	defer jitWriteProtect(true)
	fn(b)
}

// Reset frees every slot at once. Code from before the reset must no longer
// be running or about to run.
func (a *Arena) Reset() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	a.slots.reset()
	return nil
}

// Close unmaps the arena. Every later call on it returns ErrClosed.
func (a *Arena) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	a.closed = true
	mem := a.mem
	a.mem, a.base = nil, 0
	a.slots = slotAlloc{}
	arenaMapped.Add(-int64(len(mem)))
	arenaCount.Add(-1)
	return unmapJIT(mem)
}

// slotAlloc is the arena's allocator, on byte offsets in [0, size); it needs
// no mapping (tests drive it directly). Slots and free ranges are multiples
// of CodeAlign. Invariants: live slots and free ranges are disjoint and
// together tile [0, alignUp(off)); free ranges are coalesced (no two touch)
// and none reaches alignUp(off) — freeing the topmost slot lowers off
// instead, merging with the free range below it.
//
// Cost: O(log f) per alloc and free (f = number of free ranges, expected
// treap depth), O(1) map work. Memory: one map entry per live slot (two
// uint32, ≈ 16-24 bytes with map overhead) and two 40-byte treap nodes per
// free range.
type slotAlloc struct {
	size   int // bytes, a multiple of CodeAlign
	off    int // bump pointer: exact end of the topmost slot, as before reuse
	high   int // high-water mark of alignUp(off)
	live   map[uint32]uint32
	liveB  int
	freeB  int
	starts treap // free ranges: key start, val end
	sizes  treap // free ranges: key size<<32 | start (best fit = ceil(size<<32))
}

func newSlotAlloc(size int) slotAlloc {
	return slotAlloc{size: size, live: make(map[uint32]uint32)}
}

func alignUp(n int) int { return (n + CodeAlign - 1) &^ (CodeAlign - 1) }

func (s *slotAlloc) alloc(n int) (int, error) {
	if n <= s.size {
		r := alignUp(n)
		if t := s.sizes.ceil(uint64(r) << 32); t != nil {
			start, sz := int(uint32(t.key)), int(t.key>>32)
			s.removeFree(start, sz)
			if sz > r {
				s.addFree(start+r, sz-r)
			}
			s.addLive(start, r)
			return start, nil
		}
	}
	start := alignUp(s.off)
	if start > s.size || n > s.size-start {
		return 0, fmt.Errorf("jit: alloc %d bytes at offset %d of %d: %w", n, start, s.size, ErrArenaFull)
	}
	s.off = start + n
	s.high = max(s.high, alignUp(s.off))
	s.addLive(start, alignUp(n))
	return start, nil
}

func (s *slotAlloc) free(o, n int) error {
	sz, ok := s.live[uint32(o)]
	switch {
	case o < 0 || o >= s.size || !ok:
		return fmt.Errorf("offset %d is not the start of a live slot", o)
	case n <= 0 || n > s.size || alignUp(n) != int(sz):
		return fmt.Errorf("size %d does not match the slot's %d bytes", n, sz)
	}
	delete(s.live, uint32(o))
	s.liveB -= int(sz)
	start, end := o, o+int(sz)
	if p := s.starts.floor(uint64(o)); p != nil && int(p.val) == o {
		start = int(p.key)
		s.removeFree(start, o-start)
	}
	if q := s.starts.floor(uint64(end)); q != nil && int(q.key) == end {
		e := int(q.val)
		s.removeFree(end, e-end)
		end = e
	}
	if end >= alignUp(s.off) {
		s.off = start
	} else {
		s.addFree(start, end-start)
	}
	return nil
}

// freeOverlaps reports whether [lo, hi) (lo < hi) intersects a free range.
func (s *slotAlloc) freeOverlaps(lo, hi int) bool {
	t := s.starts.floor(uint64(hi - 1))
	return t != nil && int(t.val) > lo
}

func (s *slotAlloc) reset() {
	*s = slotAlloc{size: s.size, high: s.high, live: make(map[uint32]uint32)}
}

func (s *slotAlloc) stats() ArenaStats {
	st := ArenaStats{
		Mapped: s.size, Bump: alignUp(s.off), HighWater: s.high,
		Live: s.liveB, Free: s.freeB, LiveSlots: len(s.live), FreeSlots: s.starts.n,
	}
	if t := s.sizes.floor(^uint64(0)); t != nil {
		st.LargestFree = int(t.key >> 32)
	}
	return st
}

func (s *slotAlloc) addLive(o, sz int) {
	s.live[uint32(o)] = uint32(sz)
	s.liveB += sz
}

func (s *slotAlloc) addFree(start, sz int) {
	s.starts.insert(uint64(start), uint64(start+sz))
	s.sizes.insert(uint64(sz)<<32|uint64(start), 0)
	s.freeB += sz
}

func (s *slotAlloc) removeFree(start, sz int) {
	s.starts.delete(uint64(start))
	s.sizes.delete(uint64(sz)<<32 | uint64(start))
	s.freeB -= sz
}

// treap is an ordered set of unique uint64 keys, each with a value
// (randomised priorities, expected O(log n) operations).
type treap struct {
	root *tnode
	n    int
	seed uint32
}

type tnode struct {
	key, val uint64
	pri      uint32
	l, r     *tnode
}

func (t *treap) insert(k, v uint64) {
	if t.seed == 0 {
		t.seed = 0x9e3779b9
	}
	t.seed ^= t.seed << 13 // xorshift32
	t.seed ^= t.seed >> 17
	t.seed ^= t.seed << 5
	l, r := split(t.root, k)
	t.root = merge(merge(l, &tnode{key: k, val: v, pri: t.seed}), r)
	t.n++
}

// delete removes k, which must be present.
func (t *treap) delete(k uint64) {
	l, r := split(t.root, k)
	_, r = split(r, k+1)
	t.root = merge(l, r)
	t.n--
}

// floor returns the node with the largest key <= k, or nil.
func (t *treap) floor(k uint64) *tnode {
	var best *tnode
	for n := t.root; n != nil; {
		if n.key <= k {
			best, n = n, n.r
		} else {
			n = n.l
		}
	}
	return best
}

// ceil returns the node with the smallest key >= k, or nil.
func (t *treap) ceil(k uint64) *tnode {
	var best *tnode
	for n := t.root; n != nil; {
		if n.key >= k {
			best, n = n, n.l
		} else {
			n = n.r
		}
	}
	return best
}

// split divides n into the keys < k and the keys >= k.
func split(n *tnode, k uint64) (l, r *tnode) {
	if n == nil {
		return nil, nil
	}
	if n.key < k {
		n.r, r = split(n.r, k)
		return n, r
	}
	l, n.l = split(n.l, k)
	return l, n
}

// merge joins l and r, every key of l being smaller than every key of r.
func merge(l, r *tnode) *tnode {
	switch {
	case l == nil:
		return r
	case r == nil:
		return l
	case l.pri > r.pri:
		l.r = merge(l.r, r)
		return l
	default:
		r.l = merge(l, r.l)
		return r
	}
}
