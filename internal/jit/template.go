package jit

// Translation templates: reuse of translations across address spaces
// (plan-jit.md R2; docs/jit.md).
//
// Every guest process translates its code into its own arena, and most of
// that code is the same in many processes (the same image at the same
// address: 24 PostgreSQL backends translate the same 8,000 blocks each). The
// executor therefore keeps the result of a translation, keyed by everything
// the translator read, and a space whose block has the same key copies the
// code into its arena instead of translating again.
//
// Why a template is valid in another space. translator.translate reads the
// block's address and ops (cpu.Block.IP, Len, Op: planBlock), Broken, count
// and the executor's layouts (ExitLayout, cpu.CPULayout: fixed per Executor)
// and nothing else; the store belongs to one Executor, and the key is the
// address, every field of every op, Broken and count, compared in full (the
// hash only selects the bucket). The emitted code is position-independent:
// branches, ADR and the stubs' self-reference are relative to the block's
// own code, guest addresses are immediates taken from the ops, and the CPU
// state, the lookup tables and the space's indirect table are reached
// through StateReg at run time; no host address is embedded (no ADRP, no
// literal, no BL). What a translation records are offsets from its slot
// (exitRec.off, entry, chain, stubLink.off) and guest addresses
// (stubLink.target). So the bytes a translation of the same key would
// produce in another arena are the same bytes, and its records the same
// records at another base.
//
// A template is immutable and pointer-free towards the spaces: the key and
// the code as captured right after the translation (every stub unlinked:
// space.lookup captures before it registers the translation, and links are
// made only between registered translations), the exit records, and the
// guest targets of the linkable stubs. Linking, the indirect table, the exit
// index, invalidation, flush and release work on the copy as on a fresh
// translation: space.install builds the same translation record and
// space.lookup registers it through the same path (space.register).
//
// Self-modifying code needs nothing here: a code write kills the blocks of
// the page in that address space (cpu: invalidatePage), the code there is
// decoded again into other ops, and other ops are another key. A template is
// never changed, so another process keeps finding the code it still has.
//
// Memory: every translation is stored (the short-lived processes are the
// case: the second backend already finds what the first translated). The
// store is capped by bytes (key + code + records + tplOverhead per
// template), per shard, with second-chance FIFO eviction. A block that only
// one space ever translates is stored for nothing; ReuseConfig.StoreSecond
// trades the first reuse for that memory: the first translation then only
// leaves the key's hash in a small direct-mapped filter (tplSeenBits entries
// of 4 bytes per shard; a lost or aliased entry stores a template one
// sighting later or earlier, nothing else).
//
// Concurrency: spaces on different goroutines share the store; a shard's
// mutex guards its map, queue, filter and the templates' queue state, and is
// taken only on the translate slow path (space.lookup after a miss in the
// space's own cache). Nothing here is touched while native code runs or by
// ExecBlock for a block that has a translation.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"winemu/internal/cpu"
)

// ReuseMode selects how an Executor reuses translations across spaces.
type ReuseMode uint8

const (
	ReuseOn     ReuseMode = iota // install a stored template on a key match
	ReuseOff                     // every space translates everything itself
	ReuseVerify                  // ReuseOn, and every installed template is checked against a fresh translation (panic on any difference)
)

// DefaultReuseBytes is the default cap of an executor's template store.
const DefaultReuseBytes = 64 << 20

// ReuseConfig configures an executor's template store (SetReuse).
type ReuseConfig struct {
	Mode        ReuseMode
	MaxBytes    int  // cap of the store; 0: DefaultReuseBytes
	StoreSecond bool // store a template at the second sighting of its key, not at the first (see the top of this file)
}

// reuseEnv is the configuration WINEMU_JITREUSE selects: "0" turns reuse
// off, "verify" checks every hit, anything else is the default (on).
var reuseEnv = sync.OnceValue(func() ReuseConfig {
	switch os.Getenv("WINEMU_JITREUSE") {
	case "0":
		return ReuseConfig{Mode: ReuseOff}
	case "verify":
		return ReuseConfig{Mode: ReuseVerify}
	}
	return ReuseConfig{}
})

// SetReuse replaces x's template store by an empty one configured by cfg.
// Spaces use the new store from their next translation on; translations
// already installed are unaffected.
func (x *Executor) SetReuse(cfg ReuseConfig) {
	x.reuse.Store(newTplStore(cfg))
}

const (
	tplShardBits = 6
	tplShards    = 1 << tplShardBits
	tplSeenBits  = 13 // filter entries per shard: 2 MiB for the store

	// tplOverhead is the accounted size of a template beyond its key, code
	// and records: the struct, its map entry and queue slot, the slice
	// headers' allocations rounded up.
	tplOverhead = 192
)

// template is a stored translation (see the top of this file). Immutable
// but for next and used, which its shard's mutex guards.
type template struct {
	next    *template // the next template of the same hash
	hash    uint64
	blob    []byte    // the key, then the code
	keyLen  uint32    //
	entry   uint32    // offset of the Call entry
	chain   uint32    // offset of the chained entry
	used    bool      // found since it was last at the head of the queue (second chance)
	exits   []exitRec // the translation's exit records (shared, read-only, with the translations installed from it)
	targets []uint64  // guest target of each linkable stub (stubLink.target, by exitRec.link)
}

func (t *template) key() []byte  { return t.blob[:t.keyLen] }
func (t *template) code() []byte { return t.blob[t.keyLen:] }

// bytes is the accounted size of t.
func (t *template) bytes() int64 {
	return int64(tplOverhead + len(t.blob) + 12*len(t.exits) + 8*len(t.targets))
}

type tplShard struct {
	mu    sync.Mutex
	m     map[uint64]*template // by hash
	queue []*template          // the stored templates, oldest first, from head
	head  int
	bytes int64
	seen  []uint32 // the filter of keys sighted once (hash tags)
	_     [64]byte // shards are locked by different goroutines
}

// tplStore is the template store of an Executor.
type tplStore struct {
	mode        ReuseMode
	storeSecond bool
	shardCap    int64
	seed        maphash.Seed
	bytes       atomic.Int64            // accounted bytes of the stored templates
	stored      atomic.Uint64           // templates ever stored (the persistent tier's writer: anything new since its last write?)
	disk        atomic.Pointer[tplDisk] // the persistent tier (tplfile.go); nil: none
	shards      [tplShards]tplShard
}

// newTplStore returns the store for cfg; nil: reuse is off.
func newTplStore(cfg ReuseConfig) *tplStore {
	if cfg.Mode == ReuseOff {
		return nil
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultReuseBytes
	}
	return &tplStore{mode: cfg.Mode, storeSecond: cfg.StoreSecond, shardCap: int64(cfg.MaxBytes) / tplShards, seed: maphash.MakeSeed()}
}

func (s *tplStore) hash(key []byte) uint64 { return maphash.Bytes(s.seed, key) }

// get returns the template of key (hash h); nil: none. The memory store
// first; then the persistent tier (tplfile.go), whose templates are handed
// out as they are, checked on every call, and never entered into the memory
// store.
func (s *tplStore) get(h uint64, key []byte) *template {
	if t := s.getMem(h, key); t != nil {
		return t
	}
	if d := s.disk.Load(); d != nil {
		return d.get(key)
	}
	return nil
}

// getMem returns the template of key (hash h) in the memory store; nil: none.
func (s *tplStore) getMem(h uint64, key []byte) *template {
	sh := &s.shards[h&(tplShards-1)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	for t := sh.m[h]; t != nil; t = t.next {
		if bytes.Equal(t.key(), key) {
			t.used = true
			return t
		}
	}
	return nil
}

// put offers the translation t of key (hash h), whose code (every stub
// unlinked) is code, to the store. It reports whether a template was stored
// and how many were evicted for it. A stored template is in the store when
// put returns: the evictions that make room for it never choose it.
func (s *tplStore) put(h uint64, key, code []byte, t *translation) (stored bool, evicted int) {
	sh := &s.shards[h&(tplShards-1)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if s.storeSecond {
		if sh.seen == nil {
			sh.seen = make([]uint32, 1<<tplSeenBits)
		}
		e := &sh.seen[h>>tplShardBits&(1<<tplSeenBits-1)]
		if tag := uint32(h>>32) | 1; *e != tag { // the first sighting
			*e = tag
			return false, 0
		}
	}
	for u := sh.m[h]; u != nil; u = u.next {
		if bytes.Equal(u.key(), key) { // another space stored it meanwhile
			return false, 0
		}
	}
	tpl := &template{hash: h, keyLen: uint32(len(key)), entry: uint32(t.entry - t.base), chain: uint32(t.chain - t.base), exits: t.exits}
	tpl.blob = make([]byte, len(key)+len(code))
	copy(tpl.blob, key)
	copy(tpl.blob[len(key):], code)
	if len(t.links) != 0 {
		tpl.targets = make([]uint64, len(t.links))
		for i := range t.links {
			tpl.targets[i] = t.links[i].target
		}
	}
	n := tpl.bytes()
	if n > s.shardCap {
		return false, 0
	}
	if sh.m == nil {
		sh.m = map[uint64]*template{}
	}
	// Room first, the new template last: it is entered only after the
	// evictions, so it can never be the victim of its own insertion (a shard
	// full of used templates would otherwise rotate once, clearing every used
	// bit, and then meet the newcomer as the first unused one). The loop ends:
	// every template passed once has used == false and goes at the second
	// pass, and with the queue empty sh.bytes is 0 and n alone fits.
	freed := int64(0)
	for sh.bytes+n > s.shardCap && sh.head < len(sh.queue) {
		u := sh.queue[sh.head]
		sh.queue[sh.head] = nil
		sh.head++
		if u.used {
			u.used = false
			sh.queue = append(sh.queue, u)
			continue
		}
		sh.unchain(u)
		sh.bytes -= u.bytes()
		freed += u.bytes()
		evicted++
	}
	tpl.next = sh.m[h]
	sh.m[h] = tpl
	sh.queue = append(sh.queue, tpl)
	sh.bytes += n
	if sh.head > 64 && sh.head > len(sh.queue)/2 {
		sh.queue = append(sh.queue[:0], sh.queue[sh.head:]...)
		sh.head = 0
	}
	s.bytes.Add(n - freed)
	s.stored.Add(1)
	return true, evicted
}

// unchain removes u from the map.
func (sh *tplShard) unchain(u *template) {
	if p := sh.m[u.hash]; p == u {
		if u.next == nil {
			delete(sh.m, u.hash)
		} else {
			sh.m[u.hash] = u.next
		}
	} else {
		for ; p.next != u; p = p.next {
		}
		p.next = u.next
	}
	u.next = nil
}

// appendKey appends the template key of a translation: Broken, count, the
// block's address and every field of every op (all of them: the plan and
// the translation are functions of these). The encoding is injective (the
// test's decoder reads it back): per op the kind, a mask of the one-byte
// fields that are not at their usual value (0, NoReg for Base and Idx)
// followed by those, and the addresses as differences where that is shorter.
func appendKey(dst []byte, ip uint64, ops []cpu.OpView, broken Broken, count bool) []byte {
	c := byte(0)
	if count {
		c = 1
	}
	dst = append(dst, byte(broken), c)
	dst = binary.AppendUvarint(dst, ip)
	dst = binary.AppendUvarint(dst, uint64(len(ops)))
	prev := ip
	for i := range ops {
		v := &ops[i]
		at := len(dst)
		dst = append(dst, byte(v.Kind), 0, 0)
		var m uint16
		for j, s := range [keySmall]uint8{v.Size, v.R, v.RM, v.RSh, v.RMSh, v.Base ^ cpu.NoReg, v.Idx ^ cpu.NoReg, v.Scale, v.Seg, v.Sub, v.Cnt, v.Pre, v.Extra} {
			if s != 0 {
				m |= 1 << j
				dst = append(dst, s)
			}
		}
		if v.Mem {
			m |= keyMem
		}
		if v.Ext {
			m |= keyExt
		}
		dst = binary.AppendVarint(dst, int64(v.IP-prev))
		dst = binary.AppendUvarint(dst, v.Next-v.IP)
		if rel := zigzag(v.Disp - v.Next); rel < v.Disp { // a branch target, a RIP-relative address
			m |= keyRel
			dst = binary.AppendUvarint(dst, rel)
		} else {
			dst = binary.AppendUvarint(dst, v.Disp)
		}
		dst = binary.AppendVarint(dst, int64(v.Imm))
		dst[at+1], dst[at+2] = byte(m), byte(m>>8)
		prev = v.Next
	}
	return dst
}

const (
	keySmall = 13 // one-byte fields under the mask
	keyMem   = 1 << 13
	keyExt   = 1 << 14
	keyRel   = 1 << 15 // Disp is stored as zigzag(Disp - Next)
)

func zigzag(d uint64) uint64 { return d<<1 ^ uint64(int64(d)>>63) }

// read copies the n bytes at addr (a live slot) into dst[:n].
func (a *Arena) read(addr uintptr, dst []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if !a.allocatedLocked(addr, len(dst)) {
		return fmt.Errorf("jit: read [%#x, +%d) outside the live slots", addr, len(dst))
	}
	copy(dst, a.mem[addr-a.base:])
	return nil
}

// reuseKey computes the template key of b into sp.key and returns the store
// and the key's hash; nil: reuse is off. It reads b's ops into the
// translator's scratch (as planBlock does) without planning them: a hit
// needs no plan.
func (sp *space) reuseKey(b *cpu.Block) (*tplStore, uint64) {
	st := sp.x.reuse.Load()
	if st == nil {
		return nil, 0
	}
	ops := resized(sp.tr.ops, b.Len())
	for i := range ops {
		ops[i] = b.Op(i)
	}
	sp.tr.ops = ops
	sp.key = appendKey(sp.key[:0], b.IP(), ops, sp.broken, sp.count)
	if sp.noFP { // the plan differs: bit 1 of the settings byte
		sp.key[1] |= 2
	}
	return st, st.hash(sp.key)
}

// install copies tpl into a new slot of sp's arena and returns its
// translation of b (not registered yet): what translate returns for a block
// of tpl's key. On an error nothing of it is left in the arena.
func (sp *space) install(tpl *template, b *cpu.Block) (*translation, error) {
	code := tpl.code()
	base, err := sp.ar.Alloc(len(code))
	if err != nil {
		return nil, err
	}
	if err := sp.ar.Write(base, len(code), func(d []byte) { copy(d, code) }); err != nil {
		if ferr := sp.ar.Free(base, len(code)); ferr != nil {
			panic(fmt.Sprintf("jit: free the slot of a failed install: %v", ferr))
		}
		return nil, err
	}
	t := &translation{b: b, entry: base + uintptr(tpl.entry), chain: base + uintptr(tpl.chain), base: base, size: len(code), exits: tpl.exits}
	if len(tpl.targets) != 0 {
		t.links = make([]stubLink, len(tpl.targets))
		for i := range t.exits {
			if r := &t.exits[i]; r.link != noLink {
				t.links[r.link] = stubLink{t: t, target: tpl.targets[r.link], off: r.off}
			}
		}
	}
	return t, nil
}

// capture offers the fresh translation t (not linked yet) to the store.
func (sp *space) capture(st *tplStore, h uint64, t *translation) {
	sp.code = resized(sp.code, t.size)
	if err := sp.ar.read(t.base, sp.code); err != nil {
		panic(fmt.Sprintf("jit: read back block %#x: %v", t.b.IP(), err))
	}
	stored, evicted := st.put(h, sp.key, sp.code, t)
	if stored {
		sp.x.tplStored.Add(1)
	}
	if evicted != 0 {
		sp.x.tplEvictions.Add(uint64(evicted))
	}
}

// verify (ReuseVerify) translates b again and panics unless the result is
// what install made of the template: the same bytes, entry offsets, exit
// records and links. The second translation's slot is freed again. When the
// arena has no room for it the block goes unchecked (counted).
func (sp *space) verify(t *translation, b *cpu.Block, p plan) {
	f, err := sp.tr.translate(sp.ar, sp.x.layout, &sp.x.lay, b, p, sp.broken, sp.count)
	if errors.Is(err, ErrArenaFull) {
		sp.x.tplUnverified.Add(1)
		return
	}
	if err != nil {
		panic(fmt.Sprintf("jit: template of block %#x: translating it again: %v", b.IP(), err))
	}
	bad := func(what string) {
		panic(fmt.Sprintf("jit: template of block %#x differs from its translation: %s", b.IP(), what))
	}
	if f.size != t.size || f.entry-f.base != t.entry-t.base || f.chain-f.base != t.chain-t.base {
		bad(fmt.Sprintf("size %d entry %d chain %d, translated %d %d %d", t.size, t.entry-t.base, t.chain-t.base, f.size, f.entry-f.base, f.chain-f.base))
	}
	got, want := make([]byte, t.size), make([]byte, f.size)
	if err := errors.Join(sp.ar.read(t.base, got), sp.ar.read(f.base, want)); err != nil {
		panic(fmt.Sprintf("jit: verify block %#x: %v", b.IP(), err))
	}
	if !bytes.Equal(got, want) {
		bad("code")
	}
	if !slices.Equal(t.exits, f.exits) {
		bad(fmt.Sprintf("exits %+v, translated %+v", t.exits, f.exits))
	}
	if len(t.links) != len(f.links) {
		bad("number of links")
	}
	for i := range t.links {
		if a, b := &t.links[i], &f.links[i]; a.t != t || a.linked != nil || a.target != b.target || a.off != b.off {
			bad(fmt.Sprintf("link %d", i))
		}
	}
	if err := sp.ar.Free(f.base, f.size); err != nil {
		panic(fmt.Sprintf("jit: free the verification of block %#x: %v", b.IP(), err))
	}
	sp.x.tplVerified.Add(1)
}

// ReuseInfo describes the template store of an executor (tests,
// measurements).
type ReuseInfo struct {
	Templates int   // stored now
	Bytes     int64 // their accounted bytes (key, code, records, tplOverhead each)
	KeyBytes  int64 // of those, the keys
	CodeBytes int64 // and the code
	Verified  uint64
	Unchecked uint64 // ReuseVerify: hits not checked because the arena was full
}

// ReuseInfo returns the state of x's template store.
func (x *Executor) ReuseInfo() (info ReuseInfo) {
	info.Verified, info.Unchecked = x.tplVerified.Load(), x.tplUnverified.Load()
	st := x.reuse.Load()
	if st == nil {
		return info
	}
	for i := range st.shards {
		sh := &st.shards[i]
		sh.mu.Lock()
		for _, t := range sh.queue[sh.head:] {
			info.Templates++
			info.Bytes += t.bytes()
			info.KeyBytes += int64(t.keyLen)
			info.CodeBytes += int64(len(t.blob)) - int64(t.keyLen)
		}
		sh.mu.Unlock()
	}
	return info
}

// TranslationCode returns the slot address, the offsets of the Call entry
// and the chained entry and a copy of the code of b's translation in the
// space of c's address space; ok is false when it has none (tests; call it
// on the goroutine that runs c).
func (x *Executor) TranslationCode(c *cpu.CPU, b *cpu.Block) (base uintptr, entry, chain int, code []byte, ok bool) {
	sp := x.spaceOf(c)
	t := sp.cache[b]
	if t == nil {
		return 0, 0, 0, nil, false
	}
	code = make([]byte, t.size)
	if err := sp.ar.read(t.base, code); err != nil {
		panic(err)
	}
	return t.base, int(t.entry - t.base), int(t.chain - t.base), code, true
}
