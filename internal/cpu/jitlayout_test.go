package cpu

import (
	"testing"
	"unsafe"

	"winemu/internal/mem"
)

// TestJITLayout writes through every offset of JITLayout into a heap CPU and
// checks that the intended field changed.
func TestJITLayout(t *testing.T) {
	l := JITLayout
	c := New(mem.New())
	p := unsafe.Pointer(c)
	w64 := func(off uintptr, v uint64) { *(*uint64)(unsafe.Add(p, off)) = v }
	w32 := func(off uintptr, v uint32) { *(*uint32)(unsafe.Add(p, off)) = v }
	w8 := func(off uintptr, v uint8) { *(*uint8)(unsafe.Add(p, off)) = v }

	u64 := map[string]uintptr{"RIP": l.RIP, "Flags": l.Flags, "FSBase": l.FSBase, "GSBase": l.GSBase, "IP0": l.IP0,
		"LFA": l.LFA, "LFB": l.LFB, "LFR": l.LFR, "LFCF": l.LFCF, "ExitBudget": l.ExitBudget, "ExitAux": l.ExitAux,
		"ExitLoads": l.ExitLoads, "ExitStores": l.ExitStores, "ExitIndTable": l.ExitIndTable, "ExitShared": l.ExitShared,
		"R": l.R, "X": l.X, "LoadTable": l.LoadTable, "StoreTable": l.StoreTable, "SharedTable": l.SharedTable}
	u32 := map[string]uintptr{"MXCSR": l.MXCSR, "ExitRetired": l.ExitRetired, "ExitOp": l.ExitOp, "ExitReason": l.ExitReason}
	u8 := map[string]uintptr{"LFKind": l.LFKind, "LFSz": l.LFSz, "LFOp": l.LFOp}
	seen := map[uintptr]string{}
	for _, m := range []struct {
		fields map[string]uintptr
		align  uintptr
	}{{u64, 8}, {u32, 4}, {u8, 1}} {
		for name, off := range m.fields {
			if off%m.align != 0 || off+m.align > l.Size {
				t.Errorf("%s: offset %d misaligned or out of range", name, off)
			}
			if o, dup := seen[off]; dup {
				t.Errorf("%s and %s share offset %d", name, o, off)
			}
			seen[off] = name
		}
	}
	if l.Size != unsafe.Sizeof(CPU{}) || l.CacheEntrySize != mem.CacheTables.EntrySize || l.CacheEntries != mem.CacheEntries ||
		l.StoreTable-l.LoadTable != uintptr(l.CacheEntries*l.CacheWays)*l.CacheEntrySize || l.CacheWays != mem.CacheWays || l.CacheEntries&(l.CacheEntries-1) != 0 ||
		l.SharedTable != unsafe.Offsetof(c.mc)+mem.CacheTables.Shared {
		t.Errorf("layout %+v", l)
	}
	if l.ExitBudget < unsafe.Offsetof(c.code) {
		t.Error("JIT exit fields are not after the existing fields")
	}

	for i := range 16 {
		w64(l.R+uintptr(i)*8, 0x100+uint64(i))
		w64(l.X+uintptr(i)*16, 0x200+uint64(i))
		w64(l.X+uintptr(i)*16+8, 0x300+uint64(i))
	}
	w64(l.RIP, 1)
	w64(l.Flags, 2)
	w32(l.MXCSR, 3)
	w64(l.FSBase, 4)
	w64(l.GSBase, 5)
	w64(l.IP0, 6)
	w8(l.LFKind, LazyShift)
	w8(l.LFSz, 4)
	w8(l.LFOp, 7)
	w64(l.LFA, 8)
	w64(l.LFB, 9)
	w64(l.LFR, 10)
	w64(l.LFCF, FlagCF)
	w64(l.ExitBudget, uint64(1<<63|11)) // negative
	w64(l.ExitAux, 12)
	w32(l.ExitRetired, 13)
	w32(l.ExitOp, 14)
	w32(l.ExitReason, uint32(ExitSlowPath))
	w64(l.ExitIndTable, 17)
	w64(l.LoadTable+5*l.CacheEntrySize+l.CacheTag, 15)
	w64(l.StoreTable+(uintptr(l.CacheEntries)-1)*l.CacheEntrySize+l.CacheTag, 16)

	for i := range 16 {
		if c.R[i] != 0x100+uint64(i) || c.X[i].Q(0) != 0x200+uint64(i) || c.X[i].Q(1) != 0x300+uint64(i) {
			t.Errorf("R/X[%d]: %#x %#x %#x", i, c.R[i], c.X[i].Q(0), c.X[i].Q(1))
		}
	}
	want := lazyFlags{kind: lfShift, sz: 4, op: 7, a: 8, b: 9, r: 10, cf: FlagCF}
	if c.RIP != 1 || c.Flags != 2 || c.MXCSR != 3 || c.FSBase != 4 || c.GSBase != 5 || c.IP0 != 6 || c.lf != want {
		t.Errorf("state %v mxcsr %d fs %d gs %d ip0 %d lf %+v", c, c.MXCSR, c.FSBase, c.GSBase, c.IP0, c.lf)
	}
	if c.JIT != (JITExit{Budget: -(1<<63 - 11), Aux: 12, Retired: 13, Op: 14, Reason: uint32(ExitSlowPath), IndTable: 17}) {
		t.Errorf("exit %+v", c.JIT)
	}
	// the cache tables: compare against the entries mem fills itself
	tag := func(tab uintptr, i int) uint64 {
		return *(*uint64)(unsafe.Add(p, tab+uintptr(i)*l.CacheEntrySize+l.CacheTag))
	}
	if tag(l.LoadTable, 5) != 15 || tag(l.StoreTable, l.CacheEntries-1) != 16 {
		t.Error("cache table offsets")
	}
}

// TestJITLayoutCache checks the cache table offsets against entries the
// CPU's own memory accesses fill.
func TestJITLayoutCache(t *testing.T) {
	l := JITLayout
	c := tMachine(t, EngineBlock, stop(), nil)
	a := uint64(tData + 0x1238)
	c.Mem.W64(a, 0) // materialise the chunk: the store that does so fills no store-table entry
	c.mc.W64(c.Mem, a, 0x1122334455667788)
	if c.mc.R64(c.Mem, a) != 0x1122334455667788 {
		t.Fatal("store/load")
	}
	p := unsafe.Pointer(c)
	i := mem.CacheIndex(a)
	for _, tab := range []uintptr{l.LoadTable, l.StoreTable} {
		e := unsafe.Add(p, tab+i*uintptr(l.CacheWays)*l.CacheEntrySize) // way 0 of the slot
		if tag := *(*uint64)(unsafe.Add(e, l.CacheTag)); tag != mem.CacheTag(a) {
			t.Fatalf("table at %d: tag %#x", tab, tag)
		}
		host := *(*unsafe.Pointer)(unsafe.Add(e, l.CacheChunk))
		if v := *(*uint64)(unsafe.Add(host, a&JITChunkMask)); v != 0x1122334455667788 {
			t.Fatalf("table at %d: value %#x", tab, v)
		}
	}
}

// TestLazyKinds pins the exported lazy-flag kinds to the internal ones and
// checks that a record written as documented materialises like aluL's.
func TestLazyKinds(t *testing.T) {
	if LazyNone != lfNone || LazyAdd != lfAdd || LazySub != lfSub || LazyLogic != lfLogic ||
		LazyInc != lfInc || LazyDec != lfDec || LazyShift != lfShift {
		t.Fatal("lazy kinds")
	}
	for _, tc := range []struct {
		op    uint8
		a, b  uint64
		sz    uint8
		write lazyFlags
	}{
		{0, 0xFF, 1, 1, lazyFlags{kind: LazyAdd, sz: 1, a: 0xFF, b: 1, r: 0}},
		{5, 0, 0x80000000, 4, lazyFlags{kind: LazySub, sz: 4, a: 0, b: 0x80000000, r: 0x80000000}},
		{6, 0x0F, 0xF1, 8, lazyFlags{kind: LazyLogic, sz: 8, r: 0xFE}},
	} {
		var x, y CPU
		x.Flags, y.Flags = 0x202, 0x202
		x.aluL(tc.op, tc.a, tc.b, tc.sz)
		y.lf = tc.write
		if x.lf != y.lf {
			t.Errorf("op %d: aluL record %+v, documented %+v", tc.op, x.lf, y.lf)
		}
		x.flags()
		y.flags()
		if x.Flags != y.Flags || y.lf.kind != LazyNone {
			t.Errorf("op %d: flags %#x / %#x", tc.op, x.Flags, y.Flags)
		}
	}
}
