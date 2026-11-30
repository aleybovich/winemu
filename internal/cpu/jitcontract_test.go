package cpu

import (
	"math/rand"
	"testing"
	"unsafe"
)

// TestJITExitLayout checks the exit fields against the rules of the emitters'
// ExitLayout.Validate (internal/jit, exit.go): Reason, Op and Retired are
// 4-byte fields stored with a 32-bit STR, Aux and Budget are 8-byte fields;
// each offset is a multiple of the field size, below 4096 times that size
// (one scaled-offset LDR/STR from the CPU pointer), and no two overlap.
func TestJITExitLayout(t *testing.T) {
	var c CPU
	if unsafe.Sizeof(c.JIT.Reason) != 4 || unsafe.Sizeof(c.JIT.Op) != 4 || unsafe.Sizeof(c.JIT.Retired) != 4 ||
		unsafe.Sizeof(c.JIT.Aux) != 8 || unsafe.Sizeof(c.JIT.Budget) != 8 {
		t.Fatalf("exit field widths: Reason %d Op %d Retired %d Aux %d Budget %d, want 4 4 4 8 8",
			unsafe.Sizeof(c.JIT.Reason), unsafe.Sizeof(c.JIT.Op), unsafe.Sizeof(c.JIT.Retired),
			unsafe.Sizeof(c.JIT.Aux), unsafe.Sizeof(c.JIT.Budget))
	}
	l := JITLayout
	type field struct {
		name      string
		off, size uintptr
	}
	fs := []field{{"Reason", l.ExitReason, 4}, {"Op", l.ExitOp, 4}, {"Retired", l.ExitRetired, 4},
		{"Aux", l.ExitAux, 8}, {"Budget", l.ExitBudget, 8}}
	for i, f := range fs {
		if int32(f.off) < 0 || uintptr(int32(f.off)) != f.off || f.off%f.size != 0 || f.off/f.size >= 4096 {
			t.Errorf("%s: offset %d must be a multiple of %d below %d", f.name, f.off, f.size, 4096*f.size)
		}
		for _, g := range fs[:i] {
			if f.off < g.off+g.size && g.off < f.off+f.size {
				t.Errorf("%s [%d,+%d) overlaps %s [%d,+%d)", f.name, f.off, f.size, g.name, g.off, g.size)
			}
		}
	}
	// a 32-bit store of Retired leaves nothing of the field stale
	c.JIT.Retired = ^c.JIT.Retired
	*(*uint32)(unsafe.Add(unsafe.Pointer(&c), l.ExitRetired)) = 7
	if c.JIT.Retired != 7 {
		t.Errorf("Retired after a 32-bit store of 7: %#x", c.JIT.Retired)
	}
}

// TestJITLayoutReach: everything generated code addresses is reachable from
// the CPU pointer with one scaled unsigned-offset load/store of its width
// (offset a multiple of the width and below 4096 times the width), and cache
// entries scale with a shift.
func TestJITLayoutReach(t *testing.T) {
	l := JITLayout
	for _, f := range []struct {
		name            string
		off, size, last uintptr // last: offset of the last element from off
	}{
		{"R", l.R, 8, 15 * 8}, {"RIP", l.RIP, 8, 0}, {"Flags", l.Flags, 8, 0}, {"X", l.X, 16, 15 * 16},
		{"MXCSR", l.MXCSR, 4, 0}, {"FSBase", l.FSBase, 8, 0}, {"GSBase", l.GSBase, 8, 0}, {"IP0", l.IP0, 8, 0},
		{"LFKind", l.LFKind, 1, 0}, {"LFSz", l.LFSz, 1, 0}, {"LFOp", l.LFOp, 1, 0},
		{"LFA", l.LFA, 8, 0}, {"LFB", l.LFB, 8, 0}, {"LFR", l.LFR, 8, 0}, {"LFCF", l.LFCF, 8, 0},
		{"ExitIndTable", l.ExitIndTable, 8, 0},
		{"LoadTable", l.LoadTable + l.CacheTag, 8, (uintptr(l.CacheEntries*l.CacheWays) - 1) * l.CacheEntrySize},
		{"LoadTable.chunk", l.LoadTable + l.CacheChunk, 8, (uintptr(l.CacheEntries*l.CacheWays) - 1) * l.CacheEntrySize},
		{"StoreTable", l.StoreTable + l.CacheTag, 8, (uintptr(l.CacheEntries*l.CacheWays) - 1) * l.CacheEntrySize},
		{"StoreTable.chunk", l.StoreTable + l.CacheChunk, 8, (uintptr(l.CacheEntries*l.CacheWays) - 1) * l.CacheEntrySize},
		{"SharedTable", l.SharedTable + l.CacheTag, 8, (uintptr(l.CacheEntries) - 1) * l.CacheEntrySize},
		{"SharedTable.chunk", l.SharedTable + l.CacheChunk, 8, (uintptr(l.CacheEntries) - 1) * l.CacheEntrySize},
		{"ExitShared", l.ExitShared, 8, 0},
	} {
		if f.off%f.size != 0 || (f.off+f.last)/f.size >= 4096 {
			t.Errorf("%s at %d (+%d): not reachable with one scaled %d-byte access", f.name, f.off, f.last, f.size)
		}
	}
	if l.CacheEntrySize != 16 || l.CacheTag != 0 || l.CacheChunk != 8 || l.CacheWays != 2 {
		t.Errorf("cache entry: size %d tag %d chunk %d; the inline path wants a 16-byte {tag, chunk} pair (slot << 5 for two ways, << 4 for the shared table)",
			l.CacheEntrySize, l.CacheTag, l.CacheChunk)
	}
}

// kindUnreachable lists the kinds the decoder never produces (dead handlers).
// opMovMR: mov r/m, r picks the 64/32-bit handlers by size and then
// opMovMR16/opMovMR8 for sizes 2 and 1, which leaves no size for the generic
// one (block_decode1.go, case 0x88).
var kindUnreachable = map[OpKind]bool{KindMovMR: true}

// TestOpKindReached: every kind is produced by the real decoder, by the fuzz
// corpus or by a hand-written instruction, except kindUnreachable, which a
// sweep of its opcodes confirms.
func TestOpKindReached(t *testing.T) {
	seen := map[OpKind]bool{}
	decode := func(code []byte) {
		c := tMachine(t, EngineBlock, cat(code, stop()), nil)
		b := c.decodeBlock(tCode)
		if b == nil {
			return
		}
		for j := range b.Len() {
			seen[b.Op(j).Kind] = true
		}
	}
	r := rand.New(rand.NewSource(7))
	for range 4000 {
		decode(fuzzCode(r))
	}
	for _, tc := range []struct {
		kind OpKind
		code []byte
	}{
		{KindMovMR64, []byte{0x48, 0x89, 0x14, 0xC8}}, // mov [rax+rcx*8], rdx
		{KindInc64R, []byte{0x48, 0xFF, 0xC0}},        // inc rax
		{KindDec64R, []byte{0x48, 0xFF, 0xC8}},        // dec rax
		{KindDec32R, []byte{0xFF, 0xC8}},              // dec eax
		{KindShr64RI, []byte{0x48, 0xC1, 0xE8, 0x03}}, // shr rax, 3
		// block_ops_sse.go
		{KindSseMovRR, []byte{0x0F, 0x28, 0xC1}},             // movaps xmm0, xmm1
		{KindSseMovLowRR, []byte{0xF2, 0x0F, 0x10, 0xC1}},    // movsd xmm0, xmm1
		{KindSseMovqRR, []byte{0xF3, 0x0F, 0x7E, 0xC1}},      // movq xmm0, xmm1
		{KindSseMovGX, []byte{0x66, 0x48, 0x0F, 0x6E, 0xC0}}, // movq xmm0, rax
		{KindSseMovXG, []byte{0x66, 0x0F, 0x7E, 0xC0}},       // movd eax, xmm0
		{KindSseLogicRR, []byte{0x0F, 0x57, 0xC0}},           // xorps xmm0, xmm0
		{KindSseLoad, []byte{0xF3, 0x0F, 0x6F, 0x03}},        // movdqu xmm0, [rbx]
		{KindSseStore, []byte{0x0F, 0x11, 0x03}},             // movups [rbx], xmm0
		// block_ops_sse2.go
		{KindSseArith, []byte{0xF2, 0x0F, 0x58, 0xC1}},        // addsd xmm0, xmm1
		{KindSseComis, []byte{0x66, 0x0F, 0x2E, 0xC1}},        // ucomisd xmm0, xmm1
		{KindSseCvtIF, []byte{0xF2, 0x48, 0x0F, 0x2A, 0xC0}},  // cvtsi2sd xmm0, rax
		{KindSseCvtFI, []byte{0xF2, 0x0F, 0x2C, 0xC1}},        // cvttsd2si eax, xmm1
		{KindSseCvt, []byte{0xF3, 0x0F, 0xE6, 0xC1}},          // cvtdq2pd xmm0, xmm1
		{KindSseInt, []byte{0x66, 0x0F, 0x60, 0xC1}},          // punpcklbw xmm0, xmm1
		{KindSsePmovmskb, []byte{0x66, 0x0F, 0xD7, 0xC1}},     // pmovmskb eax, xmm1
		{KindSseShuf, []byte{0x66, 0x0F, 0x70, 0xC1, 0x1B}},   // pshufd xmm0, xmm1, 0x1b
		{KindSseShiftI, []byte{0x66, 0x0F, 0x72, 0xD0, 0x05}}, // psrld xmm0, 5
		{KindSseLogicM, []byte{0x66, 0x0F, 0xEF, 0x03}},       // pxor xmm0, [rbx]
	} {
		c := tMachine(t, EngineBlock, cat(tc.code, stop()), nil)
		b := c.decodeBlock(tCode)
		if b == nil || b.Op(0).Kind != tc.kind {
			t.Errorf("% x: want kind %v, got block %v", tc.code, tc.kind, b)
			continue
		}
		seen[tc.kind] = true
	}
	// mov r/m, r in every prefix and ModRM form
	for _, pre := range [][]byte{nil, {0x66}, {0x48}, {0x66, 0x48}, {0x40}, {0x64}, {0x65}, {0x67}} {
		for _, opc := range []byte{0x88, 0x89} {
			for modrm := range 256 {
				decode(cat(pre, []byte{opc, byte(modrm), 0x24, 0, 0, 0, 0}))
			}
		}
	}
	for k := KindUnknown + 1; k < numKinds; k++ {
		if seen[k] == kindUnreachable[k] {
			t.Errorf("kind %v: produced by the decoder %v, listed unreachable %v", k, seen[k], kindUnreachable[k])
		}
	}
}

// TestBlockOpNoAlloc: the view is cheap enough to call per op.
func TestBlockOpNoAlloc(t *testing.T) {
	c := tMachine(t, EngineBlock, cat([]byte{0x48, 0x01, 0xC8}, stop()), nil) // add rax, rcx
	b := c.decodeBlock(tCode)
	var v OpView
	if n := testing.AllocsPerRun(100, func() { v = b.Op(0) }); n != 0 || v.Kind != KindAdd64RR {
		t.Errorf("Block.Op: %v allocations, kind %v", n, v.Kind)
	}
}

// docRecord builds a lazy-flag record from the rule documented at LazyNone
// (jitlayout.go) alone, as generated code would: only the fields the kind
// uses are written, the others keep whatever was there (junk).
func docRecord(kind, sz, op uint8, x, y, cfBefore uint64, junk lazyFlags) lazyFlags {
	m := uint64(1)<<(8*uint(sz)-1)<<1 - 1
	lf := junk
	lf.kind, lf.sz = kind, sz
	switch kind {
	case LazyAdd:
		lf.a, lf.b, lf.r = x&m, y&m, (x+y)&m
	case LazySub:
		lf.a, lf.b, lf.r = x&m, y&m, (x-y)&m
	case LazyLogic:
		lf.r = x & m
	case LazyInc:
		lf.a, lf.r, lf.cf = x&m, (x+1)&m, cfBefore
	case LazyDec:
		lf.a, lf.r, lf.cf = x&m, (x-1)&m, cfBefore
	case LazyShift:
		n := y & 31
		if sz == 8 {
			n = y & 63
		}
		a := x & m
		lf.op, lf.a, lf.b = op, a, n
		switch op {
		case 4, 6:
			lf.r = a << n & m
		case 5:
			lf.r = a >> n
		case 7:
			s := int64(a<<(64-8*uint(sz))) >> (64 - 8*uint(sz)) // sign-extend from sz
			lf.r = uint64(s>>n) & m
		}
	}
	return lf
}

// TestLazyRecordDoc: for every kind and size, a record written by the
// documented rule gives, through flags(), carry() and lcond(), exactly the
// RFLAGS of the reference helpers on the same operands, whatever the unused
// fields and the arithmetic bits of Flags hold.
func TestLazyRecordDoc(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	val := func() uint64 {
		switch r.Intn(6) {
		case 0:
			return uint64(r.Intn(3))
		case 1:
			return ^uint64(r.Intn(3))
		case 2:
			return uint64(1)<<uint(r.Intn(64)) - uint64(r.Intn(2))
		}
		return r.Uint64()
	}
	type form struct {
		kind, op uint8
	}
	forms := []form{{LazyAdd, 0}, {LazySub, 0}, {LazyLogic, 0}, {LazyInc, 0}, {LazyDec, 0},
		{LazyShift, 4}, {LazyShift, 5}, {LazyShift, 6}, {LazyShift, 7}}
	for _, f := range forms {
		for _, sz := range []uint8{1, 2, 4, 8} {
			for i := range 400 {
				x, y := val(), val()
				if f.kind == LazyShift {
					if y &= 63; sz != 8 {
						y &= 31
					}
					if y == 0 { // a zero count leaves the flags alone: no record is written
						y = 1
					}
				}
				before := 0x202 | r.Uint64()&arithFlags | FlagDF*uint64(r.Intn(2))
				// reference: the instruction's flag helper on the architectural flags
				var ref CPU
				ref.Flags = before
				switch f.kind {
				case LazyAdd:
					ref.add(x, y, 0, sz)
				case LazySub:
					ref.sub(x, y, 0, sz)
				case LazyLogic:
					ref.logic(x, sz)
				case LazyInc:
					ref.add(x, 1, 0, sz)
					ref.Flags = ref.Flags&^FlagCF | before&FlagCF
				case LazyDec:
					ref.sub(x, 1, 0, sz)
					ref.Flags = ref.Flags&^FlagCF | before&FlagCF
				case LazyShift:
					ref.shift(f.op, x, y, sz)
				}
				junk := lazyFlags{op: uint8(r.Intn(256)), a: r.Uint64(), b: r.Uint64(), r: r.Uint64(), cf: r.Uint64()}
				rec := docRecord(f.kind, sz, f.op, x, y, before&FlagCF, junk)
				// the arithmetic bits of Flags are stale while a record is pending
				stale := before&^arithFlags | r.Uint64()&arithFlags
				name := func() string {
					return "kind " + string('0'+rune(f.kind)) + " op " + string('0'+rune(f.op)) + " sz " + string('0'+rune(sz))
				}
				for cc := range uint8(16) {
					got := CPU{Flags: stale, lf: rec}
					if want := ref.cond(cc); got.lcond(cc) != want {
						t.Fatalf("%s case %d x %#x y %#x: lcond(%d) = %v, reference %v", name(), i, x, y, cc, !want, want)
					}
					if got.flags(); got.Flags != ref.Flags {
						t.Fatalf("%s case %d: flags after lcond(%d) %#x, reference %#x", name(), i, cc, got.Flags, ref.Flags)
					}
				}
				got := CPU{Flags: stale, lf: rec}
				if cf := got.carry(); cf != ref.Flags&FlagCF {
					t.Fatalf("%s case %d x %#x y %#x: carry %#x, reference flags %#x", name(), i, x, y, cf, ref.Flags)
				}
				got = CPU{Flags: stale, lf: rec}
				got.flags()
				if got.Flags != ref.Flags || got.lf.kind != LazyNone {
					t.Fatalf("%s case %d x %#x y %#x: flags %#x (kind %d), reference %#x", name(), i, x, y, got.Flags, got.lf.kind, ref.Flags)
				}
			}
		}
	}
}
