package cpu

import (
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/mem"
)

// Tests of block_ops_int.go: every form against the reference (both) with
// boundary operands, a lazy flag record pending before the op and the flags
// read after it, and a decode check that the op no longer ends the block.

var intVals = []uint64{
	0, 1, 2, 3, 7, 0x7F, 0x80, 0x81, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
	0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
	0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFF80000000, 0xFFFFFFFFFFFF8000, 0xFFFFFFFFFFFFFF80,
	0x123456789ABCDEF0, 31, 32, 63, 64, 0xFFFFFFFFFFFFFFC0,
}

// intForm is one instruction; operands: RCX/CH register, [RSI] memory,
// RDX/DL second register, RAX/RDX implicit.
type intForm struct {
	name string
	code []byte
	kind OpKind
}

func sizePre(sz int) []byte {
	switch sz {
	case 2:
		return []byte{0x66}
	case 8:
		return []byte{0x48}
	}
	return nil
}

func intForms() []intForm {
	var fs []intForm
	add := func(name string, kind OpKind, parts ...[]byte) {
		fs = append(fs, intForm{name, cat(parts...), kind})
	}
	for sub := byte(4); sub <= 7; sub++ {
		n := [...]string{"mul", "imul", "div", "idiv"}[sub-4]
		add(n+"8 cl", KindMulDivR, []byte{0xF6, 0xC0 | sub<<3 | 1})
		add(n+"8 ch", KindMulDivR, []byte{0xF6, 0xC0 | sub<<3 | 5})
		add(n+"8 [rsi]", KindMulDivM, []byte{0xF6, sub<<3 | 6})
		for _, sz := range []int{2, 4, 8} {
			add(fmt.Sprintf("%s%d rcx", n, sz*8), KindMulDivR, sizePre(sz), []byte{0xF7, 0xC0 | sub<<3 | 1})
			add(fmt.Sprintf("%s%d [rsi]", n, sz*8), KindMulDivM, sizePre(sz), []byte{0xF7, sub<<3 | 6})
		}
	}
	for _, sz := range []int{2, 4, 8} {
		p := sizePre(sz)
		for i, opc := range []byte{0xA3, 0xAB, 0xB3, 0xBB} {
			n := [...]string{"bt", "bts", "btr", "btc"}[i]
			add(fmt.Sprintf("%s%d rcx,rdx", n, sz*8), KindBtRR, p, []byte{0x0F, opc, 0xD1})
			add(fmt.Sprintf("%s%d [rsi],rdx", n, sz*8), KindBtMR, p, []byte{0x0F, opc, 0x16})
			for _, imm := range []byte{0, 1, 7, 15, 31, 32, 63, 64, 200} {
				r := byte(4 + i)
				add(fmt.Sprintf("%s%d rcx,%d", n, sz*8, imm), KindBtRI, p, []byte{0x0F, 0xBA, 0xC0 | r<<3 | 1, imm})
				add(fmt.Sprintf("%s%d [rsi],%d", n, sz*8, imm), KindBtMI, p, []byte{0x0F, 0xBA, r<<3 | 6, imm})
			}
		}
		for _, f := range []struct {
			n   string
			pre []byte
			opc byte
		}{{"bsf", nil, 0xBC}, {"bsr", nil, 0xBD}, {"tzcnt", []byte{0xF3}, 0xBC}, {"lzcnt", []byte{0xF3}, 0xBD},
			{"popcnt", []byte{0xF3}, 0xB8}, {"bsf(f2)", []byte{0xF2}, 0xBC}} {
			add(fmt.Sprintf("%s%d rax,rcx", f.n, sz*8), KindBitScanR, f.pre, p, []byte{0x0F, f.opc, 0xC1})
			add(fmt.Sprintf("%s%d rax,[rsi]", f.n, sz*8), KindBitScanM, f.pre, p, []byte{0x0F, f.opc, 0x06})
		}
		add(fmt.Sprintf("bswap%d rcx", sz*8), KindBswap, p, []byte{0x0F, 0xC9})
		rex := []byte{0x41}
		if sz == 8 {
			rex = []byte{0x49}
		} else if sz == 2 {
			rex = []byte{0x66, 0x41}
		}
		add(fmt.Sprintf("bswap%d r9", sz*8), KindBswap, rex, []byte{0x0F, 0xC9})
		add(fmt.Sprintf("xchg%d rcx,rdx", sz*8), KindXchgRR, p, []byte{0x87, 0xD1})
		add(fmt.Sprintf("xchg%d [rsi],rdx", sz*8), KindXchgRM, p, []byte{0x87, 0x16})
		add(fmt.Sprintf("movbe%d rdx,[rsi]", sz*8), KindMovbeRM, p, []byte{0x0F, 0x38, 0xF0, 0x16})
		add(fmt.Sprintf("movbe%d [rsi],rdx", sz*8), KindMovbeMR, p, []byte{0x0F, 0x38, 0xF1, 0x16})
		add(fmt.Sprintf("crc32 edx,%d rcx", sz*8), KindCrc32R, []byte{0xF2}, p, []byte{0x0F, 0x38, 0xF1, 0xD1})
		add(fmt.Sprintf("crc32 edx,%d [rsi]", sz*8), KindCrc32M, []byte{0xF2}, p, []byte{0x0F, 0x38, 0xF1, 0x16})
		add(fmt.Sprintf("cmpxchg%d rcx,rdx", sz*8), KindCmpxchgRR, p, []byte{0x0F, 0xB1, 0xD1})
		add(fmt.Sprintf("cmpxchg%d [rsi],rdx", sz*8), KindCmpxchgM, p, []byte{0x0F, 0xB1, 0x16})
		add(fmt.Sprintf("xadd%d rcx,rdx", sz*8), KindXaddRR, p, []byte{0x0F, 0xC1, 0xD1})
		add(fmt.Sprintf("xadd%d rdx,rdx", sz*8), KindXaddRR, p, []byte{0x0F, 0xC1, 0xD2})
		add(fmt.Sprintf("xadd%d [rsi],rdx", sz*8), KindXaddM, p, []byte{0x0F, 0xC1, 0x16})
		add(fmt.Sprintf("lock add%d [rsi],rdx", sz*8), KindLockAluMR, []byte{0xF0}, p, []byte{0x01, 0x16})
		add(fmt.Sprintf("lock sbb%d [rsi],rdx", sz*8), KindLockAluMR, []byte{0xF0}, p, []byte{0x19, 0x16})
		add(fmt.Sprintf("lock or%d [rsi],7", sz*8), KindLockAluMI, []byte{0xF0}, p, []byte{0x83, 0x0E, 7})
		add(fmt.Sprintf("lock not%d [rsi]", sz*8), KindLockNotM, []byte{0xF0}, p, []byte{0xF7, 0x16})
		add(fmt.Sprintf("lock neg%d [rsi]", sz*8), KindLockNegM, []byte{0xF0}, p, []byte{0xF7, 0x1E})
		add(fmt.Sprintf("lock inc%d [rsi]", sz*8), KindLockIncDecM, []byte{0xF0}, p, []byte{0xFF, 0x06})
		add(fmt.Sprintf("lock dec%d [rsi]", sz*8), KindLockIncDecM, []byte{0xF0}, p, []byte{0xFF, 0x0E})
		add(fmt.Sprintf("lock bts%d [rsi],rdx", sz*8), KindLockBtMR, []byte{0xF0}, p, []byte{0x0F, 0xAB, 0x16})
		add(fmt.Sprintf("lock btr%d [rsi],33", sz*8), KindLockBtMI, []byte{0xF0}, p, []byte{0x0F, 0xBA, 0x36, 33})
		add(fmt.Sprintf("lock cmpxchg%d [rsi],rdx", sz*8), KindLockCmpxchgM, []byte{0xF0}, p, []byte{0x0F, 0xB1, 0x16})
		add(fmt.Sprintf("lock xadd%d [rsi],rdx", sz*8), KindLockXaddM, []byte{0xF0}, p, []byte{0x0F, 0xC1, 0x16})
		add(fmt.Sprintf("lock xchg%d [rsi],rdx", sz*8), KindXchgRM, []byte{0xF0}, p, []byte{0x87, 0x16})
	}
	// byte forms with high-byte registers (no REX) and REX byte registers
	add("xchg8 ch,dl", KindXchgRR, []byte{0x86, 0xD5})
	add("xchg8 [rsi],dh", KindXchgRM, []byte{0x86, 0x36})
	add("crc32 edx,8 ch", KindCrc32R, []byte{0xF2, 0x0F, 0x38, 0xF0, 0xD5})
	add("crc32 rdx,8 bpl", KindCrc32R, []byte{0xF2, 0x48, 0x0F, 0x38, 0xF0, 0xD5})
	add("crc32 edx,8 [rsi]", KindCrc32M, []byte{0xF2, 0x0F, 0x38, 0xF0, 0x16})
	add("cmpxchg8 ch,dl", KindCmpxchgRR, []byte{0x0F, 0xB0, 0xD5})
	add("cmpxchg8 [rsi],dh", KindCmpxchgM, []byte{0x0F, 0xB0, 0x36})
	add("xadd8 ch,dh", KindXaddRR, []byte{0x0F, 0xC0, 0xF5})
	add("xadd8 [rsi],dl", KindXaddM, []byte{0x0F, 0xC0, 0x16})
	add("lock xadd8 [rsi],dh", KindLockXaddM, []byte{0xF0, 0x0F, 0xC0, 0x36})
	add("lock and8 [rsi],ch", KindLockAluMR, []byte{0xF0, 0x20, 0x2E})
	add("lock sub8 [rsi],5", KindLockAluMI, []byte{0xF0, 0x80, 0x2E, 5})
	add("lock dec8 [rsi]", KindLockIncDecM, []byte{0xF0, 0xFE, 0x0E})
	add("lock not8 [rsi]", KindLockNotM, []byte{0xF0, 0xF6, 0x16})
	add("lock neg8 [rsi+rdi*2+9]", KindLockNegM, []byte{0xF0, 0xF6, 0x5C, 0x7E, 0x09})
	return fs
}

// intSetup draws registers, flags and the [RSI] operand from intVals.
func intSetup(seed int64) func(c *CPU) {
	return func(c *CPU) {
		r := rand.New(rand.NewSource(seed))
		v := func() uint64 {
			if r.Intn(4) == 0 {
				return r.Uint64() >> uint(r.Intn(64))
			}
			return intVals[r.Intn(len(intVals))]
		}
		for _, i := range []int{RAX, RBX, RCX, RDX, RDI, R9} {
			c.R[i] = v()
		}
		if r.Intn(3) == 0 {
			c.R[RAX] = c.R[RCX] // cmpxchg: equal
		}
		if r.Intn(4) == 0 {
			c.R[RDX] &= 0xFF // bit offsets near the operand
		}
		if r.Intn(8) == 0 {
			c.R[RDX] = -c.R[RDX] & 0x3FF // negative memory bit offsets
		}
		c.R[RDI] &= 0x7
		c.R[RSI] = tData + 0x800
		switch r.Intn(10) {
		case 0:
			c.R[RSI] = tData + mem.ChunkSize - uint64(1+r.Intn(8)) // the operand may cross into unmapped memory
		case 1:
			c.R[RSI] = tData + mem.ChunkSize + 0x40 // unmapped
		}
		c.Flags = 0x202 | uint64(r.Intn(1<<12))&arithFlags
		for a := uint64(tData); a < tData+0x1000; a += 8 {
			c.Mem.W64(a, v())
		}
		if c.R[RSI] < tData+mem.ChunkSize-8 {
			c.Mem.W64(c.R[RSI], v())
		}
	}
}

var (
	intLazy = []byte{0x48, 0x39, 0xD8} // cmp rax, rbx: a lazy record pending before the op
	intRead = []byte{
		0x41, 0x0F, 0x92, 0xC0, // setb r8b (block ops on the lazy record)
		0x41, 0x0F, 0x94, 0xC2, // sete r10b
		0x41, 0x0F, 0x98, 0xC3, // sets r11b
		0x41, 0x0F, 0x9A, 0xC4, // setp r12b
		0x41, 0x0F, 0x90, 0xC5, // seto r13b
		0x72, 0x00, // jb +0
		0x9C, // pushfq (a fallback: every flag, materialised)
	}
)

func TestBlockIntForms(t *testing.T) {
	for fi, f := range intForms() {
		code := cat(intLazy, f.code, intRead, stop())
		c := tMachine(t, EngineBlock, code, nil)
		b := c.decodeBlock(tCode)
		if b == nil || b.Len() < 3 || b.Op(1).Kind != f.kind || b.Op(2).IP != tCode+uint64(len(intLazy)+len(f.code)) {
			t.Errorf("%s: decoded %v, want op 1 of kind %v continuing the block", f.name, b, f.kind)
			continue
		}
		for i := range 40 {
			both(t, fmt.Sprintf("%s (% x) case %d", f.name, f.code, i), code, intSetup(int64(fi*1000+i)), 100)
		}
		// without a pending record (flags from setup)
		both(t, f.name+" eager flags", cat(f.code, intRead, stop()), intSetup(int64(fi)), 100)
		if t.Failed() {
			return
		}
	}
}

// TestBlockDivFaults: divide error and quotient overflow raise the
// reference's exception with untouched state, also with lazy flags pending.
func TestBlockDivFaults(t *testing.T) {
	type tc struct {
		name     string
		code     []byte
		rax, rdx uint64
		rcx      uint64
		exc      uint32
	}
	cases := []tc{
		{"div8 by 0", []byte{0xF6, 0xF1}, 0x1234, 0, 0, ExcIntDivZero},
		{"div8 overflow", []byte{0xF6, 0xF1}, 0x0100, 0, 1, ExcIntOverflow},
		{"div8 ch overflow", []byte{0xF6, 0xF5}, 0xFFFF, 0, 0x0F00, ExcIntOverflow},
		{"idiv8 -128/-1", []byte{0xF6, 0xF9}, 0xFF80, 0, 0xFF, ExcIntOverflow},
		{"idiv8 128/1", []byte{0xF6, 0xF9}, 0x0080, 0, 1, ExcIntOverflow},
		{"div16 overflow", []byte{0x66, 0xF7, 0xF1}, 0, 5, 5, ExcIntOverflow},
		{"idiv16 min/-1", []byte{0x66, 0xF7, 0xF9}, 0x0000, 0x8000, 0xFFFF, ExcIntOverflow},
		{"div32 by 0", []byte{0xF7, 0xF1}, 1, 0, 0xFFFFFFFF00000000, ExcIntDivZero},
		{"div32 hi>=d", []byte{0xF7, 0xF1}, 0, 7, 7, ExcIntOverflow},
		{"idiv32 min/-1", []byte{0xF7, 0xF9}, 0, 0x80000000, 0xFFFFFFFF, ExcIntOverflow},
		{"div64 hi>=d", []byte{0x48, 0xF7, 0xF1}, 0, 3, 3, ExcIntOverflow},
		{"idiv64 min/-1", []byte{0x48, 0xF7, 0xF9}, 0, 0x8000000000000000, ^uint64(0), ExcIntOverflow},
		{"idiv64 by 0", []byte{0x48, 0xF7, 0xF9}, 5, 5, 0, ExcIntDivZero},
	}
	for _, x := range cases {
		code := cat(intLazy, x.code, intRead, stop())
		setup := func(c *CPU) {
			c.R[RAX], c.R[RDX], c.R[RCX], c.R[RBX] = x.rax, x.rdx, x.rcx, 1
		}
		o := both(t, x.name, code, setup, 100)
		if o.panicked != "exception" || o.excCode != x.exc || o.excAddr != tCode+uint64(len(intLazy)) {
			t.Errorf("%s: reference outcome %q code %#x at %#x, want exception %#x", x.name, o.panicked, o.excCode, o.excAddr, x.exc)
		}
	}
}

// TestBlockIntUnchanged: forms the reference treats as #UD (or that need a
// prefix the block engine does not take) stay fallbacks.
func TestBlockIntUnchanged(t *testing.T) {
	for _, code := range [][]byte{
		{0x0F, 0xB8, 0xC1},            // popcnt without F3: #UD
		{0x0F, 0x38, 0xF0, 0xC1},      // movbe register form: #UD
		{0x0F, 0xBA, 0xE1 &^ 0x20, 1}, // 0F BA /0: #UD
		{0xF0, 0x01, 0xC1},            // lock add r, r
		{0xF0, 0x39, 0x06},            // lock cmp [rsi], eax
		{0xF0, 0x0F, 0xA3, 0x16},      // lock bt [rsi], edx
		{0x67, 0xF7, 0x36},            // div [esi]
	} {
		c := tMachine(t, EngineBlock, cat(code, stop()), nil)
		if b := c.decodeBlock(tCode); b == nil || b.Op(0).Kind != KindFallback {
			t.Errorf("% x: decoded %v, want a fallback", code, b)
		}
		both(t, fmt.Sprintf("% x", code), cat(code, stop()), intSetup(1), 10)
	}
}

// TestBlockLockSharedMode: LOCK-prefixed forms and XCHG r,m run as plain ops
// when no shared section is mapped and as the reference (stepShared /
// execLocked) when one is, on private and on shared memory.
func TestBlockLockSharedMode(t *testing.T) {
	const sharedAt = 0x10000000
	for fi, f := range intForms() {
		if f.kind < KindXchgRM {
			continue
		}
		code := cat(intLazy, f.code, intRead, stop())
		for _, shared := range []bool{false, true} {
			for _, onShared := range []bool{false, true} {
				if onShared && !shared {
					continue
				}
				for i := range 8 {
					seed := int64(fi*100 + i)
					setup := func(c *CPU) {
						if shared {
							s := mem.NewSection(mem.ChunkSize)
							if _, err := c.Mem.MapSection(sharedAt, s, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
								t.Fatal(err)
							}
						}
						intSetup(seed)(c)
						if onShared {
							c.R[RSI] = sharedAt + 0x40
							c.Mem.W64(c.R[RSI], c.R[R9])
						}
					}
					name := fmt.Sprintf("%s shared=%v onShared=%v case %d", f.name, shared, onShared, i)
					both(t, name, code, setup, 100)
					// both compares the private data region; compare the shared word too
					var got [2]uint64
					for k, eng := range []Engine{EngineInterp, EngineBlock} {
						c := tMachine(t, eng, code, setup)
						if c.Mem.HasShared() != shared {
							t.Fatalf("%s: HasShared %v", name, c.Mem.HasShared())
						}
						runOutcome(c, 100)
						if shared {
							got[k] = c.Mem.R64(sharedAt + 0x40)
						}
					}
					if got[0] != got[1] {
						t.Errorf("%s: shared word %#x/%#x", name, got[0], got[1])
					}
				}
			}
		}
		if t.Failed() {
			return
		}
	}
}
