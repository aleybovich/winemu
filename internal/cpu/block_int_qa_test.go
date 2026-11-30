package cpu

import (
	"fmt"
	"testing"

	"winemu/internal/mem"
)

// QA tests of block_ops_int.go (plan J2e2).

// TestBlockIntQAPending: every kind of pending lazy record (add, sub, logic,
// inc, dec, shift) before each form, every flag read after it (intRead).
func TestBlockIntQAPending(t *testing.T) {
	pre := [][]byte{
		{0x48, 0x01, 0xD8},       // add rax, rbx
		{0x29, 0xD8},             // sub eax, ebx
		{0x48, 0x21, 0xDB},       // and rbx, rbx
		{0x66, 0x31, 0xDB},       // xor bx, bx
		{0x48, 0xFF, 0xC3},       // inc rbx
		{0xFF, 0xCB},             // dec ebx
		{0x48, 0xC1, 0xE3, 0x03}, // shl rbx, 3
		{0xD1, 0xFB},             // sar ebx, 1
		{0x00, 0xDF},             // add bh, bl
	}
	for fi, f := range intForms() {
		for pi, p := range pre {
			code := cat(p, f.code, intRead, stop())
			for i := range 3 {
				both(t, fmt.Sprintf("% x; %s (% x) case %d", p, f.name, f.code, i), code, intSetup(int64(fi*977+pi*31+i)), 100)
			}
		}
		if t.Failed() {
			return
		}
	}
}

// TestBlockIntQARipRel: RIP-relative operands (the immediate length given to
// the ModRM decoder shifts the address).
func TestBlockIntQARipRel(t *testing.T) {
	forms := []struct {
		name string
		code []byte // up to and including ModRM (mod 00, rm 101)
		imm  []byte
	}{
		{"bt [rip], 5", []byte{0x0F, 0xBA, 0x25}, []byte{5}},
		{"bts [rip], 33", []byte{0x48, 0x0F, 0xBA, 0x2D}, []byte{33}},
		{"btr16 [rip], 3", []byte{0x66, 0x0F, 0xBA, 0x35}, []byte{3}},
		{"lock btc [rip], 9", []byte{0xF0, 0x0F, 0xBA, 0x3D}, []byte{9}},
		{"bts [rip], edx", []byte{0x0F, 0xAB, 0x15}, nil},
		{"mul8 [rip]", []byte{0xF6, 0x25}, nil},
		{"imul [rip]", []byte{0x48, 0xF7, 0x2D}, nil},
		{"div [rip]", []byte{0xF7, 0x35}, nil},
		{"idiv16 [rip]", []byte{0x66, 0xF7, 0x3D}, nil},
		{"tzcnt eax, [rip]", []byte{0xF3, 0x0F, 0xBC, 0x05}, nil},
		{"popcnt rax, [rip]", []byte{0xF3, 0x48, 0x0F, 0xB8, 0x05}, nil},
		{"bsr eax, [rip]", []byte{0x0F, 0xBD, 0x05}, nil},
		{"movbe edx, [rip]", []byte{0x0F, 0x38, 0xF0, 0x15}, nil},
		{"movbe [rip], rdx", []byte{0x48, 0x0F, 0x38, 0xF1, 0x15}, nil},
		{"crc32 edx, byte [rip]", []byte{0xF2, 0x0F, 0x38, 0xF0, 0x15}, nil},
		{"crc32 rdx, qword [rip]", []byte{0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x15}, nil},
		{"cmpxchg [rip], edx", []byte{0x0F, 0xB1, 0x15}, nil},
		{"lock cmpxchg8 [rip], dh", []byte{0xF0, 0x0F, 0xB0, 0x35}, nil},
		{"xadd [rip], rdx", []byte{0x48, 0x0F, 0xC1, 0x15}, nil},
		{"lock xadd [rip], edx", []byte{0xF0, 0x0F, 0xC1, 0x15}, nil},
		{"xchg [rip], edx", []byte{0x87, 0x15}, nil},
		{"xchg8 [rip], dh", []byte{0x86, 0x35}, nil},
		{"lock add [rip], 0x11223344", []byte{0xF0, 0x81, 0x05}, []byte{0x44, 0x33, 0x22, 0x11}},
		{"lock sub16 [rip], 0x1122", []byte{0xF0, 0x66, 0x81, 0x2D}, []byte{0x22, 0x11}},
		{"lock or8 [rip], 7", []byte{0xF0, 0x80, 0x0D}, []byte{7}},
		{"lock xor [rip], edx", []byte{0xF0, 0x31, 0x15}, nil},
		{"lock not [rip]", []byte{0xF0, 0xF7, 0x15}, nil},
		{"lock neg8 [rip]", []byte{0xF0, 0xF6, 0x1D}, nil},
		{"lock inc [rip]", []byte{0xF0, 0xFF, 0x05}, nil},
		{"lock dec8 [rip]", []byte{0xF0, 0xFE, 0x0D}, nil},
	}
	for fi, f := range forms {
		n := uint64(len(intLazy) + len(f.code) + 4 + len(f.imm))
		disp := uint32(tData + 0x800 - (tCode + n))
		code := cat(intLazy, f.code, []byte{byte(disp), byte(disp >> 8), byte(disp >> 16), byte(disp >> 24)}, f.imm, intRead, stop())
		c := tMachine(t, EngineBlock, code, nil)
		if b := c.decodeBlock(tCode); b == nil || b.Len() < 3 || b.Op(1).Kind == KindFallback {
			t.Errorf("%s: decoded %v, want no fallback", f.name, b)
		}
		for i := range 20 {
			seed := int64(fi*100 + i)
			both(t, fmt.Sprintf("%s case %d", f.name, i), code, func(c *CPU) {
				intSetup(seed)(c)
				for a := uint64(tData + 0x7C0); a < tData+0x840; a += 8 { // distinct neighbours
					c.Mem.W64(a, c.Mem.R64(a)^a*0x9E3779B97F4A7C15)
				}
			}, 100)
		}
	}
}

// TestBlockIntQAPrefixes: prefix combinations (LOCK on forms that do not
// take it, LOCK with 67/segment/66/REP, mandatory prefixes in both orders),
// with and without a shared section mapped (step / stepShared).
func TestBlockIntQAPrefixes(t *testing.T) {
	const sharedAt = 0x10000000
	codes := [][]byte{
		{0xF0, 0x89, 0x16},                   // lock mov [rsi], edx
		{0xF0, 0x8B, 0x16},                   // lock mov edx, [rsi]
		{0xF0, 0x39, 0x16},                   // lock cmp [rsi], edx
		{0xF0, 0x03, 0x16},                   // lock add edx, [rsi]
		{0xF0, 0x83, 0x3E, 0x01},             // lock cmp [rsi], 1
		{0xF0, 0x01, 0xD1},                   // lock add ecx, edx
		{0xF0, 0x87, 0xD1},                   // lock xchg ecx, edx
		{0xF0, 0xF7, 0xD1},                   // lock not ecx
		{0xF0, 0xFF, 0xC1},                   // lock inc ecx
		{0xF0, 0x0F, 0xB1, 0xD1},             // lock cmpxchg ecx, edx
		{0xF0, 0x0F, 0xC1, 0xD1},             // lock xadd ecx, edx
		{0xF0, 0x0F, 0xAB, 0xD1},             // lock bts ecx, edx
		{0xF0, 0x0F, 0xBA, 0xE9, 0x03},       // lock bts ecx, 3
		{0xF0, 0x0F, 0xBA, 0x26, 0x03},       // lock bt [rsi], 3
		{0xF0, 0xF7, 0x26},                   // lock mul [rsi]
		{0xF0, 0xF7, 0x06, 1, 0, 0, 0},       // lock test [rsi], 1
		{0xF0, 0x0F, 0xC9},                   // lock bswap ecx
		{0xF0, 0xF3, 0x0F, 0xBC, 0x06},       // lock tzcnt eax, [rsi]
		{0xF0, 0x0F, 0x38, 0xF1, 0x16},       // lock movbe [rsi], edx
		{0xF0, 0xF2, 0x0F, 0x38, 0xF1, 0x16}, // lock crc32 edx, [rsi]
		{0xF0, 0x67, 0x01, 0x16},             // lock add [esi], edx
		{0x67, 0xF0, 0x01, 0x16},
		{0x67, 0x87, 0x16},             // xchg [esi], edx
		{0x67, 0x0F, 0xB1, 0x16},       // cmpxchg [esi], edx
		{0xF0, 0x65, 0x48, 0x01, 0x16}, // lock add gs:[rsi], rdx
		{0x65, 0xF0, 0x0F, 0xC1, 0x16}, // lock xadd gs:[rsi], edx
		{0x64, 0x87, 0x16},             // xchg fs:[rsi], edx
		{0x65, 0x0F, 0xB1, 0x16},       // cmpxchg gs:[rsi], edx
		{0x64, 0xF7, 0x36},             // div fs:[rsi]
		{0x65, 0x0F, 0xAB, 0x16},       // bts gs:[rsi], edx
		{0x64, 0xF3, 0x0F, 0xB8, 0x06}, // popcnt eax, fs:[rsi]
		{0x65, 0x0F, 0x38, 0xF0, 0x16}, // movbe edx, gs:[rsi]
		{0x2E, 0xF0, 0x3E, 0x01, 0x16}, // cs, lock, ds
		{0x66, 0xF0, 0x01, 0x16},       // lock add [rsi], dx
		{0xF0, 0x66, 0x01, 0x16},
		{0xF2, 0xF0, 0x01, 0x16},             // xacquire lock add
		{0xF0, 0xF3, 0x87, 0x16},             // lock xrelease xchg
		{0xF3, 0xF0, 0x48, 0x0F, 0xB1, 0x16}, // xrelease lock cmpxchg [rsi], rdx
		{0x48, 0xF0, 0x01, 0x16},             // REX before LOCK: opcode F0
		{0x66, 0xF3, 0x0F, 0xB8, 0xC1},       // popcnt ax, cx
		{0xF3, 0x66, 0x0F, 0xB8, 0xC1},
		{0xF2, 0x0F, 0xB8, 0xC1},             // F2: #UD
		{0xF2, 0xF3, 0x0F, 0xB8, 0xC1},       // popcnt
		{0xF3, 0xF2, 0x0F, 0xB8, 0xC1},       // #UD
		{0xF2, 0xF3, 0x0F, 0xBC, 0xC1},       // tzcnt
		{0xF3, 0xF2, 0x0F, 0xBC, 0xC1},       // bsf
		{0xF3, 0xF2, 0x0F, 0xBD, 0xC1},       // bsr
		{0x66, 0xF3, 0x48, 0x0F, 0xBD, 0xC1}, // lzcnt rax, rcx
		{0x66, 0xF2, 0x0F, 0x38, 0xF1, 0xD1}, // crc32 edx, cx
		{0xF2, 0x66, 0x0F, 0x38, 0xF1, 0x16}, // crc32 edx, word [rsi]
		{0x66, 0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xD1},
		{0x66, 0xF2, 0x0F, 0x38, 0xF0, 0xD1}, // crc32 edx, cl
		{0xF2, 0x44, 0x0F, 0x38, 0xF0, 0xCE}, // crc32 r9d, sil
		{0xF2, 0x41, 0x0F, 0x38, 0xF0, 0xD1}, // crc32 edx, r9b
		{0xF2, 0x4D, 0x0F, 0x38, 0xF1, 0xC9}, // crc32 r9, r9
		{0xF3, 0xF2, 0x0F, 0x38, 0xF1, 0x16}, // crc32
		{0xF2, 0xF3, 0x0F, 0x38, 0xF1, 0x16}, // movbe [rsi], edx
		{0xF3, 0x0F, 0x38, 0xF0, 0x16},       // movbe edx, [rsi]
		{0xF2, 0x0F, 0x38, 0xF0, 0xD5},       // crc32 edx, ch
		{0x66, 0x0F, 0x38, 0xF1, 0x16},       // movbe [rsi], dx
		{0x4C, 0x0F, 0x38, 0xF0, 0x0E},       // movbe r9, [rsi]
		{0x66, 0x0F, 0xC9},                   // bswap cx
		{0x66, 0x41, 0x0F, 0xC9},
		{0x4D, 0x87, 0xC9},       // xchg r9, r9
		{0x87, 0xC0},             // xchg eax, eax (zero-extends)
		{0x44, 0x86, 0xCC},       // xchg spl, r9b
		{0x40, 0x86, 0xE9},       // xchg cl, bpl
		{0x0F, 0xB1, 0xC0},       // cmpxchg eax, eax
		{0x0F, 0xB0, 0xE4},       // cmpxchg ah, ah
		{0x0F, 0xB1, 0xC9},       // cmpxchg ecx, ecx
		{0x48, 0x0F, 0xC1, 0xC0}, // xadd rax, rax
		{0x0F, 0xC0, 0xE0},       // xadd al, ah
		{0x0F, 0xC1, 0x06},       // xadd [rsi], eax
		{0x0F, 0xB1, 0x06},       // cmpxchg [rsi], eax
		{0x0F, 0xBC, 0xC9},       // bsf ecx, ecx
		{0x0F, 0xA3, 0xC9},       // bt ecx, ecx
		{0x48, 0x0F, 0xBB, 0xD2}, // btc rdx, rdx
		{0x4C, 0x0F, 0xAB, 0x0E}, // bts [rsi], r9
		{0xF6, 0xE4},             // mul ah
		{0x40, 0xF6, 0xEE},       // imul sil
		{0x41, 0xF6, 0xF1},       // div r9b
		{0x49, 0xF7, 0xE9},       // imul r9
		{0x66, 0xF7, 0xE2},       // mul dx
		{0xF7, 0xE2},             // mul edx
		{0xF7, 0xF8},             // idiv eax
		{0x66, 0xF7, 0xF2},       // div dx
		{0xF6, 0xF4},             // div ah
	}
	for ci, code := range codes {
		full := cat(intLazy, code, intRead, stop())
		for _, shared := range []bool{false, true} {
			for i := range 12 {
				seed := int64(ci*50 + i)
				onShared := shared && i%3 == 0
				setup := func(c *CPU) {
					if shared {
						s := mem.NewSection(mem.ChunkSize)
						if _, err := c.Mem.MapSection(sharedAt, s, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
							t.Fatal(err)
						}
					}
					intSetup(seed)(c)
					c.FSBase, c.GSBase = 0x100, 0x208
					if onShared {
						c.R[RSI] = sharedAt + 0x40
						for a := uint64(sharedAt); a < sharedAt+0x400; a += 8 {
							c.Mem.W64(a, c.R[R9]+a)
						}
					}
					if i%4 == 1 {
						c.R[RSI] &= 0xFFFFFFFF
						c.R[RSI] |= 0x7 << 32 // 67: the address wraps to 32 bits
					}
				}
				name := fmt.Sprintf("% x shared=%v case %d", code, shared, i)
				both(t, name, full, setup, 100)
				if onShared {
					qaSharedSame(t, name, full, setup, sharedAt, 0x400)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
}

// qaSharedSame compares the shared region after a run on every engine.
func qaSharedSame(t *testing.T, name string, code []byte, setup func(c *CPU), at uint64, n int) {
	t.Helper()
	var ref []byte
	for _, eng := range []Engine{EngineInterp, EngineBlock, EngineCheck} {
		c := tMachine(t, eng, code, setup)
		runOutcome(c, 100)
		got := c.Mem.ReadBytes(at, n)
		if ref == nil {
			ref = got
		} else if string(got) != string(ref) {
			t.Errorf("%s (engine %v): shared memory differs from the reference", name, eng)
		}
	}
}

// TestBlockIntQACheckerShared: under the checker a locked op on shared
// memory runs exactly once (never replayed on the reference), also when a
// second address space maps the same section; on private memory in a
// shared-mode slice it is compared as usual.
func TestBlockIntQACheckerShared(t *testing.T) {
	const sharedAt = 0x10000000
	code := cat(
		[]byte{0x48, 0xFF, 0xC3},                         // inc rbx (private work before, replayed)
		[]byte{0xF0, 0x48, 0xFF, 0x06},                   // lock inc qword [rsi]
		[]byte{0xF0, 0x48, 0x0F, 0xC1, 0x16},             // lock xadd [rsi], rdx
		[]byte{0x48, 0x87, 0x4E, 0x08},                   // xchg [rsi+8], rcx
		[]byte{0xF0, 0x48, 0x0F, 0xB1, 0x7E, 0x10},       // lock cmpxchg [rsi+16], rdi
		[]byte{0xF0, 0x48, 0x83, 0x46, 0x18, 0x05},       // lock add qword [rsi+24], 5
		[]byte{0xF0, 0x48, 0x0F, 0xBA, 0x6E, 0x20, 0x07}, // lock bts qword [rsi+32], 7
		[]byte{0xF0, 0x48, 0xF7, 0x5E, 0x28},             // lock neg qword [rsi+40]
		[]byte{0xF0, 0x48, 0xF7, 0x56, 0x30},             // lock not qword [rsi+48]
		intRead, stop())
	for _, onShared := range []bool{false, true} {
		for _, eng := range []Engine{EngineInterp, EngineBlock, EngineCheck} {
			sec := mem.NewSection(mem.ChunkSize)
			other := mem.New() // a second address space on the same section
			if _, err := other.MapSection(0x20000000, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
				t.Fatal(err)
			}
			c := tMachine(t, eng, code, func(c *CPU) {
				if _, err := c.Mem.MapSection(sharedAt, sec, 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
					t.Fatal(err)
				}
				c.R[RSI] = tData + 0x100
				if onShared {
					c.R[RSI] = sharedAt + 0x100
				}
				c.R[RDX], c.R[RCX], c.R[RDI], c.R[RAX] = 0x1000, 0x77, 0x99, 0
				c.Mem.W64(c.R[RSI], 10)
				c.Mem.W64(c.R[RSI]+0x28, 3)
			})
			o := runOutcome(c, 100)
			if !o.stopped || o.panicked != "" {
				t.Fatalf("engine %v onShared=%v: %+v", eng, onShared, o.panicked)
			}
			m := c.Mem
			want := []uint64{10 + 1 + 0x1000, 0x77, 0x99, 5, 0x80, ^uint64(2), ^uint64(0)}
			for i, w := range want {
				if got := m.R64(c.R[RSI] + uint64(i)*8); got != w {
					t.Errorf("engine %v onShared=%v: word %d = %#x, want %#x", eng, onShared, i, got, w)
				}
				if onShared {
					if got := other.R64(0x20000100 + uint64(i)*8); got != w {
						t.Errorf("engine %v: other address space word %d = %#x, want %#x", eng, i, got, w)
					}
				}
			}
			if c.R[RBX] != 1 || c.R[RDX] != 11 || c.R[RCX] != 0 {
				t.Errorf("engine %v onShared=%v: rbx=%d rdx=%d rcx=%d", eng, onShared, c.R[RBX], c.R[RDX], c.R[RCX])
			}
		}
	}
}

// TestBlockIntQALockedLeavesBlock: a locked op is a fallback (the reference
// runs it through execLocked and the block is left, RIP after the
// instruction) exactly when the slice is in shared mode; otherwise it is the
// plain op and the block continues.
func TestBlockIntQALockedLeavesBlock(t *testing.T) {
	for _, f := range intForms() {
		if f.kind < KindXchgRM {
			continue
		}
		for _, shared := range []bool{false, true} {
			code := cat(intLazy, f.code, intRead, stop())
			c := tMachine(t, EngineBlock, code, func(c *CPU) { c.R[RSI] = tData + 0x800 })
			b := c.decodeBlock(tCode)
			if b == nil || len(b.ops) < 3 || b.ops[1].ext {
				t.Fatalf("%s: decoded %v", f.name, b)
			}
			o := &b.ops[1]
			c.sharedSlice = shared
			c.RIP = 0
			if left := o.fn(c, o); left != shared {
				t.Errorf("%s shared=%v: left the block: %v", f.name, shared, left)
			}
			if shared && c.RIP != o.next {
				t.Errorf("%s: RIP %#x after the reference step, want %#x", f.name, c.RIP, o.next)
			}
		}
	}
}
