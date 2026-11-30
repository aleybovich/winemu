package cpu_test

// Tests of probe reuse (MA1, internal/jit/reuse.go): several accesses of a
// block through one base register share the lookup of the first. Every
// block is compared with the reference directly (cpu.CompareDirect: normal
// fast writes, so native stores run) and under checkjit, with the base
// inside a chunk, at both chunk ends (the later accesses cross into the
// neighbour chunk, straddle the end, or leave mapped memory), in way 0 and
// way 1, with only one of the two tables filled, on shared-section memory
// and on the block's own code.

import (
	"math/rand"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

const (
	tBelow = cpu.TData - 0x10000 // mapped by reuseNeighbours
	tAbove = cpu.TData + 0x10000
	tAlias = cpu.TData ^ 1<<28 // chunks of TData's slot (reuseAliases)
	tAlia2 = cpu.TData ^ 1<<29
)

// mapped reports whether a region starts at a.
func mapped(c *cpu.CPU, a uint64) bool {
	for _, r := range c.Mem.Regions() {
		if r.Base == a {
			return true
		}
	}
	return false
}

func mapRW(c *cpu.CPU, a uint64, seed int64) {
	if _, err := c.Mem.Map(a, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "reuse"); err != nil {
		panic(err)
	}
	buf := make([]byte, mem.ChunkSize)
	rand.New(rand.NewSource(seed)).Read(buf)
	c.Mem.Write(a, buf)
}

// reusePlace is where the base registers point and what is mapped around.
type reusePlace struct {
	name       string
	neighbours bool                          // chunks below and above the data chunk
	shared     bool                          // a shared section at tShared
	ptr        func(i int) (rbx, rsp uint64) // variant i of count
	count      int
}

func reusePlaces() []reusePlace {
	return []reusePlace{
		{"mid", false, false, func(int) (uint64, uint64) { return cpu.TData + 0x4000, cpu.TData + 0x8000 }, 1},
		// rbx+8 at 0xffd8..0x10007 of the chunk; the stack top at the chunk end and just above
		{"end/mapped", true, false, func(i int) (uint64, uint64) {
			return cpu.TData + 0x10000 - 0x30 + uint64(i), cpu.TData + 0x10000 - 0x20 + 8*uint64(i%8) + uint64(i/8*3)
		}, 0x30},
		{"end/unmapped", false, false, func(i int) (uint64, uint64) {
			return cpu.TData + 0x10000 - 0x30 + uint64(i), cpu.TData + 0x10000 - 0x20 + 8*uint64(i%8)
		}, 0x30},
		{"start/mapped", true, false, func(i int) (uint64, uint64) {
			return cpu.TData - 0x10 + uint64(i), cpu.TData - 8 + 8*uint64(i%8)
		}, 0x30},
		{"start/unmapped", false, false, func(i int) (uint64, uint64) {
			return cpu.TData - 0x10 + uint64(i), cpu.TData + 8*uint64(i%8)
		}, 0x30},
		{"far end/mapped", true, false, func(i int) (uint64, uint64) { // the +0x7f0 and -0x300 forms cross
			return cpu.TData + 0x10000 - 0x800 + 4*uint64(i), cpu.TData + 0x300 - 0x20*uint64(i)
		}, 0x10},
		{"shared", false, true, func(i int) (uint64, uint64) { return tShared + 0x100 + uint64(i), cpu.TData + 0x8000 }, 9},
		{"code", false, false, func(int) (uint64, uint64) { return cpu.TCode + 0x800, cpu.TData + 0x8000 }, 1},
	}
}

func (p reusePlace) setup(s int64, i int) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		memSetup(s, nil)(c)
		if p.neighbours {
			mapRW(c, tBelow, s+1)
			mapRW(c, tAbove, s+2)
		}
		if p.shared {
			sharedFill(s + 3)(c)
		}
		c.R[3], c.R[4] = p.ptr(i)
		c.R[6] = cpu.TData + 0x2000 // rsi: a second valid pointer (the writers copy it)
		c.R[0], c.R[1], c.R[2] = 0x1122334455667788, 0x18, 0xfedcba9876543210
	}
}

// reuseWarm are the table states the blocks start with.
var reuseWarm = []struct {
	name string
	fn   func(c *cpu.CPU)
}{
	{"cold", nil},
	{"warm", func(c *cpu.CPU) { warmAll(c, true, true) }},
	{"loads only", func(c *cpu.CPU) { warmAll(c, true, false) }},
	{"way 1", func(c *cpu.CPU) { // the data chunk's entries moved to the second way
		warmAll(c, true, true)
		reuseAliases(c, 1)
		cpu.WarmStore(c, tAlias)
	}},
	{"stores only", func(c *cpu.CPU) { // two fills of the slot evict the data chunk from the load table
		warmAll(c, true, true)
		reuseAliases(c, 2)
	}},
}

// warmAll fills the tables for every mapped chunk the tests use.
func warmAll(c *cpu.CPU, loads, stores bool) {
	cpu.WarmLoad(c, cpu.TCode)
	for _, a := range []uint64{cpu.TData, tBelow, tAbove} {
		if !mapped(c, a) {
			continue
		}
		if stores {
			cpu.WarmStore(c, a)
		} else if loads {
			cpu.WarmLoad(c, a)
		}
	}
	if c.Mem.HasShared() {
		cpu.WarmShared(c, tShared)
	}
}

// reuseAliases maps (once) and load-fills n chunks of the data chunk's slot.
func reuseAliases(c *cpu.CPU, n int) {
	for _, a := range []uint64{tAlias, tAlia2}[:n] {
		if !mapped(c, a) {
			mapRW(c, a, int64(a))
		}
		cpu.WarmLoad(c, a)
	}
}

var reuseBlocks = []string{
	// loads through one base, rising and falling displacements, every width
	"48 8b 43 08 | 48 8b 4b 10 | 8b 53 18 | 0f b6 73 1f | 0f b7 7b 21",
	"48 8b 43 28 | 48 8b 4b 20 | 8b 53 1c | 0f b6 73 1b | 0f b7 7b 19 | 48 8b 43 f8",
	"48 8b 43 08 | 48 8b 4b 08 | 48 03 43 08 | 48 39 43 08", // the same address again
	// stores, then loads of what was stored
	"48 89 43 08 | 48 89 4b 10 | 89 53 14 | c6 43 1d 5a | 66 89 43 26 | 48 8b 7b 10 | 8b 73 14",
	// load then store to the same address, store then load
	"48 8b 43 08 | 48 89 4b 08 | 48 8b 53 08",
	"48 89 43 08 | 48 8b 4b 08 | 48 89 53 10 | 48 8b 73 10",
	"48 8b 43 08 | 48 8b 4b 10 | 48 89 43 18 | 48 8b 53 18 | 48 89 53 08",
	// far displacements (the anchor's range; offsets without a load encoding)
	"48 8b 43 08 | 48 8b 83 00 01 00 00 | 48 8b 8b f0 07 00 00 | 8b 83 01 01 00 00 | 48 8b 93 00 fd ff ff",
	"48 89 43 08 | 48 89 83 ff 00 00 00 | 66 89 83 01 03 00 00 | 48 8b 8b ff 00 00 00 | 48 89 83 00 fd ff ff",
	"48 8b 43 08 | 48 8b 8b 00 10 00 00 | 48 8b 93 08 10 00 00", // beyond the span: a second anchor
	// read-modify-write and ALU forms in between (full lookups; the anchor stays)
	"48 8b 43 08 | 48 01 43 20 | 48 8b 4b 20 | 48 03 4b 10 | ff 43 18 | 8b 53 18",
	"48 89 43 08 | 48 29 43 08 | 48 8b 4b 08 | 48 f7 5b 10 | 48 8b 53 10",
	// constant adds to the base keep the anchor
	"48 8b 43 08 | 48 83 c3 08 | 48 8b 4b 08 | 48 83 eb 10 | 48 8b 53 08 | 48 8d 5b 18 | 48 8b 73 00",
	// a jcc between the accesses: not taken, taken (side exit)
	"48 8b 43 08 | 48 39 c0 | 75 04 | 48 8b 4b 10 | 48 89 4b 18",
	"48 8b 43 08 | 48 39 c0 | 74 04 | 48 8b 4b 10 | 48 89 4b 18",
	// a slow-path exit in between ([rdi]: unmapped), then more accesses
	"48 8b 43 08 | 48 8b 4b 10 | 48 8b 07 | 48 8b 53 18",
	"48 89 43 08 | 48 89 07 | 48 89 4b 10",
	// two bases alternating
	"48 8b 43 08 | 48 8b 0e | 48 8b 53 10 | 48 8b 7e 08 | 48 89 43 18 | 48 89 4e 10",
	// the stack: push/pop, locals, sub/add rsp, lea rsp
	"50 | 51 | 52 | 5e | 5f | 58",
	"50 | 51 | 48 89 54 24 08 | 48 8b 4c 24 08 | 5e | 5f",
	"48 83 ec 20 | 48 89 44 24 08 | 48 89 4c 24 18 | 48 8b 54 24 08 | 8b 74 24 1c | 48 83 c4 20",
	"48 83 ec 28 | 48 89 5c 24 30 | 48 8b 44 24 30 | 48 83 c4 28 | 5f | 50",
	"68 78 56 34 12 | 48 8b 04 24 | 48 8d 64 24 f0 | 48 89 04 24 | 48 8b 4c 24 10 | 59",
	"54 | 58 | 50 | 5c",                 // push rsp ; pop rax ; push rax ; pop rsp
	"50 | 48 89 dc | 51 | 48 8b 04 24",  // mov rsp, rbx between
	"48 8b 04 24 | 48 8b 4c 24 08 | c3", // ret
	"50 | 51 | 48 8b 44 24 08 | c2 10 00",
	"48 8b 04 24 | 51 | e8 10 00 00 00", // call rel32
	"48 8b 4c 24 08 | 48 8d 05 00 01 00 00 | ff d0",
	"50 | 48 8b 0c 24 | 48 89 4c 24 f8 | 48 8b 54 24 f8 | 5e", // below the stack pointer
}

// reuseWriters change rbx between two accesses through it.
var reuseWriters = []string{
	"48 89 f3",       // mov rbx, rsi
	"48 8d 5b 08",    // lea rbx, [rbx+8]
	"48 8d 1c 0b",    // lea rbx, [rbx+rcx]
	"8d 5b 08",       // lea ebx, [rbx+8]
	"48 83 c3 08",    // add rbx, 8
	"48 83 eb 10",    // sub rbx, 0x10
	"83 c3 08",       // add ebx, 8
	"48 01 cb",       // add rbx, rcx
	"b3 01",          // mov bl, 1
	"b7 01",          // mov bh, 1
	"66 bb 34 12",    // mov bx, 0x1234
	"48 87 f3",       // xchg rbx, rsi
	"5b",             // pop rbx
	"48 ff c3",       // inc rbx
	"fe c3",          // inc bl
	"48 8b 5b 08",    // mov rbx, [rbx+8]
	"48 8b 5e 08",    // mov rbx, [rsi+8]
	"0f b6 db",       // movzx ebx, bl
	"48 f7 db",       // neg rbx
	"48 0f af de",    // imul rbx, rsi
	"48 0f 44 de",    // cmovz rbx, rsi
	"48 0f 45 de",    // cmovnz rbx, rsi
	"48 d1 e3",       // shl rbx, 1
	"89 db",          // mov ebx, ebx
	"0f 94 c3",       // setz bl
	"31 db",          // xor ebx, ebx
	"48 0f cb",       // bswap rbx
	"48 0f b6 5e 01", // movzx rbx, byte [rsi+1]
	"48 63 de",       // movsxd rbx, esi
	"48 03 5e 08",    // add rbx, [rsi+8]
	"48 0f bd de",    // bsr rbx, rsi
	"48 0f c1 f3",    // xadd rbx, rsi
}

func reuseCode(s string) []byte {
	return cpu.Cat(hexBytes(strings.ReplaceAll(s, "|", " ")), cpu.Stop())
}

func reuseCompare(t *testing.T, x cpu.BlockExecutor, name string, code []byte, checkjit bool) {
	t.Helper()
	for _, p := range reusePlaces() {
		for i := range p.count {
			setup := p.setup(int64(i), i)
			for _, w := range reuseWarm {
				if _, d := cpu.CompareDirect(t, x, code, setup, 100, w.fn, false); d != "" {
					t.Errorf("%s place %s/%d %s: %s", name, p.name, i, w.name, d)
					return
				}
			}
			if checkjit && i%4 == 0 {
				if d := cpu.CompareCheckJIT(t, x, code, setup, 100); d != "" {
					t.Errorf("%s place %s/%d: ref/checkjit:%s", name, p.name, i, d)
					return
				}
			}
		}
	}
}

func TestJITReuseExact(t *testing.T) {
	x := newExec(t, 64<<20)
	for _, b := range reuseBlocks {
		reuseCompare(t, x, b, reuseCode(b), true)
	}
}

// Every kind of writer of the base between two accesses through it, after
// a load anchor and after a store anchor.
func TestJITReuseBaseWritten(t *testing.T) {
	x := newExec(t, 64<<20)
	for _, w := range reuseWriters {
		for _, shape := range []string{
			"48 8b 43 08 | 48 8b 4b 10 | %s | 48 8b 53 10 | 48 8b 43 08",
			"48 89 43 08 | 48 89 4b 10 | %s | 48 8b 53 10 | 48 89 43 08 | 48 8b 7b 18",
		} {
			b := strings.Replace(shape, "%s", w, 1)
			reuseCompare(t, x, b, reuseCode(b), false)
		}
	}
}

// What the translator reuses: the expected numbers of anchors and of
// reused accesses of some blocks (so the tests above exercise the reuse).
func TestJITReusePlanned(t *testing.T) {
	x := newExec(t, 1<<20)
	p := newProbe(t, x)
	for _, tc := range []struct {
		code            string
		anchors, reused int
	}{
		{"48 8b 43 08 | 48 8b 4b 10 | 8b 53 18", 1, 2},
		{"48 8b 43 08", 0, 0},
		{"48 8b 43 08 | 48 89 43 08", 0, 0},               // a load proves nothing for the store
		{"48 8b 43 08 | 48 89 43 08 | 48 8b 4b 08", 1, 1}, // the store's lookup serves the load
		{"48 89 43 08 | 48 8b 4b 08 | 48 89 53 10", 1, 2},
		{"48 8b 43 08 | 48 ff c3 | 48 8b 4b 10", 0, 0},                             // inc rbx
		{"48 8b 43 08 | 48 8b 4b 10 | 48 ff c3 | 48 8b 53 10", 1, 1},               // not after the write
		{"48 8b 43 08 | 48 83 c3 08 | 48 8b 4b 08", 1, 1},                          // add rbx, 8
		{"48 8b 43 08 | 89 db | 48 8b 4b 08", 0, 0},                                // mov ebx, ebx
		{"48 8b 43 08 | 48 8b 5b 10 | 48 8b 4b 08", 1, 1},                          // mov rbx, [rbx+0x10] itself reuses
		{"50 | 51 | 5a | 5e", 1, 3},                                                // push, push, pop, pop
		{"48 8b 04 24 | 48 8b 4c 24 08 | c3", 1, 2},                                // ..., ret
		{"48 8b 43 08 | 48 8b 8b 00 10 00 00", 0, 0},                               // beyond the span
		{"48 8b 43 08 | 48 01 43 10 | 48 8b 4b 10", 1, 1},                          // add [rbx+0x10], rax: full lookups
		{"48 8b 04 0b | 48 8b 4c 0b 08", 0, 0},                                     // indexed: never
		{"64 48 8b 43 08 | 64 48 8b 4b 10", 0, 0},                                  // fs: never
		{"48 8b 43 08 | 48 8b 0e | 48 8b 53 10 | 48 8b 7e 08 | 48 8b 46 10", 2, 2}, // rbx, then rsi wins
	} {
		c := cpu.TMachine(t, cpu.EngineBlock, reuseCode(tc.code), nil)
		code, err := p.Translate(cpu.DecodeBlock(c))
		if err != nil || code == nil {
			t.Fatalf("%s: %v (declined: %v)", tc.code, err, code == nil)
		}
		if a, r := p.Reuse(); a != tc.anchors || r != tc.reused {
			t.Errorf("%s: %d anchors, %d reused accesses, want %d, %d", tc.code, a, r, tc.anchors, tc.reused)
		}
	}
	// a broken executor (checker tests) translates without reuse
	x.SetBroken(1)
	c := cpu.TMachine(t, cpu.EngineBlock, reuseCode("48 8b 43 08 | 48 8b 4b 10"), nil)
	if _, err := p.Translate(cpu.DecodeBlock(c)); err != nil {
		t.Fatal(err)
	}
	if a, r := p.Reuse(); a != 0 || r != 0 {
		t.Errorf("broken executor: %d anchors, %d reused", a, r)
	}
}

// The fast-path counters count a reused access like any other.
func TestJITReuseCounted(t *testing.T) {
	x := newExec(t, 1<<20)
	x.SetCountMem(true)
	code := reuseCode("48 8b 43 08 | 48 8b 4b 10 | 48 89 43 18 | 48 89 4b 20 | 48 8b 53 18")
	st0 := x.Stats()
	res, d := cpu.CompareDirect(t, x, code, reusePlaces()[0].setup(1, 0), 100, reuseWarm[1].fn, false)
	st := x.Stats()
	if d != "" || res.First.Reason != cpu.ExitExt || st.FastLoads-st0.FastLoads != 3 || st.FastStores-st0.FastStores != 2 {
		t.Errorf("%+v %s: %d fast loads, %d fast stores, want 3, 2", res.First, d, st.FastLoads-st0.FastLoads, st.FastStores-st0.FastStores)
	}
}

// genReuseInstr: memory forms through rbx, rsi and rsp with small
// displacements, stack ops, constant adds and writers of the bases.
func genReuseInstr(r *rand.Rand) []byte {
	base := []byte{3, 6, 4}[r.Intn(3)]
	modrm := func(reg byte) []byte {
		d := byte(r.Intn(8) * 8)
		switch r.Intn(6) {
		case 0:
			d = byte(r.Intn(256))
		case 1:
			d = byte(-8 * r.Intn(4))
		}
		if base == 4 {
			return []byte{0x44 | reg<<3, 0x24, d}
		}
		return []byte{0x40 | reg<<3 | base, d}
	}
	reg := byte(r.Intn(8))
	if reg == 4 && r.Intn(4) != 0 {
		reg = 0
	}
	k := r.Intn(17)
	if r.Intn(8) == 0 { // sometimes a writer of a base or any other form
		k = 17 + r.Intn(3)
	}
	switch k {
	case 0, 1, 2:
		return append([]byte{0x48, 0x8b}, modrm(reg)...) // mov r64, m
	case 3:
		return append([]byte{0x8b}, modrm(reg)...) // mov r32, m
	case 4:
		return append([]byte{0x0f, 0xb6}, modrm(reg)...) // movzx r32, m8
	case 5, 6, 7:
		return append([]byte{0x48, 0x89}, modrm(reg)...) // mov m, r64
	case 8:
		return append([]byte{0x89}, modrm(reg)...) // mov m, r32
	case 9:
		return append([]byte{0x88}, modrm(reg&3)...) // mov m, r8
	case 10:
		return append([]byte{0x48, 0x03}, modrm(reg)...) // add r64, m
	case 11:
		return append([]byte{0x48, 0x39}, modrm(reg)...) // cmp m, r64
	case 12:
		return append([]byte{0x48, 0x01}, modrm(reg)...) // add m, r64
	case 13:
		return []byte{0x50 + byte(r.Intn(8))} // push
	case 14:
		return []byte{0x58 + reg} // pop
	case 15: // add/sub rsp/rbx/rsi, imm8
		return []byte{0x48, 0x83, []byte{0xc0, 0xe8}[r.Intn(2)] | base, byte(8 * r.Intn(6))}
	case 16: // lea base, [base+d8]
		if base == 4 {
			return []byte{0x48, 0x8d, 0x64, 0x24, byte(8*r.Intn(8) - 32)}
		}
		return []byte{0x48, 0x8d, 0x40 | base<<3 | base, byte(8*r.Intn(8) - 32)}
	case 17:
		return hexBytes(reuseWriters[r.Intn(len(reuseWriters))])
	case 18:
		return genMemInstr(r)
	}
	return genInstr(r)
}

// Random blocks of same-base accesses, directly and under checkjit.
func TestJITReuseFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	n := 6000
	if testing.Short() {
		n = 1000
	}
	places := reusePlaces()
	fails := 0
	for _, seed := range []int64{11, 22, 33} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			var code []byte
			for range 2 + r.Intn(14) {
				code = append(code, genReuseInstr(r)...)
			}
			code = cpu.Cat(code, cpu.Stop())
			p := places[0]
			if r.Intn(2) == 0 {
				p = places[r.Intn(len(places))]
			}
			s, v := r.Int63n(1000), r.Intn(p.count)
			rsi := []uint64{cpu.TData + 0x2000, cpu.TData + 0x2000, cpu.TData + 0x2000, cpu.TData + 0x10000 - 0x28, cpu.TData + 8, cpu.TCode + 0x900}[r.Intn(6)]
			pend := r.Intn(3) == 0
			setup := func(c *cpu.CPU) {
				p.setup(s, v)(c)
				c.R[6] = rsi
				if pend {
					cpu.SetPendingAdd(c, uint64(s), ^uint64(0))
				}
			}
			w := reuseWarm[1]
			if r.Intn(2) == 0 {
				w = reuseWarm[1+r.Intn(len(reuseWarm)-1)]
			}
			if _, d := cpu.CompareDirect(t, x, code, setup, 1+r.Intn(40), w.fn, false); d != "" {
				t.Errorf("seed %d case %d place %s/%d %s code % x: %s", seed, i, p.name, v, w.name, code, d)
				fails++
			}
			if i%4 == 0 { // the reference reads Flags only: no pending record
				plain := func(c *cpu.CPU) { p.setup(s, v)(c); c.R[6] = rsi }
				if d := cpu.CompareCheckJIT(t, x, code, plain, 1+r.Intn(40)); d != "" {
					t.Errorf("seed %d case %d place %s/%d code % x: ref/checkjit:%s", seed, i, p.name, v, code, d)
					fails++
				}
			}
			if fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	t.Logf("reuse fuzz: %+v", st)
	if st.FastLoads < uint64(n) || st.FastStores < uint64(n) {
		t.Fatalf("too few native accesses: %+v", st)
	}
}
