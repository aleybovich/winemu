package win

// Tests of the guest CRT (guestcrt.go): the bytes of every body (static
// audit), their results against the Go versions behind the thunks on every
// engine, faults inside a body, and the kill switch.

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

// ---------------------------------------------------------------------------
// helpers

type gcEngine struct {
	name string
	eng  cpu.Engine
}

// gcEngines lists the engines of this host: reference, block, check and,
// where native code can run, JIT and checkjit.
func gcEngines(t testing.TB) []gcEngine {
	es := []gcEngine{{"interp", cpu.EngineInterp}, {"block", cpu.EngineBlock}, {"check", cpu.EngineCheck}}
	if jit.Available {
		if _, err := jit.Enable(); err != nil {
			t.Fatalf("jit.Enable: %v", err)
		}
		es = append(es, gcEngine{"jit", cpu.EngineJIT}, gcEngine{"checkjit", cpu.EngineCheckJIT})
	}
	return es
}

// gcEmu is a harness Emu whose threads run on eng.
func gcEmu(t testing.TB, eng cpu.Engine, opts ...func(*Options)) *testEmu {
	t.Helper()
	old := cpu.DefaultEngine
	cpu.DefaultEngine = eng // threads the guest creates
	t.Cleanup(func() { cpu.DefaultEngine = old })
	h := newTestEmu(t, opts...)
	for _, th := range h.E.threads {
		th.CPU.Engine = eng
	}
	return h
}

// gcOn makes the test independent of the caller's WINEMU_GUESTCRT.
func gcOn(t *testing.T) { t.Setenv("WINEMU_GUESTCRT", "1") }

// gcBody returns the placed body of dll!name.
func gcBody(t testing.TB, h *testEmu, dll, name string) *guestBody {
	t.Helper()
	m, err := h.E.LoadDLL(dll)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := h.E.GetExport(m, name, 0, false)
	if !ok {
		t.Fatalf("%s!%s is not exported", dll, name)
	}
	mm := h.E.moduleAt(a)
	if mm == nil {
		t.Fatalf("%s!%s = %#x lies in no module", dll, name, a)
	}
	b := mm.guestBodyAt(a)
	if b == nil || b.addr != a {
		t.Fatalf("%s!%s = %#x is not a guest body", dll, name, a)
	}
	return b
}

// Sentinels in the registers a body must preserve.
var gcNonvolatile = []int{cpu.RBX, cpu.RBP, cpu.RSI, cpu.RDI, cpu.R12, cpu.R13, cpu.R14, cpu.R15}

func gcSetSentinels(c *cpu.CPU) {
	for _, r := range gcNonvolatile {
		c.R[r] = 0x5E17_0000_0000_0000 | uint64(r)<<8 | 0xA5
	}
	for i := 6; i < 16; i++ {
		c.X[i].SetQ(0, 0x1111_2222_3333_0000|uint64(i))
		c.X[i].SetQ(1, 0x4444_5555_6666_0000|uint64(i))
	}
}

func gcCheckSentinels(t testing.TB, c *cpu.CPU, what string) {
	t.Helper()
	for _, r := range gcNonvolatile {
		if want := 0x5E17_0000_0000_0000 | uint64(r)<<8 | 0xA5; c.R[r] != want {
			t.Fatalf("%s: register %d = %#x, want %#x (not preserved)", what, r, c.R[r], want)
		}
	}
	for i := 6; i < 16; i++ {
		if c.X[i].Q(0) != 0x1111_2222_3333_0000|uint64(i) || c.X[i].Q(1) != 0x4444_5555_6666_0000|uint64(i) {
			t.Fatalf("%s: xmm%d not preserved", what, i)
		}
	}
}

// at calls the guest code at addr (a body or a thunk) and returns RAX and how
// many hypercalls the thread made: 1 is the return thunk alone (the body did
// everything), 2 means an API thunk ran. The process must not end.
func (h *testEmu) at(addr uint64, args ...uint64) (ret uint64, hypercalls int) {
	h.t.Helper()
	th := h.E.Cur
	n0 := th.apiN
	gcSetSentinels(th.CPU)
	func() {
		defer func() {
			h.E.Cur = th
			if r := recover(); r != nil {
				if pe, ok := r.(processExit); ok {
					h.t.Fatalf("call of %#x (%s) with %#x ended the process (code %#x)\n%s", addr, h.E.symbolize(addr), args, pe.code, h.stderr())
				}
				panic(r)
			}
		}()
		ret = h.E.CallGuest(addr, args...)
	}()
	gcCheckSentinels(h.t, th.CPU, fmt.Sprintf("call of %s with %#x", h.E.symbolize(addr), args))
	return ret, int(th.apiN - n0)
}

// gcArena is a mapping of two chunks with unmapped memory on both sides.
type gcArena struct{ lo, hi uint64 }

func (h *testEmu) arena(i int) gcArena {
	h.t.Helper()
	base := uint64(0x7E00_0000_0000) + uint64(i)*0x100_0000
	if _, err := h.E.Mem.Map(base, 2*mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "guestcrt-test"); err != nil {
		h.t.Fatal(err)
	}
	a := gcArena{base, base + 2*mem.ChunkSize}
	if h.E.Mem.Valid(a.lo-1) || h.E.Mem.Valid(a.hi) || !h.E.Mem.Valid(a.lo) || !h.E.Mem.Valid(a.hi-1) {
		h.t.Fatalf("arena %#x..%#x: unexpected neighbours", a.lo, a.hi)
	}
	return a
}

var gcRandom = func() []byte {
	b := make([]byte, 1<<16)
	rand.New(rand.NewSource(20261129)).Read(b)
	return b
}()

// gcPattern returns n pseudo-random bytes that differ from case to case.
func gcPattern(seed, n int) []byte {
	o := (seed * 7919) % (len(gcRandom) - n)
	return gcRandom[o : o+n]
}

// ---------------------------------------------------------------------------
// 1. static audit of the bytes

// gcWrites describes, for every op kind a body may contain, the registers it
// writes: g the general register (-1: none), x the XMM register (-1: none).
// A kind that is not listed fails the audit, so a new instruction form has to
// be entered here with its destination; calls, pushes, pops, string ops and
// everything with a rep prefix are not listed.
func gcWrites(v cpu.OpView) (g, x int, ok bool) {
	switch v.Kind {
	case cpu.KindMovRR64, cpu.KindMovRR32, cpu.KindXor32RR, cpu.KindXor64RR,
		cpu.KindAdd64RI, cpu.KindSub64RI, cpu.KindSub64RR, cpu.KindOr64RR, cpu.KindOr64RI, cpu.KindAnd32RI,
		cpu.KindMovRI64, cpu.KindMovRI32, cpu.KindShr64RI, cpu.KindSar64RI, cpu.KindShiftRCL:
		return int(v.RM), -1, true // destination: ModRM.rm
	case cpu.KindLea64, cpu.KindLea64B, cpu.KindMovRM64, cpu.KindMovRM64B, cpu.KindMovRM32, cpu.KindMovRM32B,
		cpu.KindMovzxM8, cpu.KindMovzxM8B, cpu.KindMovzxM16, cpu.KindMovzxR8, cpu.KindImul2R, cpu.KindBitScanR:
		return int(v.R), -1, true // destination: ModRM.reg
	case cpu.KindSseLoad, cpu.KindSseMovGX, cpu.KindSseShuf:
		return -1, int(v.R), true
	case cpu.KindMovMR8, cpu.KindMovMR16, cpu.KindMovMR32, cpu.KindMovMR32B, cpu.KindMovMR64, cpu.KindMovMR64B,
		cpu.KindMovMI32, cpu.KindSseStore:
		return -1, -1, v.Mem // stores
	case cpu.KindCmp64RRJ, cpu.KindCmp64RIJ, cpu.KindCmp32RIJ, cpu.KindTest64RRJ, cpu.KindTest32RRJ,
		cpu.KindJcc, cpu.KindJmp, cpu.KindRet:
		return -1, -1, true // flags and RIP only (ret: the one RSP change, the return itself)
	}
	return 0, 0, false
}

var gcVolatile = map[int]bool{cpu.RAX: true, cpu.RCX: true, cpu.RDX: true, cpu.R8: true, cpu.R9: true, cpu.R10: true, cpu.R11: true}

func gcIsBranch(k cpu.OpKind) bool {
	switch k {
	case cpu.KindCmp64RRJ, cpu.KindCmp64RIJ, cpu.KindCmp32RIJ, cpu.KindTest64RRJ, cpu.KindTest32RRJ, cpu.KindJcc, cpu.KindJmp:
		return true
	}
	return false
}

func TestGuestCRTStatic(t *testing.T) {
	gcOn(t)
	h := newTestEmu(t)
	c := h.E.Cur.CPU
	seen := map[*guestBlob]bool{}
	bodies := 0
	for _, dll := range []string{dNt, dK32, dUcrt, dMsvc, dVc} {
		m, err := h.E.LoadDLL(dll)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range m.bodies {
			bodies++
			def := m.table.funcs[b.name]
			seen[def.body] = true
			name := dll + "!" + b.name
			if b.size != uint64(len(def.body.code)) || h.r32(b.thunk)&0xFFFF != 0x040F {
				t.Fatalf("%s: bad placement (size %#x, thunk %#x)", name, b.size, b.thunk)
			}
			// linear sweep: every byte belongs to exactly one instruction
			starts := map[uint64]bool{}
			var targets []uint64
			sawThunk, last := false, cpu.OpKind(0)
			for pos := b.addr; pos < b.addr+b.size; {
				starts[pos] = true
				blk := c.DecodeBlockAt(pos)
				if blk == nil || blk.Len() == 0 {
					t.Fatalf("%s+%#x: does not decode", name, pos-b.addr)
				}
				v := blk.Op(0)
				off := pos - b.addr
				if v.IP != pos || v.Pre != 0 || v.Next <= pos || v.Next > b.addr+b.size {
					t.Fatalf("%s+%#x: decoded as ip %#x next %#x pre %d (a NOP, an inlined jump, or an instruction leaving the body)", name, off, v.IP, v.Next, v.Pre)
				}
				// the JIT translates the whole block that starts here
				if n := jit.Translatable(blk); n != blk.Len() || v.Ext {
					t.Errorf("%s+%#x: the JIT translates %d of the block's %d ops (first untranslated: %v)", name, off, n, blk.Len(), blk.Op(min(n, blk.Len()-1)).Kind)
				}
				g, x, ok := gcWrites(v)
				if !ok {
					t.Fatalf("%s+%#x: op kind %v is not allowed in a body", name, off, v.Kind)
				}
				if g >= 0 && !gcVolatile[g] {
					t.Errorf("%s+%#x: %v writes non-volatile register %d", name, off, v.Kind, g)
				}
				if x > 5 {
					t.Errorf("%s+%#x: %v writes xmm%d", name, off, v.Kind, x)
				}
				if v.Mem {
					// addresses are formed from argument registers, or gs:disp (TEB)
					for _, r := range []uint8{v.Base, v.Idx} {
						if r != cpu.NoReg && !gcVolatile[int(r)] {
							t.Errorf("%s+%#x: address through register %d", name, off, r)
						}
					}
					if v.Seg != cpu.SegNone && (v.Seg != cpu.SegGS || v.Base != cpu.NoReg) {
						t.Errorf("%s+%#x: segment %d with base %d", name, off, v.Seg, v.Base)
					}
				}
				if gcIsBranch(v.Kind) {
					if v.Disp == b.thunk {
						sawThunk = true
					} else {
						targets = append(targets, v.Disp)
					}
				}
				last = v.Kind
				pos = v.Next
			}
			if last != cpu.KindRet && last != cpu.KindJmp {
				t.Errorf("%s: falls off its end (last op %v)", name, last)
			}
			for _, a := range targets {
				if !starts[a] {
					t.Errorf("%s: branch to %#x, which is neither an instruction of the body nor its thunk %#x", name, a, b.thunk)
				}
			}
			if sawThunk != (len(def.body.fix) != 0) {
				t.Errorf("%s: thunk reference %v, fixups %v", name, sawThunk, def.body.fix)
			}
			// symbolization and module lookup
			if got := h.E.symbolize(b.addr); got != name {
				t.Errorf("symbolize(body) = %q, want %q", got, name)
			}
			if got := h.E.symbolize(b.thunk + 2); got != name {
				t.Errorf("symbolize(thunk) = %q, want %q", got, name)
			}
			if got, want := h.E.symbolize(b.addr+b.size-1), fmt.Sprintf("%s+%#x", name, b.size-1); got != want {
				t.Errorf("symbolize(inside) = %q, want %q", got, want)
			}
			if h.E.moduleAt(b.addr) != m || h.E.moduleAt(b.addr+b.size-1) != m {
				t.Errorf("%s: body outside its module", name)
			}
			// in the image's last page, inside the image as its PE header and section describe it
			if page := m.Base + m.Size - 0x1000; b.addr < page || b.addr+b.size > page+0x1000 ||
				uint64(h.r32(m.Base+0x98+56)) != m.Size || 0x1000+uint64(h.r32(m.Base+0x98+240+8)) != m.Size {
				t.Errorf("%s: body at %#x, image %#x+%#x, SizeOfImage %#x", name, b.addr, m.Base, m.Size, h.r32(m.Base+0x98+56))
			}
			if fn, _ := h.E.lookupFunction(b.addr + 1); fn != 0 {
				t.Errorf("%s: lookupFunction = %#x; want no unwind data (leaf unwind)", name, fn)
			}
		}
		// no thunk and no data export shares the page of the bodies: a store
		// to a data export must not hit a page of decoded code
		for n, a := range m.exports {
			if m.guestBodyAt(a) == nil && len(m.bodies) != 0 && a >= m.Base+m.Size-0x1000-uint64(m.table.funcs[n].dataSize) {
				t.Errorf("%s!%s at %#x reaches the page of the bodies", dll, n, a)
			}
		}
	}
	// 5 CRT functions x 4 modules (_errno: 2), 3 in kernel32
	if want := 4*5 + 2 + 3; bodies != want {
		t.Errorf("%d bodies placed, want %d", bodies, want)
	}
	for _, bl := range []*guestBlob{&guestMemmove, &guestMemset, &guestMemcmp, &guestStrncmp, &guestErrno,
		&guestGetLastError, &guestSetLastError, &guestTlsGetValue} {
		if !seen[bl] {
			t.Errorf("a blob was never placed")
		}
	}
	// the constants baked into the bytes
	if !bytes.Contains(guestErrno.code, []byte{0x65, 0x48, 0x8B, 0x04, 0x25, tebCrtErrno & 0xFF, tebCrtErrno >> 8, 0, 0}) {
		t.Errorf("guestErrno does not read gs:[tebCrtErrno]")
	}
	if guestSmallMax != 256 || !bytes.Contains(guestMemmove.code, []byte{0x49, 0x81, 0xF8, 0x00, 0x01, 0x00, 0x00}) {
		t.Errorf("guestSmallMax")
	}
	if uint32(len(h.E.tlsSlots)) < 64 || h.E.tlsSlotAddr(h.E.Cur, 63) != h.E.Cur.TEB+0x1480+8*63 {
		t.Errorf("TLS slots below 64 are no longer TEB-resident")
	}
	if h.E.Cur.CPU.GSBase != h.E.Cur.TEB {
		t.Errorf("gs base is not the TEB")
	}
}

// ---------------------------------------------------------------------------
// 2. differential tests against the Go versions

// gcEachEngine runs f on a fresh Emu per engine. Under the JIT the bodies
// must really have run as native code.
func gcEachEngine(t *testing.T, f func(t *testing.T, h *testEmu, eng gcEngine)) {
	for _, eng := range gcEngines(t) {
		t.Run(eng.name, func(t *testing.T) {
			var before jit.Stats
			if eng.eng == cpu.EngineJIT {
				x, _ := jit.Enable()
				before = x.Stats()
			}
			f(t, gcEmu(t, eng.eng), eng)
			if eng.eng == cpu.EngineJIT {
				x, _ := jit.Enable()
				if after := x.Stats(); after.Translated == before.Translated || after.NativeInstrs == before.NativeInstrs {
					t.Errorf("the JIT ran no native code (translated %d, native instructions %d)",
						after.Translated-before.Translated, after.NativeInstrs-before.NativeInstrs)
				} else if u := after.Untranslated - before.Untranslated; u != 0 {
					t.Errorf("%d exits for untranslated instructions", u)
				}
			}
		})
	}
}

// gcStride thins the big case matrices with -short.
func gcStride(eng gcEngine) int {
	if testing.Short() {
		return 5
	}
	return 1
}

type gcPlace struct {
	name string
	// dst, src for a move of n bytes with src-dst = delta inside a; ok false: does not fit
	at func(a gcArena, n uint64, delta int64) (dst, src uint64)
}

func gcPlaces() []gcPlace {
	ps := []gcPlace{
		{"end", func(a gcArena, n uint64, delta int64) (uint64, uint64) { // the upper buffer ends at the mapping's end
			if delta >= 0 {
				return a.hi - n - uint64(delta), a.hi - n
			}
			return a.hi - n, a.hi - n - uint64(-delta)
		}},
		{"start", func(a gcArena, n uint64, delta int64) (uint64, uint64) { // the lower buffer starts at the mapping's start
			if delta >= 0 {
				return a.lo, a.lo + uint64(delta)
			}
			return a.lo + uint64(-delta), a.lo
		}},
		{"straddle", func(a gcArena, n uint64, delta int64) (uint64, uint64) { // dst across the chunk boundary inside
			d := a.lo + mem.ChunkSize - n/2
			return d, d + uint64(delta)
		}},
	}
	for al := uint64(0); al < 16; al++ {
		ps = append(ps, gcPlace{fmt.Sprintf("align%d", al), func(a gcArena, n uint64, delta int64) (uint64, uint64) {
			d := a.lo + 0x4000 + al
			return d, d + uint64(delta)
		}})
	}
	return ps
}

// gcMoveModel is memmove on a byte slice.
func gcMoveModel(w []byte, dst, src, n int) {
	tmp := append([]byte(nil), w[src:src+n]...)
	copy(w[dst:dst+n], tmp)
}

func TestGuestCRTMove(t *testing.T) {
	gcOn(t)
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		a := h.arena(0)
		stride := gcStride(eng)
		for fi, fn := range []string{"memmove", "memcpy"} {
			body := gcBody(t, h, dVc, fn)
			step := stride
			if fi == 1 {
				step *= 3 // the same bytes as memmove
			}
			cases, fast := 0, 0
			for n := uint64(0); n <= 300; n++ {
				full := []int64{int64(n), -int64(n), int64(n) + 1, -int64(n) - 1, int64(n) + 37, -int64(n) - 37}
				for d := int64(-40); d <= 40; d++ {
					full = append(full, d)
				}
				some := []int64{0, 1, -1, 7, -7, 8, -8, 16, -16, 31, -31, 32, -32, 33, -33, 40, -40, int64(n) + 1, -int64(n) - 1}
				for pi, p := range gcPlaces() {
					deltas := full
					if pi >= 3 {
						deltas = some
					}
					for _, delta := range deltas {
						cases++
						if cases%step != 0 {
							continue
						}
						dst, src := p.at(a, n, delta)
						lo, hi := max(min(dst, src)-64, a.lo), min(max(dst, src)+n+64, a.hi)
						if min(dst, src) < a.lo+64 {
							lo = a.lo
						}
						pat := gcPattern(cases, int(hi-lo))
						what := fmt.Sprintf("%s %s n=%d delta=%d dst=%#x src=%#x", fn, p.name, n, delta, dst, src)

						h.write(lo, pat)
						r1, hc := h.at(body.addr, dst, src, n)
						got := h.read(lo, int(hi-lo))
						h.write(lo, pat)
						r2, _ := h.at(body.thunk, dst, src, n)
						want := h.read(lo, int(hi-lo))

						model := append([]byte(nil), pat...)
						gcMoveModel(model, int(dst-lo), int(src-lo), int(n))
						if !bytes.Equal(want, model) || r2 != dst {
							t.Fatalf("%s: the Go version is not memmove (rax %#x)", what, r2)
						}
						if r1 != r2 || !bytes.Equal(got, want) {
							t.Fatalf("%s: body rax %#x, thunk rax %#x; memory equal: %v", what, r1, r2, bytes.Equal(got, want))
						}
						self := n <= guestSmallMax && dst != src
						if self {
							fast++
						}
						if (hc == 1) != self {
							t.Fatalf("%s: %d hypercalls (1: the body did it itself, 2: thunk)", what, hc)
						}
					}
				}
			}
			if fast < 1000 {
				t.Fatalf("%s: only %d of %d cases ran in the body", fn, fast, cases)
			}
			t.Logf("%s: %d cases, %d in the body", fn, cases/step, fast)
		}
	})
}

func TestGuestCRTSet(t *testing.T) {
	gcOn(t)
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		a := h.arena(0)
		body := gcBody(t, h, dUcrt, "memset")
		cases := 0
		for n := uint64(0); n <= 300; n++ {
			for _, p := range gcPlaces() {
				for _, val := range []uint64{0, 0x5A, 0xFF, 0x1234_5678_9ABC_DE80} { // only the low byte counts
					cases++
					if cases%gcStride(eng) != 0 {
						continue
					}
					dst, _ := p.at(a, n, 0)
					lo, hi := max(dst-64, a.lo), min(dst+n+64, a.hi)
					if dst < a.lo+64 {
						lo = a.lo
					}
					pat := gcPattern(cases, int(hi-lo))
					what := fmt.Sprintf("memset %s n=%d val=%#x dst=%#x", p.name, n, val, dst)

					h.write(lo, pat)
					r1, hc := h.at(body.addr, dst, val, n)
					got := h.read(lo, int(hi-lo))
					h.write(lo, pat)
					r2, _ := h.at(body.thunk, dst, val, n)
					want := h.read(lo, int(hi-lo))

					model := append([]byte(nil), pat...)
					for i := uint64(0); i < n; i++ {
						model[dst-lo+i] = byte(val)
					}
					if !bytes.Equal(want, model) || r2 != dst {
						t.Fatalf("%s: the Go version is not memset", what)
					}
					if r1 != r2 || !bytes.Equal(got, want) {
						t.Fatalf("%s: body rax %#x, thunk rax %#x; memory equal: %v", what, r1, r2, bytes.Equal(got, want))
					}
					if (hc == 1) != (n <= guestSmallMax) {
						t.Fatalf("%s: %d hypercalls", what, hc)
					}
				}
			}
		}
	})
}

// gcDiffPairs are byte pairs (a, b) at the first difference: both orders,
// the sign bit (the compare is unsigned) and the extremes.
var gcDiffPairs = [][2]byte{{0x00, 0x01}, {0x01, 0x00}, {0x7F, 0x80}, {0x80, 0x7F}, {0xFF, 0x00}, {0x00, 0xFF}, {0x41, 0x61}, {0xFE, 0xFF}}

func gcSign(a, b byte) uint64 {
	if a < b {
		return ^uint64(0)
	}
	return 1
}

func TestGuestCRTMemcmp(t *testing.T) {
	gcOn(t)
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		a, b := h.arena(0), h.arena(1)
		body := gcBody(t, h, dMsvc, "memcmp")
		cases := 0
		run := func(what string, pa, pb, n uint64, want uint64) {
			r1, hc := h.at(body.addr, pa, pb, n)
			r2, _ := h.at(body.thunk, pa, pb, n)
			if r2 != want {
				t.Fatalf("%s: the Go version returns %#x, want %#x", what, r2, want)
			}
			if r1 != r2 {
				t.Fatalf("%s: body %#x, thunk %#x", what, r1, r2)
			}
			// the body answers itself if both operands lie in one chunk
			cross := (pa+n-1)>>mem.ChunkBits != pa>>mem.ChunkBits || (pb+n-1)>>mem.ChunkBits != pb>>mem.ChunkBits
			if (hc == 1) != (n <= guestSmallMax && !cross) {
				t.Fatalf("%s: %d hypercalls", what, hc)
			}
		}
		for n := uint64(0); n <= 300; n++ {
			// placements: both at the end of their mapping, both at the start, mixed alignments
			type pl struct{ pa, pb uint64 }
			pls := []pl{{a.hi - n, b.hi - n}, {a.lo, b.lo}, {a.lo + mem.ChunkSize - n/2, b.hi - n},
				{a.lo + 0x3000 + n%16, b.lo + 0x5000 + (n*7)%16}}
			var pos []uint64
			for p := uint64(0); p < n; p++ {
				if n <= 72 || p < 24 || p >= n-24 || p%8 == 0 || p%8 == 7 {
					pos = append(pos, p)
				}
			}
			for pi, p := range pls {
				data := gcPattern(int(n)+pi, int(n))
				h.write(p.pa, data)
				h.write(p.pb, data)
				cases++
				run(fmt.Sprintf("memcmp equal n=%d place %d", n, pi), p.pa, p.pb, n, 0)
				if n > 0 {
					run(fmt.Sprintf("memcmp same pointer n=%d", n), p.pa, p.pa, n, 0)
				}
				for _, d := range pos {
					for k, pair := range gcDiffPairs {
						cases++
						if (k+int(d))%4 != pi%4 && n > 16 || cases%gcStride(eng) != 0 {
							continue
						}
						// equal up to d, the pair at d, unrelated bytes behind it
						tail := gcPattern(cases, int(n-d))
						h.write(p.pa, data)
						h.write(p.pb+d, tail)
						h.write(p.pb, data[:d])
						h.E.Mem.W8(p.pa+d, pair[0])
						h.E.Mem.W8(p.pb+d, pair[1])
						run(fmt.Sprintf("memcmp n=%d place %d first difference at %d (%#x, %#x)", n, pi, d, pair[0], pair[1]),
							p.pa, p.pb, n, gcSign(pair[0], pair[1]))
						h.write(p.pb, data)
					}
				}
			}
		}
	})
}

func TestGuestCRTStrncmp(t *testing.T) {
	gcOn(t)
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		a, b := h.arena(0), h.arena(1)
		body := gcBody(t, h, dUcrt, "strncmp")
		str := func(seed, n int) []byte { // n bytes without a NUL
			s := append([]byte(nil), gcPattern(seed, n)...)
			for i := range s {
				if s[i] == 0 {
					s[i] = 0x9C
				}
			}
			return s
		}
		cases := 0
		// put writes s so that it ends at the mapping's end (flush) or in its interior
		put := func(ar gcArena, s []byte, flush bool, al uint64) uint64 {
			p := ar.lo + 0x2000 + al
			if flush {
				p = ar.hi - uint64(len(s))
			}
			h.write(p, s)
			return p
		}
		run := func(what string, sa, sb []byte, n uint64, want uint64) {
			for _, flush := range []bool{true, false} {
				cases++
				if cases%gcStride(eng) != 0 {
					continue
				}
				pa, pb := put(a, sa, flush, uint64(cases)%16), put(b, sb, flush, uint64(cases*5)%16)
				w := fmt.Sprintf("strncmp %s n=%#x flush=%v", what, n, flush)
				r1, hc := h.at(body.addr, pa, pb, n)
				if r1 != want {
					t.Fatalf("%s: body returns %#x, want %#x", w, r1, want)
				}
				if r2, _ := h.at(body.thunk, pa, pb, n); r2 != r1 {
					t.Fatalf("%s: body %#x, thunk %#x", w, r1, r2)
				}
				// The body answers itself when n <= 1<<31 and the deciding
				// byte (first difference or NUL) is among the first 32, or
				// at most 3 bytes are left behind them.
				dec := uint64(0)
				for dec < n && sa[dec] == sb[dec] && sa[dec] != 0 {
					dec++
				}
				if self := n <= 1<<31 && (dec < 32 || n <= 35); (hc == 1) != self {
					t.Fatalf("%s: %d hypercalls (deciding byte %d)", w, hc, dec)
				}
			}
		}
		lens := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 20, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 40, 64, 100, 300}
		for _, L := range lens {
			s := str(L, L)
			z := append(append([]byte(nil), s...), 0)
			ns := []uint64{0, 1, 2, 3, 4, 5, uint64(L), uint64(L) + 1, uint64(L) + 5, 1000, 1 << 31, 1<<31 + 1, 1 << 40, ^uint64(0)}
			if L > 0 {
				ns = append(ns, uint64(L)-1)
			}
			for _, n := range ns {
				// equal, NUL-terminated (the NUL is the last mapped byte when flush)
				run(fmt.Sprintf("equal len %d", L), z, z, n, 0)
				// one string is a proper prefix of the other
				if L > 0 {
					for _, cut := range []int{0, L / 2, L - 1} {
						short := append(append([]byte(nil), s[:cut]...), 0)
						var want uint64
						if n > uint64(cut) {
							want = 1
						}
						run(fmt.Sprintf("len %d against its prefix %d", L, cut), z, short, n, want)
						if want != 0 {
							want = ^uint64(0)
						}
						run(fmt.Sprintf("prefix %d against len %d", cut, L), short, z, n, want)
					}
				}
				// first difference at d
				for d := 0; d < L; d++ {
					if L > 40 && d > 8 && d < L-8 && d%16 != 0 && d != 31 && d != 32 && d != 33 {
						continue
					}
					pair := gcDiffPairs[(d+L)%len(gcDiffPairs)]
					if pair[0] == 0 || pair[1] == 0 {
						pair = gcDiffPairs[2+(d%2)]
					}
					x, y := append([]byte(nil), z...), append([]byte(nil), z...)
					x[d], y[d] = pair[0], pair[1]
					copy(y[d+1:L], str(d+77, L-d-1)) // unrelated bytes behind the difference
					var want uint64
					if n > uint64(d) {
						want = gcSign(pair[0], pair[1])
					}
					run(fmt.Sprintf("len %d first difference at %d", L, d), x, y, n, want)
				}
			}
			// no NUL at all: exactly n bytes, the n-th is the last mapped one
			if L > 0 {
				run(fmt.Sprintf("%d bytes without NUL", L), s, s, uint64(L), 0)
			}
		}
		// Body and Go version stop at the first difference: the strings have
		// no NUL and n reaches past the end of the mapping.
		x := []byte{'a', 'b', 'c'}
		y := []byte{'a', 'x', 'c'}
		run("difference before the end of the mapping", x, y, 100, gcSign('b', 'x'))
	})
}

// gcThreadProc is a thread routine (rcx = result block): it calls the function
// whose address is patched in at +0x0B and +0x21 twice and stores
// [0] first result, [8] second result, [16] the value it read back; between
// the calls it stores the low half of rcx through the first result.
//
//	00: 48 83 ec 28                    sub rsp, 0x28
//	04: 48 89 4c 24 20                 mov [rsp+0x20], rcx
//	09: 48 b8 <imm64>                  movabs rax, fn
//	13: ff d0                          call rax
//	15: 48 8b 4c 24 20                 mov rcx, [rsp+0x20]
//	1a: 48 89 01                       mov [rcx], rax
//	1d: 89 08                          mov [rax], ecx
//	1f: 48 b8 <imm64>                  movabs rax, fn
//	29: ff d0                          call rax
//	2b: 48 8b 4c 24 20                 mov rcx, [rsp+0x20]
//	30: 48 89 41 08                    mov [rcx+8], rax
//	34: 8b 10                          mov edx, [rax]
//	36: 48 89 51 10                    mov [rcx+16], rdx
//	3a: 31 c0                          xor eax, eax
//	3c: 48 83 c4 28                    add rsp, 0x28
//	40: c3                             ret
func gcThreadProc(fn uint64) []byte {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x4C, 0x24, 0x20, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0,
		0x48, 0x8B, 0x4C, 0x24, 0x20, 0x48, 0x89, 0x01, 0x89, 0x08, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0,
		0x48, 0x8B, 0x4C, 0x24, 0x20, 0x48, 0x89, 0x41, 0x08, 0x8B, 0x10, 0x48, 0x89, 0x51, 0x10,
		0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
	}
	le.PutUint64(code[0x0B:], fn)
	le.PutUint64(code[0x21:], fn)
	return code
}

// gcCode maps executable test code and returns its address.
func (h *testEmu) gcCode(b []byte) uint64 {
	h.t.Helper()
	r, err := h.E.Mem.Alloc(mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "guestcrt-test-code")
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(r.Base, b)
	return r.Base
}

func TestGuestCRTErrno(t *testing.T) {
	// the address the Go version alone hands out (heap addresses must not move)
	t.Setenv("WINEMU_GUESTCRT", "0")
	wantFirst := newTestEmu(t).call(dUcrt, "_errno")
	gcOn(t)

	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		body := gcBody(t, h, dUcrt, "_errno")
		th := h.E.Cur
		slot := th.TEB + tebCrtErrno
		if th.crtErrno != 0 || h.r64(slot) != 0 {
			t.Fatalf("errno already allocated at start (%#x, slot %#x)", th.crtErrno, h.r64(slot))
		}
		p1, hc1 := h.at(body.addr) // first call on the thread: the thunk allocates
		p2, hc2 := h.at(body.addr) // then the body alone
		p3, _ := h.at(body.thunk)
		if p1 == 0 || p1 != p2 || p1 != p3 || p1 != th.crtErrno || h.r64(slot) != p1 || hc1 != 2 || hc2 != 1 {
			t.Fatalf("_errno: %#x (%d hypercalls), %#x (%d), thunk %#x; thread %#x, slot %#x", p1, hc1, p2, hc2, p3, th.crtErrno, h.r64(slot))
		}
		if p1 != wantFirst {
			t.Fatalf("_errno = %#x, with WINEMU_GUESTCRT=0 it is %#x: the heap moved", p1, wantFirst)
		}
		// the Go side (setErrno) and the guest see the same cell
		h.E.crt.setErrno(erange)
		if h.r32(p1) != erange {
			t.Fatalf("errno cell")
		}
		// msvcrt's export is the same function
		if q, _ := h.at(gcBody(t, h, dMsvc, "_errno").addr); q != p1 {
			t.Fatalf("msvcrt!_errno = %#x, want %#x", q, p1)
		}

		// several threads: each allocates on its first call and keeps its own cell
		proc := h.gcCode(gcThreadProc(body.addr))
		const nThreads = 4
		res := h.alloc(24 * nThreads)
		var hs []uint64
		for i := 0; i < nThreads; i++ {
			th := h.call(dK32, "CreateThread", 0, 0, proc, res+uint64(24*i), 0, 0)
			if th == 0 {
				t.Fatalf("CreateThread failed: %d", h.lastError())
			}
			hs = append(hs, th)
		}
		for _, th := range hs {
			if r := h.call(dK32, "WaitForSingleObject", th, 10000); r != 0 {
				t.Fatalf("WaitForSingleObject = %#x", r)
			}
		}
		seen := map[uint64]bool{p1: true}
		for i := 0; i < nThreads; i++ {
			blk := res + uint64(24*i)
			a, b, v := h.r64(blk), h.r64(blk+8), h.r64(blk+16)
			if a == 0 || a != b || seen[a] || v != blk&0xFFFFFFFF {
				t.Fatalf("thread %d: _errno %#x then %#x, value %#x (want %#x); distinct: %v", i, a, b, v, blk&0xFFFFFFFF, !seen[a])
			}
			seen[a] = true
		}
		for _, th := range h.E.threads {
			if got := h.E.Mem.R64(th.TEB + tebCrtErrno); got != th.crtErrno {
				t.Fatalf("thread %d: slot %#x, crtErrno %#x", th.ID, got, th.crtErrno)
			}
		}
		if h.r32(p1) != erange {
			t.Fatalf("the main thread's errno changed")
		}
	})
}

func TestGuestCRTLastErrorTls(t *testing.T) {
	gcOn(t)
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		get, set, tls := gcBody(t, h, dK32, "GetLastError"), gcBody(t, h, dK32, "SetLastError"), gcBody(t, h, dK32, "TlsGetValue")
		teb := h.E.Cur.TEB
		h.w32(teb+0x6C, 0xC0FFEE11) // the field behind LastErrorValue
		for _, v := range []uint64{0, 5, 87, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xDEAD_BEEF_0000_0007} {
			for _, addr := range []uint64{set.addr, set.thunk} {
				h.w32(teb+0x68, 0x12345678)
				r, hc := h.at(addr, v)
				if r != 0 || h.r32(teb+0x68) != uint32(v) || h.r32(teb+0x6C) != 0xC0FFEE11 || (hc == 1) != (addr == set.addr) {
					t.Fatalf("SetLastError(%#x) at %s: rax %#x, value %#x, %d hypercalls", v, h.E.symbolize(addr), r, h.r32(teb+0x68), hc)
				}
				g1, hc := h.at(get.addr, 0x1111, 0x2222)
				g2, _ := h.at(get.thunk)
				if g1 != uint64(uint32(v)) || g2 != g1 || hc != 1 {
					t.Fatalf("GetLastError after %#x: body %#x, thunk %#x, %d hypercalls", v, g1, g2, hc)
				}
			}
		}

		// TlsGetValue
		for _, i := range []uint64{0, 1, 5, 62, 63, 64, 65, 100, 1087} {
			if r := h.call(dK32, "TlsSetValue", i, 0xAB00_0000_0000_0000|i<<8|1); r != 1 {
				t.Fatalf("TlsSetValue(%d) failed", i)
			}
		}
		for _, i := range []uint64{0, 1, 2, 5, 62, 63, 64, 65, 100, 101, 1087, 1088, 5000, 0xFFFFFFFF,
			0xDEAD_BEEF_0000_0005, 0xDEAD_BEEF_0000_0040, 0x1_0000_0000 + 1088} {
			h.setLastError(77)
			r1, hc := h.at(tls.addr, i)
			e1 := h.lastError()
			h.setLastError(77)
			r2, _ := h.at(tls.thunk, i)
			e2 := h.lastError()
			idx := uint32(i)
			var want uint64
			wantErr := uint32(0)
			switch {
			case idx >= 1088:
				wantErr = errInvalidParameter
			case idx <= 1 || idx == 5 || idx >= 62 && idx <= 65 || idx == 100 || idx == 1087:
				want = 0xAB00_0000_0000_0000 | uint64(idx)<<8 | 1
			}
			if r2 != want || e2 != wantErr {
				t.Fatalf("TlsGetValue(%#x): the Go version returns %#x, last error %d; want %#x, %d", i, r2, e2, want, wantErr)
			}
			if r1 != r2 || e1 != e2 || (hc == 1) != (idx < 64) {
				t.Fatalf("TlsGetValue(%#x): body %#x / error %d (%d hypercalls), thunk %#x / error %d", i, r1, e1, hc, r2, e2)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 3. faults inside a body

// gcCaller is a guest function with unwind data that calls the function whose
// address is patched in at +6:
//
//	00: 48 83 ec 28                    sub rsp, 0x28
//	04: 48 b8 <imm64>                  movabs rax, fn
//	0e: ff d0                          call rax
//	10: 48 83 c4 28                    add rsp, 0x28
//	14: c3                             ret
//
// At +0x20 its RUNTIME_FUNCTION {0, 0x15, 0x30}; at +0x30 its UNWIND_INFO:
// version 1 with UNW_FLAG_EHANDLER, prolog 4 bytes, one code
// (UWOP_ALLOC_SMALL 0x28 at offset 4), then the handler's RVA.
const (
	gcCallerRet     = 0x10
	gcCallerPdata   = 0x20
	gcCallerUnwind  = 0x30
	gcCallerHandler = 0x40 // movabs rax, handler stub; jmp rax
)

type gcFault struct {
	code     uint32
	flags    uint32
	addr     uint64 // ExceptionAddress
	params   []uint64
	ctx      []byte // the CONTEXT record
	rip, rsp uint64
	ctlPC    uint64 // DISPATCHER_CONTEXT.ControlPc of the caller's frame
	frame    uint64 // its establisher frame
	unwRip   uint64 // after RtlVirtualUnwind of the context
	unwRsp   uint64
	fnEntry  uint64 // RtlLookupFunctionEntry(rip)
	imgBase  uint64
}

// gcFaultRun calls target(args) through gcCaller and returns what the
// caller's exception handler saw; nil if no exception was raised.
func gcFaultRun(t *testing.T, h *testEmu, target uint64, args ...uint64) *gcFault {
	t.Helper()
	e := h.E
	var got *gcFault
	const marker = 0xFA17_FA17
	handler := e.stub("guestcrt-test", fmt.Sprintf("handler%d", len(e.hle)), func(e *Emu) uint64 {
		rec, frame, ctxA, disp := e.Arg(0), e.Arg(1), e.Arg(2), e.Arg(3)
		m := e.Mem
		f := &gcFault{code: m.R32(rec), flags: m.R32(rec + 4), addr: m.R64(rec + 0x10), ctx: m.ReadBytes(ctxA, ctxSize),
			rip: m.R64(ctxA + ctxRip), rsp: m.R64(ctxA + ctxRegs + 8*cpu.RSP), ctlPC: m.R64(disp), frame: frame}
		for i := uint32(0); i < m.R32(rec+0x18); i++ {
			f.params = append(f.params, m.R64(rec+0x20+uint64(8*i)))
		}
		// what a guest unwinder sees: no function entry, so a leaf unwind
		scratch := e.heapAlloc(ctxSize+64, true)
		m.Write(scratch, f.ctx)
		k32, _ := e.LoadDLL(dK32)
		lookup, _ := e.GetExport(k32, "RtlLookupFunctionEntry", 0, false)
		unwind, _ := e.GetExport(k32, "RtlVirtualUnwind", 0, false)
		f.fnEntry = e.CallGuest(lookup, f.rip, scratch+ctxSize, 0)
		f.imgBase = m.R64(scratch + ctxSize)
		e.CallGuest(unwind, 0, f.imgBase, f.rip, f.fnEntry, scratch, scratch+ctxSize+8, scratch+ctxSize+16, 0)
		f.unwRip, f.unwRsp = m.R64(scratch+ctxRip), m.R64(scratch+ctxRegs+8*cpu.RSP)
		got = f
		// continue in the caller, behind its call
		m.W64(ctxA+ctxRip, f.ctlPC)
		m.W64(ctxA+ctxRegs+8*cpu.RSP, f.rsp+8)
		m.W64(ctxA+ctxRegs+8*cpu.RAX, marker)
		return 0 // ExceptionContinueExecution
	})
	code := make([]byte, 0x50)
	copy(code, []byte{0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3})
	le.PutUint64(code[6:], target)
	le.PutUint32(code[gcCallerPdata:], 0)
	le.PutUint32(code[gcCallerPdata+4:], 0x15)
	le.PutUint32(code[gcCallerPdata+8:], gcCallerUnwind)
	copy(code[gcCallerUnwind:], []byte{0x01 | unwFlagEHandler<<3, 4, 1, 0, 4, 0x42, 0, 0})
	// the handler's RVA is unsigned: reach the stub through a slot of the image
	copy(code[gcCallerHandler:], []byte{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0}) // movabs rax, handler; jmp rax
	le.PutUint64(code[gcCallerHandler+2:], handler)
	le.PutUint32(code[gcCallerUnwind+8:], gcCallerHandler)
	base := h.gcCode(code)
	h.write(base, code)
	e.funcTables = append(e.funcTables, dynFuncTable{base + gcCallerPdata, 1, base})
	defer func() { e.funcTables = e.funcTables[:len(e.funcTables)-1] }()

	r, _ := h.at(base, args...)
	if got == nil {
		return nil
	}
	if r != marker {
		t.Fatalf("the handler's resume did not reach the caller (rax %#x)", r)
	}
	if got.ctlPC != base+gcCallerRet || got.frame != got.rsp+8 {
		t.Fatalf("dispatcher: ControlPc %#x (want %#x), frame %#x, fault rsp %#x", got.ctlPC, base+gcCallerRet, got.frame, got.rsp)
	}
	if got.fnEntry != 0 || got.unwRip != base+gcCallerRet || got.unwRsp != got.rsp+8 {
		t.Fatalf("guest unwind from the body: function entry %#x, rip %#x (want %#x), rsp %#x (want %#x)",
			got.fnEntry, got.unwRip, base+gcCallerRet, got.unwRsp, got.rsp+8)
	}
	return got
}

func TestGuestCRTFaults(t *testing.T) {
	gcOn(t)
	type fcase struct {
		name  string
		dll   string
		fn    string
		write uint64 // 1: the faulting access is a store
		args  func(a, b gcArena) []uint64
		// the bytes the function may touch through the faulting pointer
		lo, n func(a, b gcArena) uint64
		// the body leaves the call to its thunk
		thunk bool
	}
	cases := []fcase{
		{"memcpy store past the end", dVc, "memcpy", 1,
			func(a, b gcArena) []uint64 { return []uint64{a.hi - 20, b.lo + 0x100, 48} },
			func(a, b gcArena) uint64 { return a.hi - 20 }, func(a, b gcArena) uint64 { return 48 }, false},
		{"memcpy load past the end", dVc, "memcpy", 0,
			func(a, b gcArena) []uint64 { return []uint64{b.lo + 0x100, a.hi - 5, 13} },
			func(a, b gcArena) uint64 { return a.hi - 5 }, func(a, b gcArena) uint64 { return 13 }, false},
		{"memcpy 100 bytes, load past the end", dUcrt, "memcpy", 0,
			func(a, b gcArena) []uint64 { return []uint64{b.lo + 0x100, a.hi - 70, 100} },
			func(a, b gcArena) uint64 { return a.hi - 70 }, func(a, b gcArena) uint64 { return 100 }, false},
		{"memmove backwards, store past the end", dUcrt, "memmove", 1,
			func(a, b gcArena) []uint64 { return []uint64{a.hi - 90, a.hi - 120, 100} },
			func(a, b gcArena) uint64 { return a.hi - 90 }, func(a, b gcArena) uint64 { return 100 }, false},
		{"memmove store before the start", dNt, "memmove", 1,
			func(a, b gcArena) []uint64 { return []uint64{a.lo - 3, b.lo + 0x100, 7} },
			func(a, b gcArena) uint64 { return a.lo - 3 }, func(a, b gcArena) uint64 { return 7 }, false},
		{"memset past the end", dUcrt, "memset", 1,
			func(a, b gcArena) []uint64 { return []uint64{a.hi - 100, 0xEE, 200} },
			func(a, b gcArena) uint64 { return a.hi - 100 }, func(a, b gcArena) uint64 { return 200 }, false},
		{"memset 3 bytes past the end", dMsvc, "memset", 1,
			func(a, b gcArena) []uint64 { return []uint64{a.hi - 2, 0xEE, 3} },
			func(a, b gcArena) uint64 { return a.hi - 2 }, func(a, b gcArena) uint64 { return 3 }, false},
		{"memcmp past the end", dUcrt, "memcmp", 0,
			func(a, b gcArena) []uint64 { return []uint64{b.lo + 0x100, a.hi - 30, 64} },
			func(a, b gcArena) uint64 { return a.hi - 30 }, func(a, b gcArena) uint64 { return 64 }, true},
		{"memcmp behind the end", dUcrt, "memcmp", 0,
			func(a, b gcArena) []uint64 { return []uint64{b.lo + 0x100, a.hi + 3, 64} },
			func(a, b gcArena) uint64 { return a.hi + 3 }, func(a, b gcArena) uint64 { return 1 }, false},
		{"strncmp without NUL before the end", dUcrt, "strncmp", 0,
			func(a, b gcArena) []uint64 { return []uint64{a.hi - 11, b.lo + 0x100, 1000} },
			func(a, b gcArena) uint64 { return a.hi - 11 }, func(a, b gcArena) uint64 { return 1000 }, false},
	}
	type result struct {
		eng string
		f   *gcFault
	}
	results := map[string][]result{}
	gcEachEngine(t, func(t *testing.T, h *testEmu, eng gcEngine) {
		a, b := h.arena(0), h.arena(1)
		for _, fc := range cases {
			// equal non-zero bytes everywhere, so the compares run into the end
			h.E.Mem.Fill(a.lo, 0x55, a.hi-a.lo)
			h.E.Mem.Fill(b.lo, 0x55, b.hi-b.lo)
			body := gcBody(t, h, fc.dll, fc.fn)
			args := fc.args(a, b)
			f := gcFaultRun(t, h, body.addr, args...)
			if f == nil {
				t.Fatalf("%s: no exception", fc.name)
			}
			lo, n := fc.lo(a, b), fc.n(a, b)
			if f.code != cpu.ExcAccessViolation || f.flags != 0 || len(f.params) != 2 {
				t.Fatalf("%s: exception %#x flags %#x params %#x", fc.name, f.code, f.flags, f.params)
			}
			if f.params[0] != fc.write {
				t.Errorf("%s: access type %d, want %d", fc.name, f.params[0], fc.write)
			}
			if fa := f.params[1]; fa < lo || fa >= lo+n || h.E.Mem.Valid(fa) {
				t.Errorf("%s: fault address %#x, want an unmapped byte of [%#x, %#x)", fc.name, fa, lo, lo+n)
			}
			if fc.thunk {
				if f.addr != body.thunk || f.rip != body.thunk {
					t.Errorf("%s: exception address %#x, rip %#x; want the thunk %#x", fc.name, f.addr, f.rip, body.thunk)
				}
			} else if f.addr != f.rip || f.rip < body.addr || f.rip >= body.addr+body.size {
				t.Errorf("%s: exception address %#x, rip %#x; want both inside the body %#x+%#x", fc.name, f.addr, f.rip, body.addr, body.size)
			}
			// the Go version: same exception code and access type, at the thunk
			g := gcFaultRun(t, h, body.thunk, args...)
			if g == nil || g.code != f.code || g.params[0] != f.params[0] || g.rip != body.thunk {
				t.Errorf("%s: the Go version raises %+v", fc.name, g)
			} else if fa := g.params[1]; fa < lo || fa >= lo+n {
				t.Errorf("%s: the Go version's fault address %#x", fc.name, fa)
			} else if (fc.fn == "memcmp" || fc.fn == "strncmp") && fa != f.params[1] {
				t.Errorf("%s: fault address %#x, the Go version's %#x", fc.name, f.params[1], fa)
			}
			results[fc.name] = append(results[fc.name], result{eng.name, f})
		}
	})
	// every engine reports the same exception with the same CONTEXT
	for name, rs := range results {
		for _, r := range rs[1:] {
			f, g := rs[0].f, r.f
			if f.addr != g.addr || f.params[0] != g.params[0] || f.params[1] != g.params[1] {
				t.Errorf("%s: %s reports address %#x params %#x, %s address %#x params %#x", name, rs[0].eng, f.addr, f.params, r.eng, g.addr, g.params)
			}
			if !bytes.Equal(f.ctx, g.ctx) {
				for i := range f.ctx {
					if f.ctx[i] != g.ctx[i] {
						t.Errorf("%s: CONTEXT of %s and %s differ at offset %#x (%#x, %#x)", name, rs[0].eng, r.eng, i, f.ctx[i], g.ctx[i])
						break
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// 4. kill switch and layout

type gcExport struct {
	addr  uint64
	thunk bool // the address holds a hypercall thunk
}

type gcLayout struct {
	base, size uint64
	bodies     int
	exports    map[string]gcExport
}

func gcLayoutOf(t *testing.T, h *testEmu) map[string]gcLayout {
	t.Helper()
	out := map[string]gcLayout{}
	for _, dll := range []string{dNt, dK32, dUcrt, dMsvc, dVc, dAdv, "ws2_32.dll"} {
		m, err := h.E.LoadDLL(dll)
		if err != nil {
			t.Fatal(err)
		}
		l := gcLayout{base: m.Base, size: m.Size, bodies: len(m.bodies), exports: map[string]gcExport{}}
		for n, a := range m.exports {
			l.exports[n] = gcExport{a, m.table.funcs[n].fn != nil && h.r32(a)&0xFFFF == 0x040F && h.E.Mem.R8(a+6) == 0xC3}
		}
		out[dll] = l
	}
	return out
}

var gcNames = map[string][]string{
	dNt:   {"memcpy", "memmove", "memset", "memcmp", "strncmp"},
	dVc:   {"memcpy", "memmove", "memset", "memcmp", "strncmp"},
	dUcrt: {"memcpy", "memmove", "memset", "memcmp", "strncmp", "_errno"},
	dMsvc: {"memcpy", "memmove", "memset", "memcmp", "strncmp", "_errno"},
	dK32:  {"GetLastError", "SetLastError", "TlsGetValue"},
}

func TestGuestCRTKillSwitch(t *testing.T) {
	gcOn(t)
	on := newTestEmu(t)
	lon := gcLayoutOf(t, on)

	check := func(what string, h *testEmu) {
		loff := gcLayoutOf(t, h)
		for dll, off := range loff {
			o := lon[dll]
			if off.bodies != 0 {
				t.Errorf("%s: %s has %d bodies", what, dll, off.bodies)
			}
			if o.base != off.base || o.size != off.size || len(o.exports) != len(off.exports) {
				t.Errorf("%s: %s at %#x+%#x with %d exports; with bodies %#x+%#x, %d", what, dll, off.base, off.size, len(off.exports), o.base, o.size, len(o.exports))
			}
			isBody := map[string]bool{}
			for _, n := range gcNames[dll] {
				isBody[n] = true
			}
			nb := 0
			for n, x := range off.exports {
				y := o.exports[n]
				switch {
				case isBody[n]:
					nb++
					m, _ := on.E.LoadDLL(dll)
					b := m.guestBodyAt(y.addr)
					if !x.thunk || b == nil || b.thunk != x.addr || y.thunk {
						t.Errorf("%s: %s!%s: export %#x (thunk %v); with bodies %#x, body %+v", what, dll, n, x.addr, x.thunk, y.addr, b)
					}
				case x != y:
					t.Errorf("%s: %s!%s moved: %#x, with bodies %#x", what, dll, n, x.addr, y.addr)
				}
			}
			if nb != len(gcNames[dll]) || o.bodies != nb {
				t.Errorf("%s: %s: %d of %d functions exported, %d bodies when on", what, dll, nb, len(gcNames[dll]), o.bodies)
			}
		}
		// the functions work through their thunks
		p := h.alloc(64)
		h.write(p, []byte("abcdefgh"))
		if r := h.call(dUcrt, "memcpy", p+16, p, 8); r != p+16 || string(h.read(p+16, 8)) != "abcdefgh" {
			t.Errorf("%s: memcpy through the thunk", what)
		}
		h.call(dK32, "SetLastError", 1234)
		if h.call(dK32, "GetLastError") != 1234 || h.call(dUcrt, "_errno") == 0 {
			t.Errorf("%s: GetLastError / _errno through the thunk", what)
		}
	}
	t.Run("env", func(t *testing.T) {
		t.Setenv("WINEMU_GUESTCRT", "0")
		check("WINEMU_GUESTCRT=0", newTestEmu(t))
	})
	t.Run("trace", func(t *testing.T) {
		check("-trace", newTestEmu(t, func(o *Options) { o.Trace = true }))
	})
	t.Run("other values", func(t *testing.T) {
		t.Setenv("WINEMU_GUESTCRT", "1")
		if h := newTestEmu(t); len(gcLayoutOf(t, h)[dUcrt].exports) == 0 || gcBody(t, h, dUcrt, "memcpy") == nil {
			t.Errorf("WINEMU_GUESTCRT=1 turned the bodies off")
		}
	})
}

// GetProcAddress, API-set modules and the module queries see the body.
func TestGuestCRTResolution(t *testing.T) {
	gcOn(t)
	h := newTestEmu(t)
	for _, tc := range []struct{ via, canon, fn string }{
		{dUcrt, dUcrt, "memcpy"}, {"api-ms-win-crt-string-l1-1-0.dll", dUcrt, "strncmp"},
		{"api-ms-win-crt-private-l1-1-0.dll", dUcrt, "memmove"}, {"api-ms-win-crt-runtime-l1-1-0.dll", dUcrt, "_errno"},
		{"kernelbase.dll", dK32, "TlsGetValue"}, {"api-ms-win-core-errorhandling-l1-1-0.dll", dK32, "GetLastError"},
		{"api-ms-win-core-processthreads-l1-1-0.dll", dK32, "TlsGetValue"}, {dVc, dVc, "memset"}, {dNt, dNt, "memcmp"},
		{"msvcr120.dll", dMsvc, "memcpy"},
	} {
		body := gcBody(t, h, tc.canon, tc.fn)
		m, err := h.E.LoadDLL(tc.via)
		if err != nil {
			t.Fatal(err)
		}
		if a, ok := h.E.GetExport(m, tc.fn, 0, false); !ok || a != body.addr {
			t.Errorf("GetExport(%s, %s) = %#x, want the body %#x", tc.via, tc.fn, a, body.addr)
		}
		hm := h.call(dK32, "GetModuleHandleA", h.astr(tc.via))
		if a := h.call(dK32, "GetProcAddress", hm, h.astr(tc.fn)); a != body.addr {
			t.Errorf("GetProcAddress(%s, %s) = %#x, want the body %#x", tc.via, tc.fn, a, body.addr)
		}
		canon, _ := h.E.LoadDLL(tc.canon)
		out := h.alloc(16)
		if r := h.call(dK32, "GetModuleHandleExA", 4 /* FROM_ADDRESS */, body.addr+1, out); r != 1 || h.r64(out) != canon.Base {
			t.Errorf("GetModuleHandleEx(FROM_ADDRESS, %s body) = %d, %#x; want %#x", tc.fn, r, h.r64(out), canon.Base)
		}
		if r := h.call(dK32, "RtlPcToFileHeader", body.addr+1, out); r != canon.Base || h.r64(out) != canon.Base {
			t.Errorf("RtlPcToFileHeader(%s body) = %#x", tc.fn, r)
		}
		// the export directory names the body
		if a := gcExportDir(h, canon, tc.fn); a != body.addr {
			t.Errorf("export directory of %s: %s = %#x, want %#x", tc.canon, tc.fn, a, body.addr)
		}
	}
}

// gcExportDir looks name up in m's PE export directory in guest memory.
func gcExportDir(h *testEmu, m *Module, name string) uint64 {
	ed := m.Base + 0x1000
	n := h.r32(ed + 24)
	aof, aon, aoo := m.Base+uint64(h.r32(ed+28)), m.Base+uint64(h.r32(ed+32)), m.Base+uint64(h.r32(ed+36))
	for i := uint64(0); i < uint64(n); i++ {
		if h.readAStr(m.Base+uint64(h.r32(aon+4*i))) == name {
			return m.Base + uint64(h.r32(aof+4*uint64(h.r16(aoo+2*i))))
		}
	}
	return 0
}
