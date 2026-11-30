package cpu

// QA of the J8b SSE block kinds (block_ops_sse2.go): the exhaustive
// single-instruction differential of block_sse_qa_test.go over the SSE
// opcodes of the 0F map (with an immediate byte where the opcode has one),
// with the exact set of encodings the decoder may accept; floating-point
// edge-value matrices (signed zeros, infinities, quiet and signaling NaNs
// with payloads in either operand, denormals, extremes, the integer
// conversion boundaries) for the arithmetic, the compares and the
// conversions, register and memory forms, under several MXCSR values; and
// the flags of COMIS/UCOMIS read by jcc, setcc, cmov, inc and adc, in the
// same block (after a pending lazy record) and in the next one. Each case
// runs under the reference, the block engine and (when registered) the JIT.

import (
	"math"
	"math/rand"
	"testing"

	"winemu/internal/mem"
)

// sse2QAWant is the kind the block decoder must give opcode opc with prefix
// class pf and ModRM.reg field reg: the claims of J8b, then those of J8a.
func sse2QAWant(opc uint8, pf int, isMem bool, reg uint8) OpKind {
	in := func(lo, hi uint8) bool { return opc >= lo && opc <= hi }
	switch {
	case opc == 0x58 || opc == 0x59 || in(0x5C, 0x5F):
		return KindSseArith
	case opc == 0x2E || opc == 0x2F:
		if pf == pNone || pf == p66 {
			return KindSseComis
		}
	case opc == 0x2A:
		if pf == pF3 || pf == pF2 {
			return KindSseCvtIF
		}
	case opc == 0x2C || opc == 0x2D:
		if pf == pF3 || pf == pF2 {
			return KindSseCvtFI
		}
	case opc == 0x5A, opc == 0x5B && pf != pF2, opc == 0xE6 && pf != pNone:
		return KindSseCvt
	case opc == 0xD7:
		if pf == p66 && !isMem {
			return KindSsePmovmskb
		}
	case opc == 0x70:
		if pf != pNone {
			return KindSseShuf
		}
	case opc == 0x71 || opc == 0x72:
		if pf == p66 && !isMem && (reg == 2 || reg == 4 || reg == 6) {
			return KindSseShiftI
		}
	case opc == 0x73:
		if pf == p66 && !isMem && (reg == 2 || reg == 3 || reg == 6 || reg == 7) {
			return KindSseShiftI
		}
	case in(0x60, 0x6D), in(0x74, 0x76), in(0xD1, 0xD5), in(0xD8, 0xDA), in(0xDC, 0xDE), in(0xE0, 0xE5),
		in(0xE8, 0xEA), in(0xEC, 0xEE), in(0xF1, 0xF6), in(0xF8, 0xFE):
		if pf == p66 {
			return KindSseInt
		}
	default:
		return sseQAWant(opc, pf, isMem)
	}
	return KindFallback
}

// sse2Engines runs code with setup under the block engine (and the checker
// when check is set) and the JIT and reports every difference from the
// reference.
func sse2Engines(t *testing.T, name string, code []byte, setup func(c *CPU), check bool) int {
	t.Helper()
	fails := 0
	ref := sseQARun(tMachine(t, EngineInterp, code, setup), false)
	engines := []Engine{EngineBlock, EngineCheck}
	if !check {
		engines = engines[:1]
	}
	for _, eng := range engines {
		if d := sseQADiff(ref, sseQARun(tMachine(t, eng, code, setup), false)); d != "" {
			t.Errorf("%s (engine %v): ref/new differ:%s", name, eng, d)
			fails++
		}
	}
	if jitEngine != nil && !raceOn {
		if d := sseQADiff(ref, sseQARun(tMachine(t, EngineJIT, code, setup), true)); d != "" {
			t.Errorf("%s (engine jit): ref/new differ:%s", name, d)
			fails++
		}
	}
	return fails
}

func TestSseQA2Exhaustive(t *testing.T) {
	var opcodes []uint8
	for o := 0x10; o <= 0xFF; o++ {
		if o <= 0x17 || o >= 0x28 && o <= 0x2F || o >= 0x50 && o <= 0x76 || o >= 0x78 && o <= 0x7F ||
			o == 0xC2 || o >= 0xC4 && o <= 0xC6 || o >= 0xD0 {
			opcodes = append(opcodes, uint8(o))
		}
	}
	hasImm := func(opc uint8) bool { return opc >= 0x70 && opc <= 0x73 || opc == 0xC2 || opc >= 0xC4 && opc <= 0xC6 }
	prefixes := [][]byte{nil, {0x66}, {0xF3}, {0xF2}, {0x66, 0xF3}, {0xF2, 0x66}, {0x67, 0x66}, {0xF0, 0x66}, {0x64, 0x66}, {0x65, 0xF2}}
	rexes := []uint8{0, 0x48, 0x4D}
	if testing.Short() || raceOn {
		prefixes = prefixes[:4]
		rexes = rexes[:2]
	}
	type ea struct {
		name string
		a    uint64
		two  bool
	}
	eas := []ea{
		{"mid", tData + 0x100, false},
		{"last 16", tData + 0xFFF0, false},
		{"16 straddles into unmapped", tData + 0xFFF1, false},
		{"8 straddles into unmapped", tData + 0xFFF9, false},
		{"4 straddles into unmapped", tData + 0xFFFD, false},
		{"16 straddles two chunks", tData + 0xFFF1, true},
		{"4 straddles two chunks", tData + 0xFFFD, true},
		{"unmapped", tData + 0x20000, false},
	}
	type form struct {
		tail  []byte
		isMem bool
		all   bool
	}
	forms := []form{
		{[]byte{0xC1}, false, false},
		{[]byte{0xDB}, false, false}, // reg == rm, /3
		{[]byte{0xD1}, false, false}, // /2
		{[]byte{0xE2}, false, false}, // /4
		{[]byte{0xF3}, false, false}, // /6
		{[]byte{0xFC}, false, false}, // /7
		{[]byte{0x43, 0x08}, true, true},
		{[]byte{0x04, 0xCB}, true, false},
		{[]byte{0x05, 0x00, 0x20, 0x00, 0x00}, true, false},
	}
	fails, cases := 0, 0
	for _, opc := range opcodes {
		for _, pfx := range prefixes {
			pf, plain := pNone, true
			for _, p := range pfx {
				switch p {
				case 0x66:
					if pf == pNone {
						pf = p66
					}
				case 0xF3:
					pf = pF3
				case 0xF2:
					pf = pF2
				case 0x67, 0xF0:
					plain = false
				}
			}
			for _, rex := range rexes {
				for fi, f := range forms {
					for _, imm := range []byte{0x1B, 0x05, 0x20, 0xFF} {
						if !hasImm(opc) && imm != 0x1B {
							break
						}
						instr := append([]byte{}, pfx...)
						if rex != 0 {
							instr = append(instr, rex)
						}
						instr = append(append(instr, 0x0F, opc), f.tail...)
						if hasImm(opc) {
							instr = append(instr, imm)
						}
						code := cat(instr, instr, []byte{0x48, 0x89, 0xC2}, stop())
						want := KindFallback
						if plain {
							want = sse2QAWant(opc, pf, f.isMem, f.tail[0]>>3&7)
						}
						if b := tMachine(t, EngineBlock, code, nil).decodeBlock(tCode); b == nil || b.Op(0).Kind != want {
							t.Errorf("% x: decoded as %v, want %v", instr, b.Op(0).Kind, want)
							fails++
						}
						n := 1
						switch {
						case rex == 0x48:
							n = 0
						case f.all && imm == 0x1B:
							n = len(eas)
						}
						for _, e := range eas[:n] {
							cases++
							setup := func(c *CPU) {
								if e.two {
									if _, err := c.Mem.Map(tData+mem.ChunkSize, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "data2"); err != nil {
										t.Fatal(err)
									}
								}
								r := rand.New(rand.NewSource(int64(opc)<<8 | int64(rex) | int64(fi)<<16))
								for i := range c.R {
									if i != RSP {
										c.R[i] = r.Uint64()
									}
								}
								for i := range c.X {
									r.Read(c.X[i][:])
								}
								c.R[RDI] = tData + 0x4000 // MASKMOVDQU
								c.R[RBX], c.R[11], c.R[RCX] = e.a-8, e.a-8, 1
								for _, p := range pfx {
									switch p {
									case 0x64:
										c.FSBase = 0x10
										c.R[RBX], c.R[11] = e.a-0x18, e.a-0x18
									case 0x65:
										c.GSBase = 0x20
										c.R[RBX], c.R[11] = e.a-0x28, e.a-0x28
									}
								}
								var fill [0x200]byte
								r.Read(fill[:])
								c.Mem.Write(tData+0x80, fill[:])
								c.Mem.Write(tData+0xFF00, fill[:0x100])
								c.Mem.Write(tCode+0x2000, fill[:0x40])
							}
							fails += sse2Engines(t, hexOf(instr)+" at "+e.name, code, setup, rex == 0)
							if fails > 20 {
								t.Fatal("too many failures")
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases, jit %v", cases, jitEngine != nil)
}

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	s := make([]byte, 0, 3*len(b))
	for _, x := range b {
		s = append(s, d[x>>4], d[x&15], ' ')
	}
	return string(s)
}

// ---- floating-point edge values ----

var sse2F64 = func() []uint64 {
	v := []uint64{0, 1 << 63, 0x7FF0000000000000, 0xFFF0000000000000,
		0x7FF8000000000001, 0xFFF8000000ABCDEF, 0x7FF0000000000001, 0xFFF4000000001234, 0xFFF8000000000000, 0x7FF7FFFFFFFFFFFF,
		1, 0x000FFFFFFFFFFFFF, 0x8000000000000001, 0x0010000000000000, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF}
	for _, f := range []float64{1, -1, 0.5, 1.5, 2.5, -2.5, -0.5, -1.5, 3, 1.0 / 3, 0.1, 2147483647, 2147483648, -2147483648, -2147483649,
		2147483647.5, -2147483648.5, 4294967296.5, 9223372036854775808, -9223372036854775808, 9223372036854774784,
		-9223372036854777856, 1e-320, 1e300, 1e-300} {
		v = append(v, math.Float64bits(f))
	}
	return v
}()

var sse2F32 = func() []uint32 {
	v := []uint32{0, 1 << 31, 0x7F800000, 0xFF800000, 0x7FC00001, 0xFFC12345, 0x7F800001, 0xFFA00123, 0xFFC00000, 0x7FBFFFFF,
		1, 0x007FFFFF, 0x80000001, 0x00800000, 0x7F7FFFFF, 0xFF7FFFFF}
	for _, f := range []float32{1, -1, 0.5, 1.5, 2.5, -2.5, -0.5, 3, 1.0 / 3, 0.1, 2147483648, -2147483648, 2147483520, -2147483904,
		9223372036854775808, -9223372036854775808, 9223371487098961920, 16777216, 16777215, 1e-40, 1e38, 1e-38} {
		v = append(v, math.Float32bits(f))
	}
	return v
}()

var sse2MXCSR = []uint32{0x1F80, 0x3F80, 0x5F80, 0x7F80, 0x9FC0}

// sse2Ins is [pfx] [REX] 0F opc ModRM for reg and either register rm or
// [rbx+disp8].
func sse2Ins(pfx []byte, w bool, opc byte, reg, rm int, isMem bool, disp byte) []byte {
	b := append([]byte{}, pfx...)
	rex := byte(0x40)
	if w {
		rex |= 8
	}
	if reg >= 8 {
		rex |= 4
	}
	if !isMem && rm >= 8 {
		rex |= 1
	}
	if rex != 0x40 {
		b = append(b, rex)
	}
	b = append(b, 0x0F, opc)
	if isMem {
		return append(b, 0x43|byte(reg&7)<<3, disp)
	}
	return append(b, 0xC0|byte(reg&7)<<3|byte(rm&7))
}

// sse2Pairs runs code (8 slots: destination XMM 2k, source XMM 2k+1 or the
// 16 bytes at [rbx+16k]) for every pair of values of a width-w (4 or 8)
// edge list, lanes lanes per operand, under each MXCSR value.
func sse2Pairs(t *testing.T, name string, code []byte, w, lanes int, isMem bool, mxcsrs []uint32, extra func(c *CPU)) {
	t.Helper()
	n := len(sse2F64)
	if w == 4 {
		n = len(sse2F32)
	}
	put := func(v *Vec, l int, x int) {
		if w == 4 {
			v.SetD(l, sse2F32[x])
		} else {
			v.SetQ(l, sse2F64[x])
		}
	}
	fails := 0
	for _, mx := range mxcsrs {
		for p := 0; p < n*n; p += 8 * lanes {
			setup := func(c *CPU) {
				r := rand.New(rand.NewSource(int64(p)))
				for i := range c.R {
					if i != RSP {
						c.R[i] = r.Uint64()
					}
				}
				c.R[RBX] = tData + 0x100
				c.MXCSR = mx
				c.Flags |= FlagOF | FlagSF | FlagAF | FlagCF
				for k := 0; k < 8; k++ {
					var a, b Vec
					r.Read(a[:])
					r.Read(b[:])
					for l := 0; l < lanes; l++ {
						i := (p + k*lanes + l) % (n * n)
						put(&a, l, i/n)
						put(&b, l, i%n)
					}
					c.X[2*k] = a
					if isMem {
						r.Read(c.X[2*k+1][:])
						c.Mem.Write(tData+0x100+uint64(16*k), b[:])
					} else {
						c.X[2*k+1] = b
					}
				}
				if extra != nil {
					extra(c)
				}
			}
			if fails += sse2Engines(t, name, code, setup, p == 0); fails > 8 {
				t.Fatalf("%s: too many failures (mxcsr %#x, pair %d)", name, mx, p)
			}
		}
	}
}

func TestSse2FPArith(t *testing.T) {
	for _, opc := range []byte{0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F} {
		for _, pf := range []struct {
			pfx      []byte
			w, lanes int
		}{{nil, 4, 4}, {[]byte{0x66}, 8, 2}, {[]byte{0xF3}, 4, 1}, {[]byte{0xF2}, 8, 1}} {
			for _, isMem := range []bool{false, true} {
				var code []byte
				for k := 0; k < 8; k++ {
					code = append(code, sse2Ins(pf.pfx, false, opc, 2*k, 2*k+1, isMem, byte(16*k))...)
				}
				mx := sse2MXCSR
				if testing.Short() || raceOn {
					mx = mx[:1]
				}
				sse2Pairs(t, hexOf(code[:5]), cat(code, stop()), pf.w, pf.lanes, isMem, mx, nil)
			}
		}
	}
}

// COMIS/UCOMIS: each of 8 compares follows an ADD (a pending lazy record in
// the block engine) and is read by setb/sete/setp, gathered into R8; the
// flags of the last one stay in RFLAGS.
func TestSse2Comis(t *testing.T) {
	for _, opc := range []byte{0x2E, 0x2F} {
		for _, pf := range []struct {
			pfx []byte
			w   int
		}{{nil, 4}, {[]byte{0x66}, 8}} {
			for _, isMem := range []bool{false, true} {
				for _, pending := range []bool{true, false} {
					var code []byte
					for k := 0; k < 8; k++ {
						if pending {
							code = append(code, 0x48, 0x01, 0xC8) // add rax, rcx
						}
						code = append(code, sse2Ins(pf.pfx, false, opc, 2*k, 2*k+1, isMem, byte(16*k))...)
						code = append(code, 0x0F, 0x92, 0xC2, 0x0F, 0x94, 0xC1, 0x41, 0x0F, 0x9A, 0xC1)             // setb dl; sete cl; setp r9b
						code = append(code, 0x4E, 0x8D, 0x04, 0x42, 0x4E, 0x8D, 0x04, 0x41, 0x4F, 0x8D, 0x04, 0x41) // lea r8, [rdx/rcx/r9+r8*2]
					}
					extra := func(c *CPU) { c.R[RDX], c.R[RCX], c.R[9], c.R[8] = 0, 0, 0, 0 }
					sse2Pairs(t, hexOf(code[:8]), cat(code, stop()), pf.w, 1, isMem, sse2MXCSR[:2], extra)
				}
			}
		}
	}
}

// Every condition after a compare: jcc in the block of the compare, then
// cmov, setcc, inc (CF kept) and adc in the block the jcc leads to.
func TestSse2ComisCond(t *testing.T) {
	type pair struct{ a, b float64 }
	nan := math.NaN()
	pairs := []pair{{1, 2}, {2, 1}, {1, 1}, {0, math.Copysign(0, -1)}, {nan, 1}, {1, nan}, {nan, nan}, {math.Inf(1), math.Inf(-1)}}
	for _, opc := range []byte{0x2E, 0x2F} {
		for _, sd := range []bool{false, true} {
			for cc := byte(0); cc < 16; cc++ {
				for _, pending := range []bool{true, false} {
					var code []byte
					if pending {
						code = append(code, 0x48, 0x29, 0xC8) // sub rax, rcx
					}
					var pfx []byte
					if sd {
						pfx = []byte{0x66}
					}
					code = append(code, sse2Ins(pfx, false, opc, 0, 1, false, 0)...)
					code = cat(code,
						[]byte{0x0F, 0x40 | cc, 0xEF},       // cmovcc ebp, edi
						[]byte{0x70 | cc, 0x03},             // jcc +3
						[]byte{0x48, 0xFF, 0xC2},            // inc rdx
						[]byte{0x48, 0x0F, 0x40 | cc, 0xF7}, // cmovcc rsi, rdi
						[]byte{0x0F, 0x90 | cc, 0xC3},       // setcc bl
						[]byte{0x49, 0xFF, 0xC1},            // inc r9
						[]byte{0x4D, 0x11, 0xDA},            // adc r10, r11
						stop())
					for pi, p := range pairs {
						setup := func(c *CPU) {
							r := rand.New(rand.NewSource(int64(pi)))
							for i := range c.R {
								if i != RSP {
									c.R[i] = r.Uint64()
								}
							}
							for i := range c.X {
								r.Read(c.X[i][:])
							}
							c.Flags |= FlagOF | FlagSF | FlagAF
							if sd {
								c.X[0].SetF64(0, p.a)
								c.X[1].SetF64(0, p.b)
							} else {
								c.X[0].SetF32(0, float32(p.a))
								c.X[1].SetF32(0, float32(p.b))
							}
						}
						if sse2Engines(t, hexOf(code[:12]), code, setup, true) != 0 {
							t.Fatalf("cc %d pair %d", cc, pi)
						}
					}
				}
			}
		}
	}
}

func TestSse2Conversions(t *testing.T) {
	short := testing.Short() || raceOn
	// xmm/m -> xmm: 5A (every prefix), 5B (none, 66, F3), E6 (66, F2, F3)
	for _, cv := range []struct {
		opc      byte
		pfx      []byte
		w, lanes int
	}{{0x5A, nil, 4, 2}, {0x5A, []byte{0x66}, 8, 2}, {0x5A, []byte{0xF3}, 4, 1}, {0x5A, []byte{0xF2}, 8, 1},
		{0x5B, nil, 4, 4}, {0x5B, []byte{0x66}, 4, 4}, {0x5B, []byte{0xF3}, 4, 4},
		{0xE6, []byte{0x66}, 8, 2}, {0xE6, []byte{0xF2}, 8, 2}, {0xE6, []byte{0xF3}, 4, 4}} {
		for _, isMem := range []bool{false, true} {
			var code []byte
			for k := 0; k < 8; k++ {
				code = append(code, sse2Ins(cv.pfx, false, cv.opc, 2*k, 2*k+1, isMem, byte(16*k))...)
			}
			sse2Pairs(t, hexOf(code[:5]), cat(code, stop()), cv.w, cv.lanes, isMem, sse2MXCSR, nil)
		}
	}
	// xmm/m -> r32/r64: 2C (truncation), 2D (MXCSR rounding)
	for _, opc := range []byte{0x2C, 0x2D} {
		for _, pf := range []struct {
			pfx []byte
			w   int
		}{{[]byte{0xF3}, 4}, {[]byte{0xF2}, 8}} {
			for _, w := range []bool{false, true} {
				for _, isMem := range []bool{false, true} {
					var code []byte
					for k := 0; k < 8; k++ { // destinations: rax, rcx, rdx, rsi, rdi, r8, r10, r15
						code = append(code, sse2Ins(pf.pfx, w, opc, []int{0, 1, 2, 6, 7, 8, 10, 15}[k], 2*k+1, isMem, byte(16*k))...)
					}
					sse2Pairs(t, hexOf(code[:5]), cat(code, stop()), pf.w, 1, isMem, sse2MXCSR, nil)
				}
			}
		}
	}
	// r/m32, r/m64 -> xmm: 2A
	ints := []uint64{0, 1, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF80000000, 0x7FFFFFFFFFFFFFFF, 1 << 63,
		1<<53 + 1, 1<<24 + 1, 0x7FFFFFFFFFFFFDFF, 0x7FFFFFFFFFFFFE00, 0xFFFFFFFFFEFFFFFF, 16777217, 0x1FFFFFF, 0x20000000000001,
		0x123456789ABCDEF0, 0xFEDCBA9876543210, 0x7FFFFFBF, 0x7FFFFFC0, 0x80000041, 0xFFFFFF7FFFFFFFFF, 33554433, 0x4000000000000081}
	for _, pfx := range [][]byte{{0xF3}, {0xF2}} {
		for _, w := range []bool{false, true} {
			for _, isMem := range []bool{false, true} {
				var code []byte
				srcs := []int{0, 1, 2, 6, 7, 8, 10, 15}
				for k := 0; k < 8; k++ {
					code = append(code, sse2Ins(pfx, w, 0x2A, k+4, srcs[k], isMem, byte(8*k))...)
				}
				code = cat(code, stop())
				mx := sse2MXCSR
				if short {
					mx = mx[:1]
				}
				for _, m := range mx {
					for p := 0; p < len(ints); p += 8 {
						setup := func(c *CPU) {
							r := rand.New(rand.NewSource(int64(p)))
							for i := range c.X {
								r.Read(c.X[i][:])
							}
							c.MXCSR = m
							c.R[RBX] = tData + 0x100
							for k, s := range srcs {
								v := ints[(p+k)%len(ints)]
								c.R[s] = v
								c.Mem.W64(tData+0x100+uint64(8*k), v)
							}
						}
						if sse2Engines(t, hexOf(code[:6]), code, setup, p == 0) != 0 {
							t.Fatalf("cvtsi2s: ints from %d, mxcsr %#x", p, m)
						}
					}
				}
			}
		}
	}
}
