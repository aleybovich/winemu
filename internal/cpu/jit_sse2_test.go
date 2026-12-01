package cpu_test

// Tests of the J8b SSE kinds (cpu/block_ops_sse2.go) and their native
// translation (jit/sse2.go) against the reference: per kind, form and
// register, at boundary addresses, with cold and warm lookup tables, under
// checkjit; the bail-outs of the floating-point forms (NaN results, the
// conversions' out-of-range sources) and the inputs next to them that must
// stay native; and a fuzzer mixing them with the J8a kinds, integer and
// memory ops over XMM registers seeded with special values.

import (
	"math"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
)

type sse2Case struct {
	kind cpu.OpKind
	code string
	mem  bool
	fp   int // 4, 8: XMM lanes hold moderate float32 / float64 values
}

var sse2Cases = []sse2Case{
	{cpu.KindSseArith, "f2 0f 58 c1", false, 8},                   // addsd xmm0, xmm1
	{cpu.KindSseArith, "f2 45 0f 59 fe", false, 8},                // mulsd xmm15, xmm14
	{cpu.KindSseArith, "f2 0f 5c d2", false, 8},                   // subsd xmm2, xmm2
	{cpu.KindSseArith, "f2 41 0f 5e d9", false, 8},                // divsd xmm3, xmm9
	{cpu.KindSseArith, "f3 0f 58 c1", false, 4},                   // addss xmm0, xmm1
	{cpu.KindSseArith, "f3 44 0f 59 c7", false, 4},                // mulss xmm8, xmm7
	{cpu.KindSseArith, "f3 0f 5c e5", false, 4},                   // subss xmm4, xmm5
	{cpu.KindSseArith, "f3 0f 5e f6", false, 4},                   // divss xmm6, xmm6
	{cpu.KindSseArith, "f2 0f 58 43 08", true, 8},                 // addsd xmm0, [rbx+8]
	{cpu.KindSseArith, "f2 44 0f 59 0c cb", true, 8},              // mulsd xmm9, [rbx+rcx*8]
	{cpu.KindSseArith, "f3 0f 5c 4e fd", true, 4},                 // subss xmm1, [rsi-3]
	{cpu.KindSseArith, "f3 41 0f 5e 12", true, 4},                 // divss xmm2, [r10]
	{cpu.KindSseComis, "0f 2e c1", false, 4},                      // ucomiss xmm0, xmm1
	{cpu.KindSseComis, "45 0f 2f fe", false, 4},                   // comiss xmm15, xmm14
	{cpu.KindSseComis, "66 0f 2e d2", false, 8},                   // ucomisd xmm2, xmm2
	{cpu.KindSseComis, "66 41 0f 2f d9", false, 8},                // comisd xmm3, xmm9
	{cpu.KindSseComis, "66 0f 2e 43 08", true, 8},                 // ucomisd xmm0, [rbx+8]
	{cpu.KindSseComis, "0f 2f 4e fd", true, 4},                    // comiss xmm1, [rsi-3]
	{cpu.KindSseCvtIF, "f2 0f 2a c0", false, 0},                   // cvtsi2sd xmm0, eax
	{cpu.KindSseCvtIF, "f2 49 0f 2a cd", false, 0},                // cvtsi2sd xmm1, r13
	{cpu.KindSseCvtIF, "f3 0f 2a d3", false, 0},                   // cvtsi2ss xmm2, ebx
	{cpu.KindSseCvtIF, "f3 4c 0f 2a f9", false, 0},                // cvtsi2ss xmm15, rcx
	{cpu.KindSseCvtIF, "f2 0f 2a 43 08", true, 0},                 // cvtsi2sd xmm0, dword [rbx+8]
	{cpu.KindSseCvtIF, "f2 48 0f 2a 0c cb", true, 0},              // cvtsi2sd xmm1, qword [rbx+rcx*8]
	{cpu.KindSseCvtIF, "f3 48 0f 2a 56 f8", true, 0},              // cvtsi2ss xmm2, qword [rsi-8]
	{cpu.KindSseCvtFI, "f2 0f 2c c1", false, 8},                   // cvttsd2si eax, xmm1
	{cpu.KindSseCvtFI, "f2 4c 0f 2c e9", false, 8},                // cvttsd2si r13, xmm1
	{cpu.KindSseCvtFI, "f3 0f 2c d3", false, 4},                   // cvttss2si edx, xmm3
	{cpu.KindSseCvtFI, "f3 49 0f 2c c8", false, 4},                // cvttss2si rcx, xmm8
	{cpu.KindSseCvtFI, "f2 0f 2c 43 08", true, 8},                 // cvttsd2si eax, [rbx+8]
	{cpu.KindSseCvtFI, "f3 48 0f 2c 46 fd", true, 4},              // cvttss2si rax, [rsi-3]
	{cpu.KindSseCvt, "f3 0f e6 c1", false, 0},                     // cvtdq2pd xmm0, xmm1
	{cpu.KindSseCvt, "f3 45 0f e6 c9", false, 0},                  // cvtdq2pd xmm9, xmm9
	{cpu.KindSseCvt, "f3 0f e6 43 08", true, 0},                   // cvtdq2pd xmm0, [rbx+8]
	{cpu.KindSseInt, "66 0f 60 c1", false, 0},                     // punpcklbw xmm0, xmm1
	{cpu.KindSseInt, "66 45 0f 61 fe", false, 0},                  // punpcklwd xmm15, xmm14
	{cpu.KindSseInt, "66 0f 62 d2", false, 0},                     // punpckldq xmm2, xmm2
	{cpu.KindSseInt, "66 0f 6c d9", false, 0},                     // punpcklqdq xmm3, xmm1
	{cpu.KindSseInt, "66 0f 68 c1", false, 0},                     // punpckhbw
	{cpu.KindSseInt, "66 0f 69 c1", false, 0},                     // punpckhwd
	{cpu.KindSseInt, "66 0f 6a c1", false, 0},                     // punpckhdq
	{cpu.KindSseInt, "66 44 0f 6d c1", false, 0},                  // punpckhqdq xmm8, xmm1
	{cpu.KindSseInt, "66 0f 74 c1", false, 0},                     // pcmpeqb
	{cpu.KindSseInt, "66 0f 75 c0", false, 0},                     // pcmpeqw xmm0, xmm0
	{cpu.KindSseInt, "66 0f 76 c1", false, 0},                     // pcmpeqd
	{cpu.KindSseInt, "66 0f 64 c1", false, 0},                     // pcmpgtb
	{cpu.KindSseInt, "66 0f 65 c1", false, 0},                     // pcmpgtw
	{cpu.KindSseInt, "66 0f 66 c1", false, 0},                     // pcmpgtd
	{cpu.KindSseInt, "66 0f fc c1", false, 0},                     // paddb
	{cpu.KindSseInt, "66 0f fd c1", false, 0},                     // paddw
	{cpu.KindSseInt, "66 0f fe c1", false, 0},                     // paddd
	{cpu.KindSseInt, "66 0f d4 c1", false, 0},                     // paddq
	{cpu.KindSseInt, "66 0f f8 c1", false, 0},                     // psubb
	{cpu.KindSseInt, "66 0f f9 c1", false, 0},                     // psubw
	{cpu.KindSseInt, "66 0f fa c1", false, 0},                     // psubd
	{cpu.KindSseInt, "66 0f fb c1", false, 0},                     // psubq
	{cpu.KindSseInt, "66 0f 60 43 08", true, 0},                   // punpcklbw xmm0, [rbx+8]
	{cpu.KindSseInt, "66 44 0f 74 0c cb", true, 0},                // pcmpeqb xmm9, [rbx+rcx*8]
	{cpu.KindSseInt, "66 0f fe 4e fd", true, 0},                   // paddd xmm1, [rsi-3]
	{cpu.KindSsePmovmskb, "66 0f d7 c1", false, 0},                // pmovmskb eax, xmm1
	{cpu.KindSsePmovmskb, "66 45 0f d7 ef", false, 0},             // pmovmskb r13d, xmm15
	{cpu.KindSsePmovmskb, "66 41 0f d7 d8", false, 0},             // pmovmskb ebx, xmm8
	{cpu.KindSseShuf, "66 0f 70 c1 1b", false, 0},                 // pshufd xmm0, xmm1, 0x1b
	{cpu.KindSseShuf, "66 45 0f 70 c9 e4", false, 0},              // pshufd xmm9, xmm9, 0xe4
	{cpu.KindSseShuf, "66 0f 70 d2 4e", false, 0},                 // pshufd xmm2, xmm2, 0x4e
	{cpu.KindSseShuf, "66 0f 70 43 08 93", true, 0},               // pshufd xmm0, [rbx+8], 0x93
	{cpu.KindSseLogicM, "0f 57 43 08", true, 0},                   // xorps xmm0, [rbx+8]
	{cpu.KindSseLogicM, "66 44 0f 54 0c cb", true, 0},             // andpd xmm9, [rbx+rcx*8]
	{cpu.KindSseLogicM, "0f 55 4e fd", true, 0},                   // andnps xmm1, [rsi-3]
	{cpu.KindSseLogicM, "66 0f eb 13", true, 0},                   // por xmm2, [rbx]
	{cpu.KindSseLogicM, "66 41 0f ef 1a", true, 0},                // pxor xmm3, [r10]
	{cpu.KindSseLogicM, "64 66 0f db 04 25 10 00 00 00", true, 0}, // pand xmm0, fs:[0x10]
}

// fpSetup is sseSetup with moderate, distinct float32 (w 4) or float64
// (w 8) values in every XMM lane and all over the data the tests address
// (no NaN results, conversions in range).
func fpSetup(s int64, tweak func(c *cpu.CPU), w int) func(c *cpu.CPU) {
	base := sseSetup(s, tweak)
	if w == 0 {
		return base
	}
	return func(c *cpu.CPU) {
		base(c)
		r := rand.New(rand.NewSource(s ^ 0xF10A7))
		val := func() float64 { return (r.Float64() - 0.5) * math.Ldexp(1, r.Intn(40)-10) }
		var buf [0x10000]byte
		for o := 0; o < len(buf); o += w {
			var v cpu.Vec
			if w == 4 {
				v.SetF32(0, float32(val()))
			} else {
				v.SetF64(0, val())
			}
			copy(buf[o:], v[:w])
		}
		for i := range c.X {
			copy(c.X[i][:], buf[16*i:])
		}
		c.Mem.Write(cpu.TData, buf[:])
	}
}

func TestJITSse2Kinds(t *testing.T) {
	x := newExec(t, 8<<20)
	x.SetCountMem(true)
	for _, tc := range sse2Cases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(0).Kind; k != tc.kind {
			t.Fatalf("%s: op 0 is %v, want %v", tc.code, k, tc.kind)
		}
		st0 := x.Stats()
		tweaks := sseTweaks()
		if !tc.mem {
			tweaks = tweaks[:1]
		}
		fp := tc.fp
		if tc.mem && fp != 0 { // unaligned operands are arbitrary bits: the checks below hold for integer data only
			fp = -fp
		}
		for ti, tw := range tweaks {
			for s := range int64(4) {
				w := fp
				if w < 0 {
					w = 0
				}
				setup := fpSetup(s, tw, w)
				for _, warm := range []bool{false, true} {
					var wf func(*cpu.CPU)
					if warm {
						wf = warmData
					}
					res, d := cpu.CompareDirect(t, x, code, setup, 100, wf, false)
					if d != "" {
						t.Errorf("%v %s tweak %d setup %d warm %v: %s", tc.kind, tc.code, ti, s, warm, d)
						continue
					}
					switch {
					case fp < 0: // random operand bits: NaNs and out-of-range values may bail out
					case !tc.mem && res.First.Reason != cpu.ExitExt:
						t.Errorf("%v %s setup %d: exit %+v, want the block end", tc.kind, tc.code, s, res.First)
					case tc.mem && !warm && res.First.Reason != cpu.ExitSlowPath:
						t.Errorf("%v %s tweak %d: cold table: exit %+v, want slowpath", tc.kind, tc.code, ti, res.First)
					case tc.mem && warm && ti == 0 && res.First.Reason != cpu.ExitExt:
						t.Errorf("%v %s: warm table: exit %+v, want the block end", tc.kind, tc.code, res.First)
					}
				}
				if d := cpu.CompareCheckJIT(t, x, code, setup, 100); d != "" {
					t.Errorf("%v %s tweak %d setup %d: ref/checkjit:%s", tc.kind, tc.code, ti, s, d)
				}
			}
		}
		st := x.Stats()
		switch {
		case tc.mem && st.FastLoads == st0.FastLoads:
			t.Errorf("%v %s: no fast-path access (%+v)", tc.kind, tc.code, st)
		case !tc.mem && (st.FastStores != st0.FastStores || st.FastLoads != st0.FastLoads):
			t.Errorf("%v %s: a fast-path access (%+v)", tc.kind, tc.code, st)
		}
		if fp >= 0 && st.Untranslated != st0.Untranslated {
			t.Errorf("%v %s: untranslated exits: %v", tc.kind, tc.code, x.UntranslatedKinds())
		}
	}
}

// The forms of the J8b kinds that are not translated end the plan.
func TestJITSse2NotTranslated(t *testing.T) {
	x := newExec(t, 1<<20)
	for _, code := range []string{
		"0f 58 c1", "66 0f 59 c1", "f2 0f 5d c1", "f3 0f 5f c1", // addps, mulpd, minsd, maxss
		"f2 0f 2d c1", "f3 48 0f 2d c1", // cvtsd2si, cvtss2si (MXCSR rounding)
		"0f 5a c1", "f2 0f 5a c1", "0f 5b c1", "66 0f e6 c1", "f2 0f e6 c1", // other conversions
		"66 0f 63 c1", "66 0f f4 c1", "66 0f d1 c1", // packsswb, pmuludq, psrlw
		"f3 0f 70 c1 1b", "f2 0f 70 c1 1b", // pshufhw, pshuflw
		"66 0f 72 d0 05", "66 0f 73 d8 03", // psrld, psrldq
	} {
		c := cpu.Cat(hexBytes(code), cpu.Stop())
		for s := range int64(3) {
			res, d := cpu.CompareDirect(t, x, c, sseSetup(s, nil), 100, nil, false)
			if d != "" {
				t.Errorf("%s: %s", code, d)
			}
			if res.First.Reason == cpu.ExitExt || res.First.Reason == cpu.ExitLeft {
				t.Errorf("%s: exit %+v: translated", code, res.First)
			}
		}
	}
}

// Bail-outs: an operation x86 treats differently from the host (a NaN or
// infinite or denormal operand, a zero divisor, a product or quotient that
// may be tiny, a conversion that may not fit: jit/sse2.go) leaves before
// the op, decided on the operands (the reference computes the result and
// the MXCSR flags); the inputs next to them stay native, overflow and
// inexact results included (their flags come from the host).
func TestJITSse2Bail(t *testing.T) {
	x := newExec(t, 1<<20)
	inf, nan := math.Inf(1), math.NaN()
	snan := math.Float64frombits(0x7FF0000000000123)
	nnan := math.Float64frombits(0xFFF8000000ABCDEF)
	for _, tc := range []struct {
		code string
		a, b float64
		bail bool
	}{
		{"f2 0f 58 c1", 1, nan, true}, {"f2 0f 58 c1", nan, 1, true}, {"f2 0f 58 c1", snan, nnan, true}, {"f2 0f 58 c1", nnan, snan, true},
		{"f2 0f 58 c1", inf, -inf, true}, {"f2 0f 58 c1", inf, inf, true}, {"f2 0f 58 c1", 1e308, 1e308, false},
		{"f2 0f 58 c1", 0, math.Copysign(0, -1), false}, {"f2 0f 58 c1", 5e-324, 5e-324, true}, {"f2 0f 58 c1", 1, 2.2250738585072009e-308, true}, {"f2 0f 58 c1", 4.5e-308, -4.4e-308, false},
		{"f2 0f 5c c1", inf, inf, true}, {"f2 0f 5c c1", 1, 1, false}, {"f2 0f 5c c1", snan, 1, true},
		{"f2 0f 59 c1", 0, inf, true}, {"f2 0f 59 c1", 1e-200, 1e-200, true}, {"f2 0f 59 c1", 1e-100, 1e-100, false}, {"f2 0f 59 c1", 1e200, 1e200, false}, {"f2 0f 59 c1", 0, 1e-300, false}, {"f2 0f 59 c1", -1, nnan, true},
		{"f2 0f 5e c1", 0, 0, true}, {"f2 0f 5e c1", inf, inf, true}, {"f2 0f 5e c1", 1, 0, true}, {"f2 0f 5e c1", 1e-200, 1e200, true}, {"f2 0f 5e c1", 0, 1e300, false}, {"f2 0f 5e c1", 1e200, 1e-200, false}, {"f2 0f 5e c1", -1, 3, false},
		{"f3 0f 58 c1", 1, nan, true}, {"f3 0f 58 c1", inf, -inf, true}, {"f3 0f 58 c1", 1, 2, false},
		{"f3 0f 5c c1", nnan, 2, true}, {"f3 0f 59 c1", inf, 0, true}, {"f3 0f 5e c1", 0, 0, true}, {"f3 0f 5e c1", 1, 3, false},
		{"f2 0f 2c c1", 0, 2147483647.9, false}, {"f2 0f 2c c1", 0, 2147483648, true}, {"f2 0f 2c c1", 0, -2147483648.9, true}, {"f2 0f 2c c1", 0, -2147483647.9, false}, {"f2 0f 2c c1", 0, 5e-324, false},
		{"f2 0f 2c c1", 0, -2147483649, true}, {"f2 0f 2c c1", 0, nan, true}, {"f2 0f 2c c1", 0, inf, true}, {"f2 0f 2c c1", 0, -0.9, false},
		{"f2 48 0f 2c c1", 0, 9223372036854774784, false}, {"f2 48 0f 2c c1", 0, 9223372036854775808, true},
		{"f2 48 0f 2c c1", 0, -9223372036854775808, true}, {"f2 48 0f 2c c1", 0, -9223372036854774784, false},
		{"f2 48 0f 2c c1", 0, nan, true}, {"f2 48 0f 2c c1", 0, -inf, true}, {"f2 48 0f 2c c1", 0, 4294967296.5, false},
		{"f3 0f 2c c1", 0, 2147483520, false}, {"f3 0f 2c c1", 0, 2147483648, true}, {"f3 0f 2c c1", 0, nan, true},
		{"f3 48 0f 2c c1", 0, 9223371487098961920, false}, {"f3 48 0f 2c c1", 0, 9223372036854775808, true},
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		ss := hexBytes(tc.code)[0] == 0xF3
		setup := sseSetup(1, func(c *cpu.CPU) {})
		full := func(c *cpu.CPU) {
			setup(c)
			if ss {
				a, b := float32(tc.a), float32(tc.b)
				if tc.a != tc.a { // keep the sign and a payload
					a = math.Float32frombits(uint32(math.Float64bits(tc.a)>>32)&0x80000000 | 0x7F800000 | uint32(math.Float64bits(tc.a)>>29)&0x7FFFFF | 1)
				}
				if tc.b != tc.b {
					b = math.Float32frombits(uint32(math.Float64bits(tc.b)>>32)&0x80000000 | 0x7F800000 | uint32(math.Float64bits(tc.b)>>29)&0x7FFFFF | 1)
				}
				c.X[0].SetF32(0, a)
				c.X[1].SetF32(0, b)
			} else {
				c.X[0].SetF64(0, tc.a)
				c.X[1].SetF64(0, tc.b)
			}
		}
		res, d := cpu.CompareDirect(t, x, code, full, 100, nil, false)
		if d != "" {
			t.Errorf("%s %v %v: %s", tc.code, tc.a, tc.b, d)
		}
		if got := res.First.Reason == cpu.ExitUntranslated; got != tc.bail {
			t.Errorf("%s %v %v: exit %+v, bail-out want %v", tc.code, tc.a, tc.b, res.First, tc.bail)
		}
		if d := cpu.CompareCheckJIT(t, x, code, full, 100); d != "" {
			t.Errorf("%s %v %v: ref/checkjit:%s", tc.code, tc.a, tc.b, d)
		}
	}
}

// genSse2Instr generates one instruction of the J8b kinds (and forms next
// to them).
func genSse2Instr(r *rand.Rand) []byte {
	type form struct {
		pfx  byte // 0 none
		opc  byte
		rexw bool // REX.W random
		imm  bool
		regf int  // the ModRM.reg field, -1: any XMM register, -2: a general register that no address uses
		rr   bool // register form only
	}
	var forms []form
	for _, o := range []byte{0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0x5A} {
		for _, p := range []byte{0, 0x66, 0xF3, 0xF2} {
			forms = append(forms, form{p, o, false, false, -1, false})
			if p >= 0xF2 && o != 0x5A && o != 0x5D && o != 0x5F { // the translated ones, more often
				forms = append(forms, form{p, o, false, false, -1, false}, form{p, o, false, false, -1, false})
			}
		}
	}
	for _, o := range []byte{0x2E, 0x2F} {
		for range 4 {
			forms = append(forms, form{0, o, false, false, -1, false}, form{0x66, o, false, false, -1, false})
		}
	}
	for _, p := range []byte{0xF3, 0xF2} {
		forms = append(forms, form{p, 0x2A, true, false, -1, false}, form{p, 0x2A, true, false, -1, false},
			form{p, 0x2C, true, false, -2, false}, form{p, 0x2C, true, false, -2, false}, form{p, 0x2D, true, false, -2, false},
			form{p, 0xE6, false, false, -1, false}, form{p, 0x70, false, true, -1, false})
	}
	forms = append(forms, form{0, 0x5B, false, false, -1, false}, form{0x66, 0x5B, false, false, -1, false}, form{0xF3, 0x5B, false, false, -1, false},
		form{0x66, 0xE6, false, false, -1, false}, form{0x66, 0xD7, false, false, -2, true}, form{0x66, 0xD7, false, false, -2, true},
		form{0x66, 0x70, false, true, -1, false}, form{0x66, 0x70, false, true, -1, false},
		form{0x66, 0x71, false, true, 2, true}, form{0x66, 0x71, false, true, 4, true}, form{0x66, 0x72, false, true, 6, true},
		form{0x66, 0x73, false, true, 2, true}, form{0x66, 0x73, false, true, 3, true}, form{0x66, 0x73, false, true, 7, true},
		form{0, 0x54, false, false, -1, false}, form{0, 0x55, false, false, -1, false}, form{0x66, 0x56, false, false, -1, false}, form{0, 0x57, false, false, -1, false},
		form{0x66, 0xDB, false, false, -1, false}, form{0x66, 0xDF, false, false, -1, false}, form{0x66, 0xEB, false, false, -1, false}, form{0x66, 0xEF, false, false, -1, false})
	for _, o := range []byte{0x60, 0x61, 0x62, 0x6C, 0x68, 0x69, 0x6A, 0x6D, 0x74, 0x75, 0x76, 0x64, 0x65, 0x66, 0xFC, 0xFD, 0xFE, 0xD4,
		0xF8, 0xF9, 0xFA, 0xFB, 0x63, 0x67, 0x6B, 0xD1, 0xD3, 0xE2, 0xF2, 0xF4, 0xF5, 0xF6, 0xE0, 0xDA, 0xEA, 0xD8, 0xEC, 0xE5} {
		forms = append(forms, form{0x66, o, false, false, -1, false})
	}
	f := forms[r.Intn(len(forms))]
	rex := byte(0x40)
	if f.rexw && r.Intn(2) == 0 {
		rex |= 8
	}
	reg := byte(r.Intn(8))
	switch f.regf {
	case -1:
		if r.Intn(3) == 0 {
			rex |= 4
		}
	case -2: // rax, rdx, r8, r10
		reg = byte(r.Intn(2)) * 2
		if r.Intn(2) == 0 {
			rex |= 4
		}
	default:
		reg = byte(f.regf)
	}
	var modrm []byte
	if f.rr || r.Intn(2) == 0 {
		if r.Intn(3) == 0 {
			rex |= 1
		}
		modrm = []byte{0xC0 | reg<<3 | byte(r.Intn(8))}
	} else {
		switch r.Intn(5) {
		case 0: // [rbx+disp8]
			modrm = []byte{0x43 | reg<<3, byte(r.Intn(64) - 16)}
		case 1: // [rsi+disp32]
			modrm = []byte{0x86 | reg<<3, byte(r.Intn(256)), byte(r.Intn(16)), 0, 0}
		case 2: // [rbx+rcx*s+disp8]
			modrm = []byte{0x44 | reg<<3, byte(r.Intn(4))<<6 | 1<<3 | 3, byte(r.Intn(100))}
		case 3: // [rsp+disp8]
			modrm = []byte{0x44 | reg<<3, 0x24, byte(r.Intn(64))}
		default: // [rdi]
			modrm = []byte{0x07 | reg<<3}
		}
	}
	var b []byte
	if f.pfx != 0 {
		b = append(b, f.pfx)
	}
	if rex != 0x40 || r.Intn(4) == 0 {
		b = append(b, rex)
	}
	b = append(append(b, 0x0F, f.opc), modrm...)
	if f.imm {
		b = append(b, byte(r.Intn(256)))
	}
	if f.opc == 0x2E || f.opc == 0x2F { // a reader of the flags
		cc := byte(r.Intn(16))
		switch r.Intn(5) {
		case 0:
			b = append(b, 0x0F, 0x90|cc, 0xC2) // setcc dl
		case 1:
			b = append(b, 0x0F, 0x40|cc, 0xC2) // cmovcc eax, edx
		case 2:
			b = append(b, 0x70|cc, 0x00) // jcc +0
		case 3:
			b = append(b, 0x48, 0x11, 0xD0) // adc rax, rdx
		}
	}
	return b
}

// sse2Special plants special values in some lanes of the XMM registers.
func sse2Special(q *rand.Rand, c *cpu.CPU) {
	f64 := []uint64{0, 1 << 63, 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001, 0xFFF8000000ABCDEF, 0x7FF0000000000001,
		0xFFF4000000001234, 1, 0x7FEFFFFFFFFFFFFF, math.Float64bits(1), math.Float64bits(-2.5), math.Float64bits(3), math.Float64bits(2147483648),
		math.Float64bits(-2147483648), math.Float64bits(1e10), math.Float64bits(9223372036854775808), math.Float64bits(0.1), math.Float64bits(100)}
	f32 := []uint32{0, 1 << 31, 0x7F800000, 0xFF800000, 0x7FC00001, 0xFFC12345, 0x7F800001, 0xFFA00123, 1, 0x7F7FFFFF,
		math.Float32bits(1), math.Float32bits(-2.5), math.Float32bits(3), math.Float32bits(2147483648), math.Float32bits(1e10), math.Float32bits(0.1), math.Float32bits(100)}
	for i := range c.X {
		switch q.Intn(4) {
		case 0:
			for l := range 2 {
				c.X[i].SetQ(l, f64[q.Intn(len(f64))])
			}
		case 1:
			for l := range 4 {
				c.X[i].SetD(l, f32[q.Intn(len(f32))])
			}
		case 2:
			c.X[i].SetF64(0, float64(q.Intn(2000)-1000)/8)
			c.X[i].SetF32(2, float32(q.Intn(2000)-1000)/8)
		}
	}
}

func TestJITSse2Fuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	n := 3000
	if testing.Short() || cpu.RaceOn {
		n = 500
	}
	fails := 0
	fail := func(format string, args ...any) {
		t.Helper()
		t.Errorf(format, args...)
		if fails++; fails > 5 {
			t.Fatal("too many failures")
		}
	}
	loop := func(r *rand.Rand) []byte {
		var code []byte
		for range 1 + r.Intn(4) {
			for range 1 + r.Intn(10) {
				switch r.Intn(6) {
				case 0:
					code = append(code, genInstr(r)...)
				case 1:
					code = append(code, genMemInstr(r)...)
				case 2:
					code = append(code, genSseInstr(r)...)
				default:
					code = append(code, genSse2Instr(r)...)
				}
			}
			if r.Intn(3) == 0 {
				code = append(code, 0x48, 0x85, 0xC0, 0x75, 0x00)
			}
		}
		d := -(len(code) + 5)
		return cpu.Cat(code, []byte{0xE9, byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)}, cpu.Stop())
	}
	for _, seed := range []int64{91, 92, 93} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			code := loop(r)
			s := r.Int63()
			withX := func(base func(c *cpu.CPU)) func(c *cpu.CPU) {
				return func(c *cpu.CPU) {
					base(c)
					q := rand.New(rand.NewSource(s))
					for i := range c.X {
						q.Read(c.X[i][:])
					}
					sse2Special(q, c)
					c.MXCSR = []uint32{0x1F80, 0x3F80, 0x5F80, 0x7F80, 0x9FC0}[s%5]
				}
			}
			setup := withX(fuzzMemSetup(s, true))
			budgets := cpu.RandBudgets(r)
			if r.Intn(2) == 0 {
				for j := range budgets {
					budgets[j] *= 1 + r.Intn(20)
				}
			}
			if d := cpu.CompareEngineJIT(t, x, code, setup, budgets); d != "" {
				fail("seed %d case %d code % x: %s", seed, i, code, d)
			}
			if i%4 == 0 {
				if d := cpu.CompareCheckJIT(t, x, code, withX(fuzzMemSetup(s, false)), 1+r.Intn(200)); d != "" {
					fail("seed %d case %d code % x: ref/checkjit:%s", seed, i, code, d)
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("sse2 fuzz: %+v; untranslated by kind %v", st, x.UntranslatedKinds())
	if st.FastLoads == 0 || st.SlowPath == 0 || st.NativeInstrs < uint64(30*n) {
		t.Errorf("fuzz did not exercise the native paths: %+v", st)
	}
}
