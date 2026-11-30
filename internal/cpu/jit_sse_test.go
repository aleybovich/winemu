package cpu_test

// Tests of the SSE/SSE2 move and logic kinds (plan-jit.md J8a): the block
// handlers (block_ops_sse.go) and their native translation (jit/sse.go)
// against the reference, per kind, form and register, at boundary
// addresses, with cold and warm lookup tables, under checkjit (which also
// compares all XMM registers and MXCSR after every block), and in a fuzzer
// mixing them with integer and memory ops.

import (
	"math/rand"
	"testing"

	"winemu/internal/cpu"
)

// sseSetup is memSetup with random XMM registers (distinct per register).
func sseSetup(s int64, tweak func(c *cpu.CPU)) func(c *cpu.CPU) {
	base := memSetup(s, tweak)
	return func(c *cpu.CPU) {
		base(c)
		r := rand.New(rand.NewSource(s ^ 0x5EED))
		for i := range c.X {
			r.Read(c.X[i][:])
		}
	}
}

type sseCase struct {
	kind cpu.OpKind
	code string
	fast byte // 'l' load, 's' store, 0: no memory access
}

var sseCases = []sseCase{
	// 16-byte register moves, both directions, low and high registers
	{cpu.KindSseMovRR, "0f 10 c1", 0},          // movups xmm0, xmm1
	{cpu.KindSseMovRR, "0f 11 c1", 0},          // movups xmm1, xmm0
	{cpu.KindSseMovRR, "66 45 0f 10 f9", 0},    // movupd xmm15, xmm9
	{cpu.KindSseMovRR, "0f 28 d3", 0},          // movaps xmm2, xmm3
	{cpu.KindSseMovRR, "44 0f 29 c7", 0},       // movaps xmm7, xmm8
	{cpu.KindSseMovRR, "66 0f 28 e4", 0},       // movapd xmm4, xmm4
	{cpu.KindSseMovRR, "66 41 0f 6f ee", 0},    // movdqa xmm5, xmm14
	{cpu.KindSseMovRR, "f3 44 0f 6f d6", 0},    // movdqu xmm10, xmm6
	{cpu.KindSseMovRR, "66 0f 7f cb", 0},       // movdqa xmm3, xmm1
	{cpu.KindSseMovRR, "f3 45 0f 7f e5", 0},    // movdqu xmm13, xmm12
	{cpu.KindSseMovLowRR, "f3 0f 10 c1", 0},    // movss xmm0, xmm1 (merge)
	{cpu.KindSseMovLowRR, "f3 0f 11 c1", 0},    // movss xmm1, xmm0
	{cpu.KindSseMovLowRR, "f2 0f 10 d3", 0},    // movsd xmm2, xmm3
	{cpu.KindSseMovLowRR, "f2 45 0f 11 fb", 0}, // movsd xmm11, xmm15
	{cpu.KindSseMovLowRR, "f2 0f 10 ed", 0},    // movsd xmm5, xmm5
	{cpu.KindSseMovqRR, "f3 0f 7e c1", 0},      // movq xmm0, xmm1
	{cpu.KindSseMovqRR, "f3 45 0f 7e c9", 0},   // movq xmm9, xmm9
	{cpu.KindSseMovqRR, "66 0f d6 d3", 0},      // movq xmm3, xmm2
	{cpu.KindSseMovqRR, "66 44 0f d6 f0", 0},   // movq xmm0, xmm14
	// general register <-> xmm (pinned RAX..R9 and memory-resident R10..R15)
	{cpu.KindSseMovGX, "66 0f 6e c0", 0},    // movd xmm0, eax
	{cpu.KindSseMovGX, "66 48 0f 6e cb", 0}, // movq xmm1, rbx
	{cpu.KindSseMovGX, "66 45 0f 6e e5", 0}, // movd xmm12, r13d
	{cpu.KindSseMovGX, "66 4d 0f 6e ff", 0}, // movq xmm15, r15
	{cpu.KindSseMovGX, "66 49 0f 6e d1", 0}, // movq xmm2, r9
	{cpu.KindSseMovGX, "66 0f 6e dc", 0},    // movd xmm3, esp
	{cpu.KindSseMovXG, "66 0f 7e c0", 0},    // movd eax, xmm0
	{cpu.KindSseMovXG, "66 48 0f 7e cb", 0}, // movq rbx, xmm1
	{cpu.KindSseMovXG, "66 45 0f 7e e5", 0}, // movd r13d, xmm12
	{cpu.KindSseMovXG, "66 4d 0f 7e ff", 0}, // movq r15, xmm15
	{cpu.KindSseMovXG, "66 41 0f 7e d0", 0}, // movd r8d, xmm2
	// logic
	{cpu.KindSseLogicRR, "0f 57 c0", 0},       // xorps xmm0, xmm0
	{cpu.KindSseLogicRR, "0f 57 c1", 0},       // xorps xmm0, xmm1
	{cpu.KindSseLogicRR, "66 45 0f 57 ff", 0}, // xorpd xmm15, xmm15
	{cpu.KindSseLogicRR, "66 0f ef d3", 0},    // pxor xmm2, xmm3
	{cpu.KindSseLogicRR, "66 45 0f ef c9", 0}, // pxor xmm9, xmm9
	{cpu.KindSseLogicRR, "0f 54 c1", 0},       // andps xmm0, xmm1
	{cpu.KindSseLogicRR, "66 44 0f 54 d3", 0}, // andpd xmm10, xmm3
	{cpu.KindSseLogicRR, "0f 55 c1", 0},       // andnps xmm0, xmm1
	{cpu.KindSseLogicRR, "0f 55 d2", 0},       // andnps xmm2, xmm2
	{cpu.KindSseLogicRR, "66 41 0f 55 e6", 0}, // andnpd xmm4, xmm14
	{cpu.KindSseLogicRR, "0f 56 c1", 0},       // orps xmm0, xmm1
	{cpu.KindSseLogicRR, "66 0f 56 ff", 0},    // orpd xmm7, xmm7
	{cpu.KindSseLogicRR, "66 0f db c1", 0},    // pand xmm0, xmm1
	{cpu.KindSseLogicRR, "66 45 0f df dc", 0}, // pandn xmm11, xmm12
	{cpu.KindSseLogicRR, "66 0f eb f5", 0},    // por xmm6, xmm5
	// loads
	{cpu.KindSseLoad, "0f 10 43 08", 'l'},                   // movups xmm0, [rbx+8]
	{cpu.KindSseLoad, "66 44 0f 10 7e f8", 'l'},             // movupd xmm15, [rsi-8]
	{cpu.KindSseLoad, "0f 28 04 cb", 'l'},                   // movaps xmm0, [rbx+rcx*8] (unaligned for odd tweaks: no fault)
	{cpu.KindSseLoad, "66 0f 28 4b 01", 'l'},                // movapd xmm1, [rbx+1]
	{cpu.KindSseLoad, "66 0f 6f 53 03", 'l'},                // movdqa xmm2, [rbx+3]
	{cpu.KindSseLoad, "f3 44 0f 6f 04 53", 'l'},             // movdqu xmm8, [rbx+rdx*2]
	{cpu.KindSseLoad, "f3 0f 6f 05 10 00 00 00", 'l'},       // movdqu xmm0, [rip+0x10]
	{cpu.KindSseLoad, "64 0f 10 04 25 10 00 00 00", 'l'},    // movups xmm0, fs:[0x10]
	{cpu.KindSseLoad, "65 f3 0f 6f 0c cd 08 00 00 00", 'l'}, // movdqu xmm1, gs:[rcx*8+8]
	{cpu.KindSseLoad, "41 0f 10 1a", 'l'},                   // movups xmm3, [r10] (memory-resident base)
	{cpu.KindSseLoad, "42 0f 10 24 1b", 'l'},                // movups xmm4, [rbx+r11]
	{cpu.KindSseLoad, "f3 0f 10 43 08", 'l'},                // movss xmm0, [rbx+8]
	{cpu.KindSseLoad, "f3 44 0f 10 6e fd", 'l'},             // movss xmm13, [rsi-3]
	{cpu.KindSseLoad, "f2 0f 10 43 08", 'l'},                // movsd xmm0, [rbx+8]
	{cpu.KindSseLoad, "f2 44 0f 10 0c cb", 'l'},             // movsd xmm9, [rbx+rcx*8]
	{cpu.KindSseLoad, "f3 0f 7e 43 08", 'l'},                // movq xmm0, [rbx+8]
	{cpu.KindSseLoad, "66 0f 6e 43 08", 'l'},                // movd xmm0, [rbx+8]
	{cpu.KindSseLoad, "66 4c 0f 6e 73 08", 'l'},             // movq xmm14, [rbx+8]
	// stores
	{cpu.KindSseStore, "0f 11 43 08", 's'},                // movups [rbx+8], xmm0
	{cpu.KindSseStore, "66 44 0f 11 7e f8", 's'},          // movupd [rsi-8], xmm15
	{cpu.KindSseStore, "0f 29 04 cb", 's'},                // movaps [rbx+rcx*8], xmm0
	{cpu.KindSseStore, "66 0f 29 4b 01", 's'},             // movapd [rbx+1], xmm1
	{cpu.KindSseStore, "66 0f 7f 53 03", 's'},             // movdqa [rbx+3], xmm2
	{cpu.KindSseStore, "f3 44 0f 7f 04 53", 's'},          // movdqu [rbx+rdx*2], xmm8
	{cpu.KindSseStore, "64 0f 11 04 25 10 00 00 00", 's'}, // movups fs:[0x10], xmm0
	{cpu.KindSseStore, "41 0f 11 1a", 's'},                // movups [r10], xmm3
	{cpu.KindSseStore, "f3 0f 11 43 08", 's'},             // movss [rbx+8], xmm0
	{cpu.KindSseStore, "f2 0f 11 43 08", 's'},             // movsd [rbx+8], xmm0
	{cpu.KindSseStore, "f2 44 0f 11 0c cb", 's'},          // movsd [rbx+rcx*8], xmm9
	{cpu.KindSseStore, "66 0f 7e 43 08", 's'},             // movd [rbx+8], xmm0
	{cpu.KindSseStore, "66 4c 0f 7e 73 08", 's'},          // movq [rbx+8], xmm14
	{cpu.KindSseStore, "66 0f d6 43 08", 's'},             // movq [rbx+8], xmm0
	{cpu.KindSseStore, "0f 11 05 00 10 00 00", 0},         // movups [rip+0x1000], xmm0 (code chunk: never fast)
}

// sseTweaks are addrTweaks with R10/R11 following RBX (0 for the index).
func sseTweaks() []func(c *cpu.CPU) {
	var tw []func(c *cpu.CPU)
	for _, f := range addrTweaks() {
		tw = append(tw, func(c *cpu.CPU) {
			if f != nil {
				f(c)
			}
			c.R[10], c.R[11] = c.R[3]+5, 7
		})
	}
	return tw
}

func TestJITSseKinds(t *testing.T) {
	x := newExec(t, 8<<20)
	x.SetCountMem(true)
	for _, tc := range sseCases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(0).Kind; k != tc.kind {
			t.Fatalf("%s: op 0 is %v, want %v", tc.code, k, tc.kind)
		}
		st0 := x.Stats()
		tweaks := sseTweaks()
		mem := tc.kind == cpu.KindSseLoad || tc.kind == cpu.KindSseStore
		if !mem {
			tweaks = tweaks[:1]
		}
		for ti, tw := range tweaks {
			for s := range int64(4) {
				setup := sseSetup(s, tw)
				for _, warm := range []bool{false, true} {
					var w func(*cpu.CPU)
					if warm {
						w = warmData
					}
					// the rerun restores only the general registers: not for XOR/ANDN,
					// which are not idempotent
					res, d := cpu.CompareDirect(t, x, code, setup, 100, w, tc.kind != cpu.KindSseLogicRR)
					if d != "" {
						t.Errorf("%v %s tweak %d setup %d warm %v: %s", tc.kind, tc.code, ti, s, warm, d)
						continue
					}
					switch {
					case !mem && res.First.Reason != cpu.ExitExt:
						t.Errorf("%v %s: exit %+v, want the block end", tc.kind, tc.code, res.First)
					case mem && !warm && res.First.Reason != cpu.ExitSlowPath:
						t.Errorf("%v %s tweak %d: cold table: exit %+v, want slowpath", tc.kind, tc.code, ti, res.First)
					}
				}
				if d := cpu.CompareCheckJIT(t, x, code, setup, 100); d != "" {
					t.Errorf("%v %s tweak %d setup %d: ref/checkjit:%s", tc.kind, tc.code, ti, s, d)
				}
			}
		}
		st := x.Stats()
		switch {
		case tc.fast == 's' && st.FastStores == st0.FastStores, tc.fast == 'l' && st.FastLoads == st0.FastLoads:
			t.Errorf("%v %s: no fast-path access (%+v)", tc.kind, tc.code, st)
		case tc.fast == 0 && (st.FastStores != st0.FastStores || st.FastLoads != st0.FastLoads):
			t.Errorf("%v %s: a fast-path access (%+v)", tc.kind, tc.code, st)
		}
	}
	if st := x.Stats(); st.Untranslated != 0 {
		t.Errorf("untranslated exits: %+v %v", st, x.UntranslatedKinds())
	}
}

// Exact hit/miss expectations: every width at the chunk end (the last
// fitting offset hits, the next one straddles and exits before any change),
// unaligned aligned-moves, and accesses that are never fast.
func TestJITSseExits(t *testing.T) {
	x := newExec(t, 1<<20)
	x.SetCountMem(true)
	access := func(code string, ea uint64, n int, store bool) {
		t.Helper()
		c := cpu.Cat(hexBytes(code), cpu.Stop())
		tw := func(c *cpu.CPU) { c.R[3] = ea - 8 } // [rbx+8]
		fastOf := func() uint64 {
			if store {
				return x.Stats().FastStores
			}
			return x.Stats().FastLoads
		}
		for _, warm := range []bool{false, true} {
			var w func(*cpu.CPU)
			if warm {
				w = warmData
			}
			f0 := fastOf()
			res, d := cpu.CompareDirect(t, x, c, sseSetup(1, tw), 100, w, true)
			if d != "" {
				t.Errorf("%s ea %#x warm %v: %s", code, ea, warm, d)
				continue
			}
			fits := ea&0xffff <= 0x10000-uint64(n)
			want, fast := cpu.ExitSlowPath, uint64(0)
			switch {
			case warm && fits:
				want, fast = cpu.ExitExt, 2
			case fits: // the Go handler filled the table: the rerun hits
				fast = 1
				if res.Rerun.Reason != cpu.ExitExt {
					t.Errorf("%s ea %#x: the Go handler did not fill the table (rerun %+v)", code, ea, res.Rerun)
				}
			}
			if res.First.Reason != want || (want == cpu.ExitSlowPath && res.First.Op != 0) || fastOf()-f0 != fast {
				t.Errorf("%s ea %#x warm %v: exits %+v, fast accesses %d, want %v / %d", code, ea, warm, res, fastOf()-f0, want, fast)
			}
		}
	}
	for _, off := range []uint64{0, 0x101, 0xffef, 0xfff0, 0xfff1, 0xfff7, 0xfff8, 0xfff9, 0xfffc, 0xfffd, 0xffff} {
		for _, tc := range []struct {
			code  string
			n     int
			store bool
		}{
			{"0f 10 43 08", 16, false}, {"0f 28 43 08", 16, false}, {"66 0f 6f 43 08", 16, false}, {"f3 0f 6f 43 08", 16, false},
			{"f2 0f 10 43 08", 8, false}, {"f3 0f 7e 43 08", 8, false}, {"66 48 0f 6e 43 08", 8, false},
			{"f3 0f 10 43 08", 4, false}, {"66 0f 6e 43 08", 4, false},
			{"0f 11 43 08", 16, true}, {"0f 29 43 08", 16, true}, {"66 0f 7f 43 08", 16, true}, {"f3 0f 7f 43 08", 16, true},
			{"f2 0f 11 43 08", 8, true}, {"66 0f d6 43 08", 8, true}, {"66 48 0f 7e 43 08", 8, true},
			{"f3 0f 11 43 08", 4, true}, {"66 0f 7e 43 08", 4, true},
		} {
			access(tc.code, cpu.TData+off, tc.n, tc.store)
		}
	}

	// never fast: stores into the code chunk (self-modifying and not),
	// shared-section memory (no shared variant), unmapped memory
	for _, tc := range []struct {
		name string
		code string
		set  func(c *cpu.CPU)
	}{
		{"smc same page", "0f 11 03 48 89 c1", func(c *cpu.CPU) { c.R[3] = cpu.TCode + 3 }},
		{"smc other page", "0f 11 03 48 89 c1", func(c *cpu.CPU) { c.R[3] = cpu.TCode + 0x8000 }},
		{"shared load", "0f 10 43 08", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"shared store", "0f 11 43 08", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"shared movsd store", "f2 0f 11 43 08", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"unmapped load", "0f 10 43 08", func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x20000 }},
		{"unmapped store", "0f 11 43 08", func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x20000 }},
		{"store straddling into unmapped", "0f 11 43 08", func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x10000 - 12 }},
		{"load straddling from unmapped", "0f 10 43 08", func(c *cpu.CPU) { c.R[3] = cpu.TData - 12 }},
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		warm := func(c *cpu.CPU) {
			warmData(c)
			cpu.WarmStore(c, cpu.TCode+0x8000)
			if c.Mem.Shared(tShared) {
				cpu.WarmStore(c, tShared)
				cpu.WarmLoad(c, tShared)
				cpu.WarmShared(c, tShared)
			}
		}
		st0 := x.Stats()
		res, d := cpu.CompareDirect(t, x, code, sseSetup(2, tc.set), 100, warm, true)
		st := x.Stats()
		if d != "" || res.First.Reason != cpu.ExitSlowPath || res.First.Op != 0 || st.FastStores != st0.FastStores || st.FastLoads != st0.FastLoads {
			t.Errorf("%s: %+v %s (fast %d/%d)", tc.name, res, d, st.FastLoads-st0.FastLoads, st.FastStores-st0.FastStores)
		}
	}

	// a miss after retired ops (one of them an SSE register op whose effect
	// stays): Op, Retired and RIP are those of the stop before the store
	code := cpu.Cat(hexBytes("48 89 c1 0f 57 c0 66 48 0f 6e cb 0f 11 4b 08 48 89 c2"), cpu.Stop())
	res, d := cpu.CompareDirect(t, x, code, sseSetup(3, func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x20000 }), 100, warmData, false)
	if d != "" || res.First != (cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: 3, Retired: 3}) {
		t.Errorf("miss after 3 instructions: %+v %s", res, d)
	}
}

// genSseInstr returns one random instruction of the SSE move/logic forms
// (translated ones and neighbours that stay fallbacks: other prefixes,
// memory forms of the logic ops), with memory operands like genMemInstr's.
func genSseInstr(r *rand.Rand) []byte {
	var pre []byte
	switch r.Intn(10) {
	case 0:
		pre = []byte{0x64}
	case 1:
		pre = []byte{0x65}
	}
	type form struct {
		pfx  []byte
		opc  byte
		rexw int // 0 never, 1 random
	}
	forms := []form{
		{nil, 0x10, 0}, {nil, 0x11, 0}, {[]byte{0x66}, 0x10, 0}, {[]byte{0x66}, 0x11, 0},
		{[]byte{0xF3}, 0x10, 0}, {[]byte{0xF3}, 0x11, 0}, {[]byte{0xF2}, 0x10, 0}, {[]byte{0xF2}, 0x11, 0},
		{nil, 0x28, 0}, {nil, 0x29, 0}, {[]byte{0x66}, 0x28, 0}, {[]byte{0x66}, 0x29, 0},
		{[]byte{0x66}, 0x6F, 0}, {[]byte{0x66}, 0x7F, 0}, {[]byte{0xF3}, 0x6F, 0}, {[]byte{0xF3}, 0x7F, 0},
		{[]byte{0x66}, 0x6E, 1}, {[]byte{0x66}, 0x7E, 1}, {[]byte{0xF3}, 0x7E, 0}, {[]byte{0x66}, 0xD6, 0},
		{nil, 0x54, 0}, {nil, 0x55, 0}, {nil, 0x56, 0}, {nil, 0x57, 0}, {[]byte{0x66}, 0x57, 0},
		{[]byte{0x66}, 0xDB, 0}, {[]byte{0x66}, 0xDF, 0}, {[]byte{0x66}, 0xEB, 0}, {[]byte{0x66}, 0xEF, 0},
		{[]byte{0x66, 0xF3}, 0x10, 0}, {[]byte{0xF2}, 0x12, 0}, {[]byte{0x66}, 0x6C, 0}, // neighbours
	}
	f := forms[r.Intn(len(forms))]
	rex := byte(0x40)
	if f.rexw == 1 && r.Intn(2) == 0 {
		rex |= 8
	}
	if r.Intn(3) == 0 {
		rex |= 4
	}
	reg := byte(r.Intn(8))
	var modrm []byte
	if r.Intn(2) == 0 { // register form
		if r.Intn(3) == 0 {
			rex |= 1
		}
		modrm = []byte{0xC0 | reg<<3 | byte(r.Intn(8))}
	} else {
		pre0 := pre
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
		pre = pre0
	}
	b := append([]byte{}, pre...)
	b = append(b, f.pfx...)
	if rex != 0x40 || r.Intn(4) == 0 {
		b = append(b, rex)
	}
	b = append(b, 0x0F, f.opc)
	return append(b, modrm...)
}

// sseLoop is loopProgram with SSE instructions mixed in.
func sseLoop(r *rand.Rand) []byte {
	var code []byte
	for range 1 + r.Intn(4) {
		for range 1 + r.Intn(10) {
			switch r.Intn(4) {
			case 0:
				code = append(code, genInstr(r)...)
			case 1:
				code = append(code, genMemInstr(r)...)
			default:
				code = append(code, genSseInstr(r)...)
			}
		}
		if r.Intn(3) == 0 {
			code = append(code, 0x48, 0x85, 0xC0, 0x75, 0x00)
		}
	}
	d := -(len(code) + 5)
	return cpu.Cat(code, []byte{0xE9, byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)}, cpu.Stop())
}

func TestJITSseFuzz(t *testing.T) {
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
	for _, seed := range []int64{81, 82, 83} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			code := sseLoop(r)
			s := r.Int63()
			withX := func(base func(c *cpu.CPU)) func(c *cpu.CPU) {
				return func(c *cpu.CPU) {
					base(c)
					q := rand.New(rand.NewSource(s))
					for i := range c.X {
						q.Read(c.X[i][:])
					}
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
				// the interpreter does not read a pending record: none here
				if d := cpu.CompareCheckJIT(t, x, code, withX(fuzzMemSetup(s, false)), 1+r.Intn(200)); d != "" {
					fail("seed %d case %d code % x: ref/checkjit:%s", seed, i, code, d)
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("sse fuzz: %+v; untranslated by kind %v", st, x.UntranslatedKinds())
	if st.FastLoads == 0 || st.FastStores == 0 || st.SlowPath == 0 || st.NativeInstrs < uint64(30*n) {
		t.Errorf("fuzz did not exercise the native paths: %+v", st)
	}
}
