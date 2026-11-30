package cpu_test

// Combined adversarial differential fuzz (plan-jit.md: the full code review
// of base-31, adopted by H1): probe reuse (MA1) x deferred flag records (J3b)
// x SSE memory forms x shared-section memory x self-modifying stores in ONE
// block, where the per-feature fuzzers exercise them apart. Two shapes: one
// block entered directly (every warm-up state, random budgets, a pending flag
// record at entry, checkjit on every fifth case), and loops of several blocks
// with a call/ret under the real EngineJIT run loop (links, indirect table,
// template hits, budgets), each against the reference interpreter.
//
// Sizing: -combo.n cases per seed (default: about 15 s for both tests on an
// M-series host; a third of it with -short and under the race detector).
// A soak run raises -combo.seeds / -combo.n and moves -combo.seed0; note
// that the chained cases store into their own code, so a soak may meet a
// case whose garbage executes a time-dependent instruction (RDTSC): the
// reference then differs from itself (seen once in 456k cases, seed 5017
// case 2910) — confirm such a report with TestJITComboChainCase before
// reading it as an engine difference.

import (
	"flag"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

var (
	comboSeeds = flag.Int("combo.seeds", 3, "seeds of the combined JIT fuzz")
	comboN     = flag.Int("combo.n", 0, "cases per seed of the combined JIT fuzz (0: the default size)")
	comboSeed0 = flag.Int("combo.seed0", 5000, "first seed of the chained combined fuzz")
	comboCase  = flag.Int("combo.case", -1, "TestJITComboChainCase: the case of seed -combo.seed0 to examine (-1: skip)")
)

// comboCases is the number of cases per seed: -combo.n, or def scaled down
// for -short and the race detector.
func comboCases(def int) int {
	switch {
	case *comboN > 0:
		return *comboN
	case testing.Short() || cpu.RaceOn:
		return def / 4
	}
	return def
}

func genComboInstr(r *rand.Rand) []byte {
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
	cc := byte(r.Intn(16))
	switch r.Intn(30) {
	case 0:
		return append([]byte{0x0f, 0x10}, modrm(reg)...) // movups x, m
	case 1:
		return append([]byte{0x0f, 0x11}, modrm(reg)...) // movups m, x
	case 2:
		return append([]byte{0xf2, 0x0f, 0x10}, modrm(reg)...) // movsd x, m
	case 3:
		return append([]byte{0xf2, 0x0f, 0x11}, modrm(reg)...) // movsd m, x
	case 4:
		return append([]byte{0x66, 0x0f, 0x6f}, modrm(reg)...) // movdqa x, m
	case 5:
		return append([]byte{0x66, 0x0f, 0x7f}, modrm(reg)...) // movdqa m, x
	case 6:
		return append([]byte{0xf2, 0x0f, 0x58}, modrm(reg)...) // addsd x, m
	case 7:
		return append([]byte{0x66, 0x0f, 0xef}, modrm(reg)...) // pxor x, m
	case 8:
		return append([]byte{0x66, 0x0f, 0x2e}, modrm(reg)...) // ucomisd x, m
	case 9:
		return append([]byte{0xf2, 0x0f, 0x2a}, modrm(reg)...) // cvtsi2sd x, m32
	case 10:
		return append([]byte{0x66, 0x0f, 0xd6}, modrm(reg)...) // movq m, x
	case 11:
		return append([]byte{0xf3, 0x0f, 0x7e}, modrm(reg)...) // movq x, m
	case 12: // cmp r, r ; jcc +0
		return []byte{0x48, 0x39, 0xc0 | reg<<3 | byte(r.Intn(4)), 0x70 | cc, 0x00}
	case 13: // test r, r ; jcc +0
		return []byte{0x48, 0x85, 0xc0 | reg<<3 | byte(r.Intn(4)), 0x70 | cc, 0x00}
	case 14:
		return []byte{0x70 | cc, 0x00}
	case 15:
		return []byte{0x0f, 0x90 | cc, 0xc0 | byte(r.Intn(4))} // setcc r8
	case 16:
		return append([]byte{0x48, 0x0f, 0x40 | cc}, modrm(reg)...) // cmovcc r, m
	case 17:
		return append([]byte{0x48, 0x0f, 0xaf}, modrm(reg)...) // imul r, m
	case 18:
		return append([]byte{0x48, 0x85}, modrm(reg)...) // test m, r
	case 19:
		return append(append([]byte{0x48, 0x83}, modrm(7)...), byte(r.Intn(256))) // cmp m, imm8
	case 20:
		return append([]byte{0x48, 0xff}, modrm(byte(r.Intn(2)))...) // inc/dec m
	case 21:
		return []byte{0x48, 0xc1, 0xe0 | byte(r.Intn(4)), byte(1 + r.Intn(5))} // shl r, n
	case 22:
		return []byte{0x48, 0x11, 0xc0 | reg<<3 | byte(r.Intn(4))} // adc r, r
	case 23:
		return append([]byte{0x48, 0x3b}, modrm(reg)...) // cmp r, m
	case 24:
		return append(append([]byte{0x48, 0x81}, []byte{0x40 | 0<<3 | []byte{3, 6}[r.Intn(2)], byte(8 * r.Intn(8))}...), 1, 0, 0, 0) // add m, imm32
	}
	return genReuseInstr(r)
}

func TestJITComboFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	places := reusePlaces()
	fails, cases := 0, comboCases(3500)
	for seed := int64(1000); seed < 1000+int64(*comboSeeds); seed++ {
		r := rand.New(rand.NewSource(seed))
		for i := range cases {
			var code []byte
			for range 3 + r.Intn(16) {
				code = append(code, genComboInstr(r)...)
			}
			code = cpu.Cat(code, cpu.Stop())
			p := places[r.Intn(len(places))]
			s, v := r.Int63n(1000), r.Intn(p.count)
			rsi := []uint64{cpu.TData + 0x2000, cpu.TData + 0x2000, cpu.TData + 0x10000 - 0x28, cpu.TData + 8, cpu.TCode + 0x900, tShared + 0x40}[r.Intn(6)]
			if rsi == tShared+0x40 && !p.shared {
				rsi = cpu.TData + 0x2000
			}
			pend := r.Intn(3) == 0
			setup := func(c *cpu.CPU) {
				p.setup(s, v)(c)
				c.R[6] = rsi
				if pend {
					cpu.SetPendingAdd(c, uint64(s), ^uint64(0))
				}
			}
			w := reuseWarm[r.Intn(len(reuseWarm))]
			if _, d := cpu.CompareDirect(t, x, code, setup, 1+r.Intn(40), w.fn, false); d != "" {
				t.Errorf("seed %d case %d place %s/%d %s code % x: %s", seed, i, p.name, v, w.name, code, d)
				fails++
			}
			if i%5 == 0 {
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
	t.Logf("%d cases per seed: translated %d native %d slow %d untranslated %d left %d", cases, st.Translated, st.Native, st.SlowPath, st.Untranslated, st.Left)
	if st.Native == 0 || st.SlowPath == 0 || st.SideExits == 0 || st.TemplateHits == 0 || st.TranslateErrors != 0 {
		t.Errorf("the fuzz did not reach native code, the slow path, side exits and template hits, or the translator failed: %+v", st)
	}
}

// chainCase generates one case of the chained fuzz.
func chainCase(r *rand.Rand, places []reusePlace) (code []byte, setup func(c *cpu.CPU), budgets []int, name string) {
	callAt := -1
	for seg := range 2 + r.Intn(3) {
		for range 2 + r.Intn(7) {
			code = append(code, genComboInstr(r)...)
		}
		if seg == 0 && r.Intn(2) == 0 {
			callAt = len(code)
			code = append(code, 0xe8, 0, 0, 0, 0)
		}
		if r.Intn(3) == 0 {
			code = append(code, 0x48, 0x85, 0xC0, 0x75, 0x00)
		}
	}
	d := -(len(code) + 5)
	code = append(code, 0xE9, byte(d), byte(d>>8), byte(d>>16), byte(d>>24))
	if callAt >= 0 { // sub: add rax, rdx ; mov [rsi+8], rax ; ret
		rel := len(code) - (callAt + 5)
		code[callAt+1], code[callAt+2] = byte(rel), byte(rel>>8)
		code = append(code, 0x48, 0x01, 0xd0, 0x48, 0x89, 0x46, 0x08, 0xc3)
	}
	code = cpu.Cat(code, cpu.Stop())
	p := places[r.Intn(len(places))]
	s, v := r.Int63n(1000), r.Intn(p.count)
	rsi := []uint64{cpu.TData + 0x2000, cpu.TData + 0x2000, cpu.TData + 0x10000 - 0x28, cpu.TData + 8, tShared + 0x40}[r.Intn(5)]
	if rsi == tShared+0x40 && !p.shared {
		rsi = cpu.TData + 0x2000
	}
	setup = func(c *cpu.CPU) {
		p.setup(s, v)(c)
		c.R[6] = rsi
	}
	budgets = []int{1 + r.Intn(60), 300, 1 + r.Intn(9), 1500}
	return code, setup, budgets, fmt.Sprintf("%s/%d", p.name, v)
}

// Chained variant: the combo instructions in a loop of several blocks with a
// call/ret, under the real EngineJIT run loop (links, indirect table,
// budgets), against the reference.
func TestJITComboChain(t *testing.T) {
	x := newExec(t, 64<<20)
	withExecutor(t, x)
	places := reusePlaces()
	fails, cases := 0, comboCases(3500)
	for seed := int64(*comboSeed0); seed < int64(*comboSeed0)+int64(*comboSeeds); seed++ {
		r := rand.New(rand.NewSource(seed))
		for i := range cases {
			code, setup, budgets, name := chainCase(r, places)
			if d := cpu.EngineJITDiff(t, code, setup, budgets); d != "" {
				t.Errorf("seed %d case %d place %s code % x: %s", seed, i, name, code, d)
				fails++
			}
			if fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	if st.Links == 0 || st.ChainedCalls == 0 || st.IndFills == 0 || st.TemplateHits == 0 || st.TranslateErrors != 0 {
		t.Errorf("the fuzz did not reach links, chains, the indirect table and template hits, or the translator failed: %+v", st)
	}
	t.Logf("%d cases per seed: translated %d native %d instrs %d slow %d untranslated %d links %d chained %d indFills %d tplHits %d", cases, st.Translated, st.Native, st.NativeInstrs, st.SlowPath, st.Untranslated, st.Links, st.ChainedCalls, st.IndFills, st.TemplateHits)
}

// One case of the chained fuzz (-combo.seed0, -combo.case), alone, on a fresh
// executor: the reference against itself (a difference there is a
// time-dependent case, not an engine bug), against the block engine and
// against the JIT with templates on and off, with the first diverging
// instruction count. A diagnostic for a failure of TestJITComboChain; skipped
// unless -combo.case is given.
func TestJITComboChainCase(t *testing.T) {
	if *comboCase < 0 {
		t.Skip("-combo.case not given")
	}
	places := reusePlaces()
	r := rand.New(rand.NewSource(int64(*comboSeed0)))
	var code []byte
	var setup func(c *cpu.CPU)
	var name string
	for range *comboCase + 1 {
		code, setup, _, name = chainCase(r, places)
	}
	t.Logf("place %s code % x", name, code)
	for _, mode := range []string{"reference", "block", "jit", "jit-noreuse"} {
		x := newExec(t, 64<<20)
		if mode == "jit-noreuse" {
			x.SetReuse(jit.ReuseConfig{Mode: jit.ReuseOff})
		}
		cpu.RegisterBlockExecutor(x)
		eng := cpu.EngineJIT
		switch mode {
		case "reference":
			eng = cpu.EngineInterp
		case "block":
			eng = cpu.EngineBlock
		}
		first := -1
		for n := 1; n <= 1900; n++ {
			if d := cpu.EngineDiffOne(t, eng, code, setup, n); d != "" {
				t.Errorf("%s: first difference after %d instructions in one slice: %s", mode, n, d)
				first = n
				break
			}
		}
		if first < 0 {
			t.Logf("%s: no difference for single slices of 1..1900 instructions", mode)
		}
		cpu.RegisterBlockExecutor(nil)
	}
}
