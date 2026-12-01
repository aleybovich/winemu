package win

import (
	"math"
	"testing"

	"winemu/internal/cpu"
)

// fenvGuest builds the guest functions of the fenv tests: div(a, b, *out)
// stores the bits of a/b (DIVSD), and env(*mxcsr, *fxsave) stores MXCSR with
// STMXCSR and FXSAVE.
func fenvGuest(h *testEmu) (div func(a, b float64) uint64, mxcsr func() uint32) {
	out, fx := h.alloc(8), h.alloc(512)
	divFn := h.code(0, gcall{raw: []byte{
		0x66, 0x48, 0x0F, 0x6E, 0xC1, // movq xmm0, rcx
		0x66, 0x48, 0x0F, 0x6E, 0xCA, // movq xmm1, rdx
		0xF2, 0x0F, 0x5E, 0xC1, // divsd xmm0, xmm1
		0x66, 0x48, 0x0F, 0x7E, 0xC0, // movq rax, xmm0
		0x49, 0x89, 0x00, // mov [r8], rax
	}})
	envFn := h.code(0, gcall{raw: []byte{
		0x0F, 0xAE, 0x19, // stmxcsr [rcx]
		0x0F, 0xAE, 0x02, // fxsave [rdx]
	}})
	div = func(a, b float64) uint64 {
		h.E.CallGuest(divFn, math.Float64bits(a), math.Float64bits(b), out)
		return h.r64(out)
	}
	mxcsr = func() uint32 {
		h.t.Helper()
		h.E.CallGuest(envFn, out, fx)
		v := h.r32(out)
		if f := h.r32(fx + 0x18); f != v || v != h.E.Cur.CPU.MXCSR || ctxFromCPU(h.E.Cur.CPU).Mxcsr != v {
			h.t.Errorf("MXCSR: STMXCSR %#x, FXSAVE %#x, CPU %#x, CONTEXT %#x", v, f, h.E.Cur.CPU.MXCSR, ctxFromCPU(h.E.Cur.CPU).Mxcsr)
		}
		return v
	}
	return
}

// The UCRT's fenv functions on the flags and rounding mode of guest SSE
// code: exact from the start of the thread, no clearing needed first.
func TestCRTFenv(t *testing.T) {
	h := newTestEmu(t)
	div, mxcsr := fenvGuest(h)
	const (
		inexact, underflow, overflow, zerodivide, invalid, all = 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F
		crt                                                    = dUcrt
	)
	test := func(what string, want uint64) {
		t.Helper()
		if got := h.call(crt, "fetestexcept", all); got != want {
			t.Errorf("%s: fetestexcept %#x, want %#x (MXCSR %#x)", what, got, want, mxcsr())
		}
	}
	test("start", 0)
	if v := mxcsr(); v != 0x1F80 {
		t.Errorf("MXCSR at start %#x", v)
	}
	div(1, 4)
	test("exact", 0)
	div(1, 3)
	test("1/3", inexact)
	div(1, 0)
	test("1/0", inexact|zerodivide)
	if got := h.call(crt, "fetestexcept", zerodivide|overflow); got != zerodivide {
		t.Errorf("fetestexcept(zerodivide|overflow) %#x", got)
	}
	h.call(crt, "feclearexcept", zerodivide)
	test("cleared zerodivide", inexact)
	h.call(crt, "feclearexcept", all)
	div(4, 2)
	test("cleared, exact", 0)
	div(1e300, 1e-300)
	test("overflow", overflow|inexact)
	div(1e-300, 1e300)
	test("underflow", overflow|underflow|inexact)

	// rounding: FE_UPWARD 0x200, FE_DOWNWARD 0x100, FE_TOWARDZERO 0x300
	third := math.Float64bits(1.0 / 3)
	for _, r := range []struct {
		mode      uint64
		pos, neg  uint64
		wantMxcsr uint32
	}{{0x200, third + 1, third | 1<<63, 2 << 13}, {0x100, third, (third + 1) | 1<<63, 1 << 13}, {0x300, third, third | 1<<63, 3 << 13}, {0, third, third | 1<<63, 0}} {
		if h.call(crt, "fesetround", r.mode) != 0 || h.call(crt, "fegetround") != r.mode || mxcsr()&(3<<13) != r.wantMxcsr {
			t.Errorf("fesetround(%#x): fegetround %#x MXCSR %#x", r.mode, h.call(crt, "fegetround"), mxcsr())
		}
		if p, n := div(1, 3), div(-1, 3); p != r.pos || n != r.neg {
			t.Errorf("rounding %#x: 1/3 = %#x, -1/3 = %#x, want %#x %#x", r.mode, p, n, r.pos, r.neg)
		}
	}
	if h.call(crt, "fesetround", 0x400) == 0 {
		t.Error("fesetround(0x400) succeeded")
	}

	// environments
	env, held := h.alloc(8), h.alloc(8)
	h.call(crt, "feclearexcept", all)
	div(1, 3)
	h.call(crt, "fesetround", 0x200)
	h.call(crt, "fegetenv", env)
	h.call(crt, "feholdexcept", held)
	test("feholdexcept", 0)
	div(0, 0)
	test("0/0", invalid)
	h.call(crt, "feupdateenv", held)
	test("feupdateenv", invalid|inexact)
	h.w32(env, 0x3F00003F) // FE_DFL_ENV
	h.w32(env+4, 0)
	h.call(crt, "fesetenv", env)
	test("FE_DFL_ENV", 0)
	if v := mxcsr(); v != 0x1F80 {
		t.Errorf("MXCSR after fesetenv(FE_DFL_ENV) %#x", v)
	}
	flag := h.alloc(4)
	h.call(crt, "feraiseexcept", overflow|invalid)
	h.call(crt, "fegetexceptflag", flag, invalid|inexact)
	h.call(crt, "feclearexcept", all)
	h.call(crt, "fesetexceptflag", flag, all)
	test("fesetexceptflag", invalid)
}

// _controlfp, _clearfp, _statusfp, _fpreset: rounding, flush to zero and
// denormals are zero, status, and an unmasked exception delivered as
// STATUS_FLOAT_DIVIDE_BY_ZERO.
func TestCRTControlfp(t *testing.T) {
	h := newTestEmu(t)
	div, mxcsr := fenvGuest(h)
	const crt = dUcrt
	if got := h.call(crt, "_controlfp", 0, 0); got != 0x8001F {
		t.Errorf("_controlfp(0, 0) = %#x", got)
	}
	if got := h.call(crt, "_statusfp"); got != 0 {
		t.Errorf("_statusfp at start %#x", got)
	}
	tenth := math.Float64bits(0.1)
	h.call(crt, "_controlfp", 0x300, 0x300) // _RC_CHOP, _MCW_RC
	if v, got := mxcsr(), div(1, 10); v != 0x7F80 || got != tenth-1 {
		t.Errorf("_RC_CHOP: MXCSR %#x, 1/10 = %#x, want %#x", v, got, tenth-1)
	}
	if got := h.call(crt, "_controlfp", 0, 0x300); got != 0x8001F || div(1, 10) != tenth {
		t.Errorf("_RC_NEAR: _controlfp %#x, 1/10 = %#x", got, div(1, 10))
	}
	if got := h.call(crt, "_clearfp"); got != 0x01 || h.call(crt, "_statusfp") != 0 {
		t.Errorf("_clearfp %#x (want _SW_INEXACT), then _statusfp %#x", got, h.call(crt, "_statusfp"))
	}
	// denormals: a denormal result and operand, then _DN_FLUSH (FTZ and DAZ)
	tiny := math.Float64frombits(1 << 52) // the smallest normal
	if got := div(tiny, 2); got != 1<<51 || h.call(crt, "_statusfp") != 0 {
		t.Errorf("min/2 = %#x, status %#x", got, h.call(crt, "_statusfp"))
	}
	div(math.Float64frombits(1<<51), 3)
	if got := h.call(crt, "_clearfp"); got != 0x80003 { // _SW_DENORMAL, _SW_UNDERFLOW, _SW_INEXACT
		t.Errorf("denormal/3: status %#x", got)
	}
	h.call(crt, "_controlfp", 0x01000000, 0x03000000)
	if v := mxcsr(); v != 0x9FC0 {
		t.Errorf("_DN_FLUSH: MXCSR %#x", v)
	}
	if got, st := div(tiny, 2), h.call(crt, "_clearfp"); got != 0 || st != 0x03 {
		t.Errorf("flush to zero: min/2 = %#x status %#x", got, st)
	}
	if got, st := div(math.Float64frombits(1<<51), 3), h.call(crt, "_clearfp"); got != 0 || st != 0 {
		t.Errorf("denormals are zero: denormal/3 = %#x status %#x", got, st)
	}
	h.call(crt, "_fpreset")
	if v := mxcsr(); v != 0x1F80 {
		t.Errorf("_fpreset: MXCSR %#x", v)
	}
	// _controlfp leaves the denormal mask, _control87 changes it
	h.call(crt, "_controlfp", 0, 0x80000)
	if v := mxcsr(); v != 0x1F80 {
		t.Errorf("_controlfp(_EM_DENORMAL): MXCSR %#x", v)
	}
	h.call(crt, "_control87", 0, 0x80000)
	if v := mxcsr(); v != 0x1E80 {
		t.Errorf("_control87(_EM_DENORMAL): MXCSR %#x", v)
	}
	h.call(crt, "_fpreset")

	// unmask the division by zero: the guest gets the exception, unhandled here
	h.call(crt, "_controlfp", 0, 0x08)
	if got := div(1, 4); got != math.Float64bits(0.25) {
		t.Errorf("unmasked, 1/4 = %#x", got)
	}
	exited, code := fpExit(h, func() { div(1, 0) })
	if !exited || code != cpu.ExcFltDivZero {
		t.Errorf("unmasked 1/0: exited %v code %#x, want STATUS_FLOAT_DIVIDE_BY_ZERO", exited, code)
	}
	if v := h.E.Cur.CPU.MXCSR; v&0x3F != 0x04 {
		t.Errorf("unmasked 1/0: MXCSR %#x, want ZE", v)
	}
}

// fpExit runs f; exited: an exception nothing handled ended the process.
func fpExit(h *testEmu, f func()) (exited bool, code uint32) {
	main := h.E.Cur
	defer func() {
		h.E.Cur = main
		if r := recover(); r != nil {
			pe, ok := r.(processExit)
			if !ok {
				panic(r)
			}
			exited, code = true, pe.code
		}
	}()
	f()
	return
}

// feraiseexcept delivers the exceptions that are not masked, in the order
// invalid, divide by zero, overflow, underflow, inexact (masked ones before
// the delivered one only set their flag); so does feupdateenv with the
// environment it installs.
func TestCRTFeraiseexcept(t *testing.T) {
	const crt = dUcrt
	for _, tc := range []struct {
		unmask, raise uint64 // _EM_*, FE_*
		code          uint32 // 0: none
		flags         uint32 // MXCSR
	}{
		{0, 0x1F, 0, 0x3D},
		{0x08, 0x10, 0, 0x01},
		{0x08, 0x08, cpu.ExcFltDivZero, 0x04},
		{0x10, 0x1F, cpu.ExcFltInvalid, 0x01},
		{0x04, 0x1F, cpu.ExcFltOverflow, 0x0D},
		{0x03, 0x1F, cpu.ExcFltUnderflow, 0x1D},
		{0x01, 0x1F, cpu.ExcFltInexact, 0x3D},
	} {
		for _, update := range []bool{false, true} {
			h := newTestEmu(t)
			env := h.alloc(8)
			h.call(crt, "_controlfp", 0, tc.unmask)
			if update {
				h.call(crt, "feholdexcept", env) // masks everything
				h.call(crt, "feraiseexcept", tc.raise)
			}
			name, arg := "feraiseexcept", tc.raise
			if update {
				name, arg = "feupdateenv", env
			}
			_, exited, code := h.tryCall(crt, name, arg)
			if mx := h.E.Cur.CPU.MXCSR; exited != (tc.code != 0) || code != tc.code || mx&0x3F != tc.flags {
				t.Errorf("feraiseexcept(%#x), %#x unmasked, feupdateenv %v: exited %v code %#x MXCSR %#x, want code %#x flags %#x",
					tc.raise, tc.unmask, update, exited, code, mx, tc.code, tc.flags)
			}
		}
	}
}

// A context with reserved MXCSR bits is loaded without them.
func TestContextMxcsr(t *testing.T) {
	h := newTestEmu(t)
	x := ctxFromCPU(h.E.Cur.CPU)
	x.Mxcsr = 0xFFFF1F80
	x.toCPU(h.E.Cur.CPU)
	if v := h.E.Cur.CPU.MXCSR; v != 0x1F80 {
		t.Errorf("MXCSR %#x after a context with %#x", v, x.Mxcsr)
	}
}
