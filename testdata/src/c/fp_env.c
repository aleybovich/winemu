/* MXCSR from a guest's side: rounding modes, status flags, DAZ/FTZ, unmasked
   exceptions (a vectored handler masks them and goes on), reserved bits, the
   CRT's floating-point environment, threads in different modes. */
#include <windows.h>
#include <emmintrin.h>
#include <float.h>
#include <fenv.h>
#include <stdio.h>
#include <string.h>

typedef volatile double vd;
static unsigned long long bits(double d) { unsigned long long u; memcpy(&u, &d, 8); return u; }
static double frombits(unsigned long long u) { double d; memcpy(&d, &u, 8); return d; }
static void clear(void) { _mm_setcsr(_mm_getcsr() & ~0x3F); }
static unsigned flags(void) { return _mm_getcsr() & 0x3F; }

static DWORD code, params;
static ULONG_PTR param1;
static unsigned csr;
static int skip;
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    code = p->ExceptionRecord->ExceptionCode;
    params = p->ExceptionRecord->NumberParameters;
    param1 = params > 1 ? p->ExceptionRecord->ExceptionInformation[1] : 0;
    csr = p->ContextRecord->MxCsr;
    p->ContextRecord->MxCsr |= 0x1F80;
    p->ContextRecord->Rip += skip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static double (*volatile op)(double, double);
static double add(double a, double b) { return _mm_cvtsd_f64(_mm_add_sd(_mm_set_sd(a), _mm_set_sd(b))); }
static double mul(double a, double b) { return _mm_cvtsd_f64(_mm_mul_sd(_mm_set_sd(a), _mm_set_sd(b))); }
static double dvd(double a, double b) { return _mm_cvtsd_f64(_mm_div_sd(_mm_set_sd(a), _mm_set_sd(b))); }
static double mn(double a, double b) { return _mm_cvtsd_f64(_mm_min_sd(_mm_set_sd(a), _mm_set_sd(b))); }
static double cmpeq(double a, double b) { return _mm_cvtsd_f64(_mm_cmpeq_sd(_mm_set_sd(a), _mm_set_sd(b))); }
static double divpd(double a, double b) { /* the upper element divides by zero */
    vd one = 1, zero = 0;
    volatile __m128d r = _mm_div_pd(_mm_set_pd(one, a), _mm_set_pd(zero, b));
    return _mm_cvtsd_f64(r);
}

static void show(const char *name, double (*f)(double, double), double a, double b) {
    op = f;
    clear();
    vd r = op(a, b);
    printf("%-22s %016llx flags %02x\n", name, bits(r), flags());
}
static void fault(const char *name, double (*f)(double, double), double a, double b, unsigned unmask) {
    op = f;
    code = params = 0;
    _mm_setcsr(0x1F80 & ~(unmask << 7));
    vd r = op(a, b);
    unsigned fl = flags();
    _mm_setcsr(0x1F80);
    printf("%-22s code %08lx params %lu at fault %04x, result %016llx flags %02x\n", name, code, params, csr, bits(r), fl);
}

static unsigned started[4], ended[4];
static double sum[4];
static DWORD WINAPI worker(void *arg) {
    unsigned mode = (unsigned)(ULONG_PTR)arg;
    unsigned start = _mm_getcsr();
    _mm_setcsr(0x1F80 | mode << 13);
    double s = 0;
    for (int i = 1; i <= 20000; i++) {
        s += 1.0 / i;
        if (i % 1000 == 0) Sleep(0);
    }
    sum[mode] = s;
    started[mode] = start;
    ended[mode] = _mm_getcsr();
    return 0;
}

int main(void) {
    vd one = 1, three = 3, zero = 0, big = 1e300, tiny = 1e-300;
    double den = frombits(0x000fffffffffffffull), snan = frombits(0x7ff0000000000003ull), inf = frombits(0x7ff0000000000000ull);
    AddVectoredExceptionHandler(1, handler);

    printf("start %04x\n", _mm_getcsr());
    for (int m = 0; m < 4; m++) {
        _mm_setcsr(0x1F80 | m << 13);
        vd p = one / three, n = -one / three;
        volatile float f = (float)p;
        int i = _mm_cvtsd_si32(_mm_set_sd(2.5)), j = _mm_cvtsd_si32(_mm_set_sd(-2.5));
        double q = _mm_cvtsd_f64(_mm_set_sd(-1.5));
        printf("mode %d: %016llx %016llx %d %d %d %d flags %02x\n", m, bits(p), bits(n), i, j, (int)q, f > p, flags());
    }
    _mm_setcsr(0x1F80);

    show("exact", add, 1, 2);
    show("inexact", dvd, 1, 3);
    show("1/0", dvd, 1, zero);
    show("0/0", dvd, zero, zero);
    show("inf-inf", add, inf, -inf);
    show("overflow", mul, big, big);
    show("underflow", mul, tiny, tiny);
    show("denormal operand", add, 1, den);
    show("denormal/0", dvd, den, zero);
    show("exact denormal", mul, frombits(0x0010000000000000ull), 0.5);
    show("snan", add, 1, snan);
    show("min qnan", mn, inf - inf, 1);
    show("min denormal", mn, 1, den);
    show("denormal==0", cmpeq, den, zero);
    show("packed", divpd, 1, 3);
    _mm_setcsr(0x1F80 | 0x8040);
    show("FTZ", mul, frombits(0x0010000000000000ull), 0.5);
    show("DAZ add", add, den, den);
    show("DAZ min", mn, 1, den);
    show("DAZ denormal==0", cmpeq, den, zero);
    show("DAZ 1/denormal", dvd, 1, den);
    _mm_setcsr(0x1F80);

    fault("divide by zero", dvd, 1, zero, 0x04);
    fault("invalid", dvd, zero, zero, 0x01);
    fault("denormal", add, 1, den, 0x02);
    fault("overflow", mul, big, big, 0x08);
    fault("underflow", mul, tiny, tiny, 0x10);
    fault("exact denormal", mul, frombits(0x0010000000000000ull), 0.5, 0x10);
    fault("inexact", dvd, 1, 3, 0x20);
    fault("packed", divpd, 1, 3, 0x04);
    fault("no exception", add, 1, 2, 0x3F);

    /* a set flag with a clear mask is not an exception by itself */
    code = 0;
    _mm_setcsr((0x1F80 & ~0x200) | 0x04);
    op = add;
    vd r = op(1, 2);
    printf("pending flag: code %08lx %04x\n", code, _mm_getcsr());
    _mm_setcsr(0x1F80);

    /* reserved bits: #GP, nothing loaded */
    unsigned bad = 0x11F80;
    code = 0;
    skip = 3;
    __asm__ volatile("ldmxcsr (%0)" : : "r"(&bad) : "memory");
    skip = 0;
    printf("reserved bit: code %08lx params %lu %llx, %04x\n", code, params, (unsigned long long)param1, _mm_getcsr());
    static unsigned fx[128] __attribute__((aligned(16)));
    _mm_setcsr(0x1FA0);
    __asm__ volatile("fxsave (%0)" : : "r"(fx) : "memory");
    printf("fxsave: %04x mask %04x\n", fx[6], fx[7]);
    _mm_setcsr(0x1F80);

    /* the C library of the toolchain */
    feclearexcept(FE_ALL_EXCEPT);
    r = one / three;
    printf("fetestexcept %02x round %x\n", fetestexcept(FE_ALL_EXCEPT), fegetround());
    fesetround(FE_UPWARD);
    r = one / three;
    printf("FE_UPWARD %016llx %x\n", bits(r), fegetround());
    fesetround(FE_TONEAREST);

    /* ucrtbase.dll's functions */
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    unsigned (*cfp)(unsigned, unsigned) = (void *)GetProcAddress(u, "_controlfp");
    unsigned (*sfp)(void) = (void *)GetProcAddress(u, "_statusfp");
    unsigned (*clr)(void) = (void *)GetProcAddress(u, "_clearfp");
    int (*raise)(int) = (void *)GetProcAddress(u, "feraiseexcept");
    int (*hold)(fenv_t *) = (void *)GetProcAddress(u, "feholdexcept");
    int (*update)(const fenv_t *) = (void *)GetProcAddress(u, "feupdateenv");
    clr();
    printf("_controlfp %05x\n", cfp(0, 0));
    printf("_RC_UP %05x", cfp(0x200, 0x300)); /* _RC_UP, _MCW_RC */
    r = one / three;
    printf(" %016llx %04x\n", bits(r), _mm_getcsr());
    printf("_DN_FLUSH %05x", cfp(0x01000000, 0x03000000));
    printf(" %04x\n", _mm_getcsr());
    cfp(0, 0x03000300);
    clr();
    r = mul(big, big);
    printf("_statusfp %05x", sfp());
    printf(" _clearfp %05x", clr());
    printf(" %05x\n", sfp());
    code = 0;
    printf("feraiseexcept, masked: %d code %08lx", raise(0x1F), code);
    printf(" status %05x\n", clr());
    cfp(0, 0x08); /* _EM_ZERODIVIDE */
    code = 0;
    int rc = raise(0x08 | 0x01);
    printf("feraiseexcept, unmasked: %d code %08lx at fault %04x, %04x\n", rc, code, csr, _mm_getcsr());
    _mm_setcsr(0x1F80);
    cfp(0, 0x08);
    unsigned env[8] = {0};
    hold((fenv_t *)env);
    r = dvd(1, zero);
    r = one / three;
    code = 0;
    rc = update((fenv_t *)env);
    printf("feupdateenv, unmasked: %d code %08lx at fault %04x, %04x\n", rc, code, csr, _mm_getcsr());
    _mm_setcsr(0x1F80);

    /* threads: each its own mode and flags */
    HANDLE t[4];
    for (int m = 0; m < 4; m++) t[m] = CreateThread(NULL, 0, worker, (void *)(ULONG_PTR)m, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    for (int m = 0; m < 4; m++) printf("thread mode %d: start %04x sum %016llx end %04x\n", m, started[m], bits(sum[m]), ended[m]);
    printf("main %04x\n", _mm_getcsr());
    return 0;
}
