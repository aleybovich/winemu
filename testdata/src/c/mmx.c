// MMX instructions, and what keeps the MMX registers: fibers, threads,
// exceptions and thread contexts. Inline assembly, because newer compilers
// implement the MMX intrinsics with SSE2 instructions. The first part also
// builds for macOS (clang -arch x86_64), where the golden output comes from.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

typedef unsigned long long u64;

#define OP2(name, ins)                                                                             \
  __attribute__((target("ssse3"))) static u64 name(u64 a, u64 b) {                                 \
    u64 r;                                                                                         \
    __asm__ volatile("movq %1, %%mm0\n\tmovq %2, %%mm1\n\t" ins "\n\tmovq %%mm0, %0\n\temms" : "=r"(r) : "r"(a), "m"(b) : "mm0", "mm1"); \
    return r;                                                                                      \
  }
OP2(paddw, "paddw %%mm1, %%mm0")
OP2(paddusb, "paddusb %%mm1, %%mm0")
OP2(psubsw, "psubsw %%mm1, %%mm0")
OP2(pmaddwd, "pmaddwd %%mm1, %%mm0")
OP2(pmulhw, "pmulhw %%mm1, %%mm0")
OP2(packuswb, "packuswb %%mm1, %%mm0")
OP2(punpcklbw, "punpcklbw %%mm1, %%mm0")
OP2(punpckhwd, "punpckhwd %%mm1, %%mm0")
OP2(psllq, "psllq $5, %%mm0")
OP2(psraw, "psraw $3, %%mm0")
OP2(pshufw, "pshufw $0x1b, %%mm1, %%mm0")
OP2(pavgb, "pavgb %%mm1, %%mm0")
OP2(psadbw, "psadbw %%mm1, %%mm0")
OP2(pmuludq, "pmuludq %%mm1, %%mm0")
OP2(pshufb, "pshufb %%mm1, %%mm0")
OP2(palignr, "palignr $3, %%mm1, %%mm0")
OP2(phaddw, "phaddw %%mm1, %%mm0")
OP2(pabsd, "pabsd %%mm1, %%mm0")
OP2(psignw, "psignw %%mm1, %%mm0")

// an 8-bit alpha blend of 64 pixels, as MMX code does it
static void blend(unsigned char *d, const unsigned char *s, unsigned alpha, int n) {
  for (int i = 0; i < n; i += 8)
    __asm__ volatile(
        "movd %2, %%mm7\n\tpunpcklwd %%mm7, %%mm7\n\tpunpckldq %%mm7, %%mm7\n\tpxor %%mm6, %%mm6\n\t"
        "movq %1, %%mm0\n\tmovq %%mm0, %%mm1\n\tmovq %0, %%mm2\n\tmovq %%mm2, %%mm3\n\t"
        "punpcklbw %%mm6, %%mm0\n\tpunpckhbw %%mm6, %%mm1\n\tpunpcklbw %%mm6, %%mm2\n\tpunpckhbw %%mm6, %%mm3\n\t"
        "psubw %%mm2, %%mm0\n\tpsubw %%mm3, %%mm1\n\tpmullw %%mm7, %%mm0\n\tpmullw %%mm7, %%mm1\n\t"
        "psrlw $8, %%mm0\n\tpsrlw $8, %%mm1\n\tpaddb %%mm2, %%mm0\n\tpaddb %%mm3, %%mm1\n\t"
        "packuswb %%mm1, %%mm0\n\tmovq %%mm0, %0\n\temms"
        : "+m"(*(u64 *)(d + i)) : "m"(*(const u64 *)(s + i)), "r"(alpha)
        : "mm0", "mm1", "mm2", "mm3", "mm6", "mm7");
}

#ifdef _WIN32
#define SETMM(v) __asm__ volatile("movq %0, %%mm3" : : "r"((u64)(v)) : "mm3")
static u64 getmm(void) {
  u64 v;
  __asm__ volatile("movq %%mm3, %0" : "=r"(v));
  return v;
}

static void *mainFiber;
static void CALLBACK fiber(void *p) {
  SETMM(0x1111111111111111);
  SwitchToFiber(mainFiber);
  printf("fiber: %d\n", getmm() == 0x1111111111111111);
  SwitchToFiber(mainFiber);
}

static DWORD WINAPI thread(void *p) {
  SETMM((u64)p * 0x0123456789abcdefULL);
  for (int i = 0; i < 20; i++) Sleep(0);
  return getmm() == (u64)p * 0x0123456789abcdefULL;
}

static volatile LONG ready, stop;
static DWORD WINAPI spinner(void *p) {
  u64 v = 0xfedcba9876543211, r;
  __asm__ volatile("movq %1, %%mm5\n\tmovl $1, %2\n1:\tpause\n\tcmpl $0, %3\n\tje 1b\n\tmovq %%mm5, %0"
                   : "=r"(r) : "r"(v), "m"(ready), "m"(stop) : "mm5", "memory");
  return r == 0x5555aaaa5555aaab;
}

static LONG CALLBACK veh(EXCEPTION_POINTERS *p) {
  if (p->ExceptionRecord->ExceptionCode != 0xE0000001) return EXCEPTION_CONTINUE_SEARCH;
  u64 in;
  memcpy(&in, (char *)&p->ContextRecord->FltSave.FloatRegisters[3], 8);
  printf("context of the exception: %d\n", in == 0x0102030405060708);
  SETMM(0xdeadbeefdeadbeef);
  __asm__ volatile("emms");
  return EXCEPTION_CONTINUE_EXECUTION;
}
#endif

int main(void) {
  static const struct {
    const char *name;
    u64 (*f)(u64, u64);
  } ops[] = {{"paddw", paddw}, {"paddusb", paddusb}, {"psubsw", psubsw}, {"pmaddwd", pmaddwd}, {"pmulhw", pmulhw},
             {"packuswb", packuswb}, {"punpcklbw", punpcklbw}, {"punpckhwd", punpckhwd}, {"psllq", psllq}, {"psraw", psraw},
             {"pshufw", pshufw}, {"pavgb", pavgb}, {"psadbw", psadbw}, {"pmuludq", pmuludq}, {"pshufb", pshufb},
             {"palignr", palignr}, {"phaddw", phaddw}, {"pabsd", pabsd}, {"psignw", psignw}};
  static const u64 in[][2] = {{0x0123456789abcdef, 0xfedcba9876543210}, {0x7fff8000ffff0001, 0x8000800000ff7fff}, {0x80ff7f0100fe8081, 0x0706050483020100}};
  for (unsigned i = 0; i < sizeof ops / sizeof *ops; i++) {
    printf("%-10s", ops[i].name);
    for (int k = 0; k < 3; k++) printf(" %016llx", ops[i].f(in[k][0], in[k][1]));
    printf("\n");
  }
  unsigned char d[64], s[64];
  for (int i = 0; i < 64; i++) d[i] = i * 7, s[i] = 255 - i * 3;
  blend(d, s, 77, 64);
  for (int i = 0; i < 64; i++) printf("%02x%s", d[i], i % 32 == 31 ? "\n" : "");
  volatile long double x = 1.0L; // x87 after EMMS
  printf("%.6f\n", (double)(x / 3 + x));
#ifdef _WIN32
  printf("feature: %d\n", IsProcessorFeaturePresent(PF_MMX_INSTRUCTIONS_AVAILABLE));
  mainFiber = ConvertThreadToFiber(NULL);
  void *f = CreateFiber(0, fiber, NULL);
  SETMM(0x2222222222222222);
  SwitchToFiber(f);
  int ok = getmm() == 0x2222222222222222;
  printf("main fiber: %d\n", ok);
  SwitchToFiber(f);

  HANDLE t[4];
  for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, thread, (void *)(size_t)(i + 1), 0, NULL);
  WaitForMultipleObjects(4, t, TRUE, INFINITE);
  for (int i = 0; i < 4; i++) {
    DWORD c = 0;
    GetExitCodeThread(t[i], &c);
    printf("thread %d: %lu\n", i, c);
  }

  HANDLE h = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
  while (!ready) Sleep(0);
  SuspendThread(h);
  CONTEXT c;
  memset(&c, 0, sizeof c);
  c.ContextFlags = CONTEXT_ALL;
  GetThreadContext(h, &c);
  u64 v;
  memcpy(&v, &c.FltSave.FloatRegisters[5], 8);
  printf("GetThreadContext: %d, tags %02x\n", v == 0xfedcba9876543211, c.FltSave.TagWord);
  v = 0x5555aaaa5555aaab;
  memcpy(&c.FltSave.FloatRegisters[5], &v, 8);
  printf("SetThreadContext: %d\n", SetThreadContext(h, &c));
  stop = 1;
  ResumeThread(h);
  WaitForSingleObject(h, INFINITE);
  DWORD code = 0;
  GetExitCodeThread(h, &code);
  printf("spinner: %lu\n", code);

  AddVectoredExceptionHandler(1, veh);
  SETMM(0x0102030405060708);
  RaiseException(0xE0000001, 0, 0, NULL);
  u64 m = getmm();
  __asm__ volatile("emms");
  printf("after the exception: %d\n", m == 0x0102030405060708);
#endif
  return 0;
}
