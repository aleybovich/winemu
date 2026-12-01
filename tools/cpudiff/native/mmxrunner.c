// Native side of TestMMXNative (internal/cpu/mmx_test.go): runs MMX
// instruction tests on an x86-64 CPU, or under Rosetta 2:
//
//	clang -arch x86_64 -O1 -o /tmp/mmxrunner tools/cpudiff/native/mmxrunner.c
//	WINEMU_MMX_RUNNER=/tmp/mmxrunner go test ./internal/cpu -run TestMMXNative
//
// Reads records from stdin: u32 code length, code bytes, u64 RAX, u64 RCX, a
// 512-byte FXSAVE image (R8 points to it, the code loads and stores it) and 64
// bytes of memory (RBX points to it, RDI 8 bytes into it), and writes back
// RAX, RCX, the image and the memory after the code.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

struct rec {
  uint64_t rax, rcx;
  uint8_t fx[512];
  uint8_t mem[64];
};

static uint8_t fx[512] __attribute__((aligned(64)));
static uint8_t mem[4096] __attribute__((aligned(4096)));

int main(void) {
  uint8_t *code = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (code == MAP_FAILED) return 1;
  for (;;) {
    uint32_t n;
    struct rec r;
    if (fread(&n, 4, 1, stdin) != 1) break;
    if (n > 1024 || fread(code, 1, n, stdin) != n || fread(&r, sizeof r, 1, stdin) != 1) return 1;
    code[n] = 0xC3;
    memcpy(fx, r.fx, 512);
    memcpy(mem, r.mem, 64);
    register uint8_t *r8 __asm__("r8") = fx;
    uint64_t di = (uint64_t)(mem + 8);
    __asm__ volatile(
        "sub $128, %%rsp\n call *%[code]\n add $128, %%rsp\n emms\n ldmxcsr %[mx]\n"
        : "+a"(r.rax), "+c"(r.rcx), "+D"(di)
        : "b"(mem), "r"(r8), [code] "r"(code), [mx] "m"(*(uint32_t *)"\x80\x1f\0\0")
        : "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
          "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    memcpy(r.fx, fx, 512);
    memcpy(r.mem, mem, 64);
    fwrite(&r, sizeof r, 1, stdout);
  }
  return 0;
}
