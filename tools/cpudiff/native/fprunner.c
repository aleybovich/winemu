// Native side of internal/cpu/fpx_native_test.go: executes SSE floating-point
// instructions on an x86-64 processor (or on Rosetta 2) under given MXCSR
// values. All exceptions must be masked.
//   clang -arch x86_64 -O1 -mno-red-zone fprunner.c -o fprunner
// stdin: batches of { u32 length, u8 code[20], u32 count, count x { u32 mxcsr,
// u32 0, u8 xmm0[16], u8 xmm1[16], u64 rax } }; stdout, per item: xmm0, rax,
// MXCSR and the arithmetic flags after the code.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
struct rec { uint32_t mx, pad; uint8_t a[16], b[16]; uint64_t rax; } __attribute__((packed));
struct out { uint8_t d[16]; uint64_t rax; uint32_t mx, fl; } __attribute__((packed));
int main(void) {
  uint8_t *base = mmap(0, 1<<20, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANON, -1, 0);
  if (base == MAP_FAILED) return 1;
  uint8_t *code = base;
  struct { uint32_t n; uint8_t c[20]; uint32_t cnt; } hd;
  while (fread(&hd, 28, 1, stdin) == 1) {
    code += 64; if (code > base + (1<<20) - 64) code = base;
    memcpy(code, hd.c, hd.n); code[hd.n] = 0xC3;
    struct rec *r = malloc(sizeof(struct rec)*hd.cnt); struct out *o = calloc(hd.cnt, sizeof *o);
    fread(r, sizeof *r, hd.cnt, stdin);
    for (uint32_t i = 0; i < hd.cnt; i++) {
      uint32_t mx = r[i].mx, omx, def = 0x1F80; uint64_t fl = 0, rax = r[i].rax;
      uint8_t d[16];
      __asm__ volatile(
          "movdqu %[a], %%xmm0\n movdqu %[b], %%xmm1\n"
          "ldmxcsr %[mx]\n xor %%ecx, %%ecx\n"
          "call *%[code]\n"
          "stmxcsr %[omx]\n pushfq\n pop %%rcx\n ldmxcsr %[def]\n"
          "movdqu %%xmm0, %[d]\n"
          : "+a"(rax), [omx]"=m"(omx), "=&c"(fl), [d]"=m"(d)
          : [a]"m"(*(uint8_t(*)[16])r[i].a), [b]"m"(*(uint8_t(*)[16])r[i].b), [mx]"m"(mx), [def]"m"(def), [code]"r"(code)
          : "xmm0","xmm1","memory","cc");
      memcpy(o[i].d, d, 16); o[i].rax = rax; o[i].mx = omx; o[i].fl = fl & 0x8d5;
    }
    fwrite(o, sizeof *o, hd.cnt, stdout); fflush(stdout);
    free(r); free(o);
  }
  return 0;
}
