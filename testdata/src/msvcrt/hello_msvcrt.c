// A program linked against msvcrt.dll (not the UCRT) with the start-up
// sequence of the classic MinGW CRT (crtexe.c of mingw-w64 for msvcrt): the
// imports and the order of the calls are the ones such programs have.
//
// Built by `make msvcrttestbin`:
//
//	zig dlltool -d msvcrt.def -l libmsvcrt.a -m i386:x86-64
//	zig cc -target x86_64-windows-gnu -O1 -nostdlib -Wl,-e,mainCRTStartup hello_msvcrt.c -L. -lmsvcrt -o hello_msvcrt.exe
#define IMP __declspec(dllimport)
typedef unsigned long long size_t;
typedef void (*pvfv)(void);
typedef int (*pifv)(void);
typedef struct { char opaque[48]; } FILE;
struct lconv { char *decimal_point; };
typedef struct { int newmode; } startupinfo;

IMP void __set_app_type(int);
IMP int *__p__commode(void), *__p__fmode(void);
extern IMP int _commode, _fmode;
extern IMP char **__initenv;
extern IMP char *_acmdln;
IMP int __lconv_init(void);
IMP void __setusermatherr(int (*)(void *));
IMP int __getmainargs(int *, char ***, char ***, int, startupinfo *);
IMP void _initterm(pvfv *, pvfv *);
IMP void _amsg_exit(int);
IMP void _cexit(void);
IMP pifv _onexit(pifv);
IMP void exit(int);
IMP void _lock(int), _unlock(int);
IMP FILE *__iob_func(void);
IMP int printf(const char *, ...), fprintf(FILE *, const char *, ...);
IMP char *strstr(const char *, const char *), *getenv(const char *);
IMP struct lconv *localeconv(void);
IMP void *calloc(size_t, size_t);
IMP void (*signal(int, void (*)(int)))(int);
IMP int _write(int, const void *, unsigned);

static int argc, done, inited;
static char **argv, **envp;
static startupinfo si;

static int matherr(void *x) { return 0; }
static int bye(void) { printf("onexit %d\n", done); return 0; }

static void pre_c_init(void) {
  inited = 1;
  __set_app_type(1);
  *__p__commode() = _commode;
  __setusermatherr(matherr);
}
static void pre_cpp_init(void) { __getmainargs(&argc, &argv, &envp, 0, &si); }
static void ctor(void) { done = 1; }

static pvfv xi[] = {0, pre_c_init, 0};
static pvfv xc[] = {0, pre_cpp_init, ctor, 0};

static int main_(int argc, char **argv, char **envp) {
  _onexit(bye);
  printf("Hello from msvcrt, argc=%d argv1=%s\n", argc, argc > 1 ? argv[1] : "-");
  printf("cmdline has exe: %d, lconv_init %d, point \"%s\"\n", strstr(_acmdln, "hello_msvcrt") != 0, __lconv_init(), localeconv()->decimal_point);
  printf("env %d, float %.2f, OS %s\n", envp != 0 && envp[0] != 0 && __initenv == envp, 2.5, getenv("OS"));
  _fmode = 0x8000; // O_BINARY: the variable is the one behind __p__fmode
  printf("fmode %x\n", *__p__fmode());
  fprintf((FILE *)((char *)__iob_func() + 2 * 48), "to stderr\n");
  void *p = calloc(4, 4);
  return p ? 7 : 8;
}

int mainCRTStartup(void) {
  *__p__fmode() = _fmode;
  _lock(8);
  _initterm(xi, xi + 3);
  _unlock(8);
  _initterm(xc, xc + 4);
  if (!inited) _amsg_exit(31);
  __initenv = envp;
  signal(11, 0);
  int r = main_(argc, argv, envp);
  _cexit();
  exit(r);
  return r;
}
void __main(void) {}
