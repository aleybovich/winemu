// LDFLAGS: -fms-extensions -Wl,--stack,0x300000
// Stack guards (docs/engine.md "Thread stacks"): endless recursion on the
// main thread, a created thread and a fiber ends in STATUS_STACK_OVERFLOW,
// which a vectored or a frame-based handler can catch on the guard area;
// _resetstkoflw arms the guard again, and without it the second overflow
// ends the process.
//
//	engine_stack <where> <mode> [frame]
//	  where: main | thread | fiber
//	  mode:  none     no handler: the process ends with 0xC00000FD
//	         veh      a vectored handler continues elsewhere; twice, with _resetstkoflw between
//	         seh      the same with __try/__except
//	         norearm  veh, but without _resetstkoflw: the second overflow ends the process
//	         nested   RaiseException with the stack nearly full
//	         limits   TEB, VirtualQuery, GetCurrentThreadStackLimits, SetThreadStackGuarantee
//	  frame: bytes of locals per call (default 64; 20000 makes every call probe)
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *mode;
static int frame = 64;
static volatile int depth, caught, stage;
static volatile DWORD lastCode;
static DWORD64 safeSP;
static ULONG_PTR expectReserve;

static char *limit(void) { return (char *)((NT_TIB *)NtCurrentTeb())->StackLimit; }
static char *base(void) { return (char *)((NT_TIB *)NtCurrentTeb())->StackBase; }
static char *dealloc(void) { return *(char **)((char *)NtCurrentTeb() + 0x1478); }

__attribute__((noinline)) static int recurse(int n, int stopNear) {
	volatile char *pad = (volatile char *)_alloca(frame);
	pad[0] = (char)n;
	pad[frame - 1] = 1;
	depth = n;
	if (stopNear && (char *)pad - limit() < stopNear) {
		RaiseException(0xE0000001, 0, 0, NULL);
		return 0;
	}
	return recurse(n + 1, stopNear) + pad[0];
}

static void fail(const char *what) {
	printf("FAIL %s\n", what);
	fflush(stdout);
	ExitProcess(2);
}

__attribute__((noreturn)) static void next(void);

static LONG CALLBACK veh(EXCEPTION_POINTERS *p) {
	lastCode = p->ExceptionRecord->ExceptionCode;
	if (lastCode != EXCEPTION_STACK_OVERFLOW)
		return EXCEPTION_CONTINUE_SEARCH;
	caught++;
	p->ContextRecord->Rip = (DWORD64)next;
	p->ContextRecord->Rsp = safeSP;
	return EXCEPTION_CONTINUE_EXECUTION;
}

static void report(void) {
	printf("caught %d code %#lx deep %d limit+%#llx\n", caught, lastCode, depth > 5,
		(unsigned long long)(limit() - dealloc()));
	fflush(stdout);
}

// next runs after a caught overflow, on the stack above the recursion.
static void next(void) {
	report();
	if (!strcmp(mode, "nested")) {
		if (caught != 1 || lastCode != EXCEPTION_STACK_OVERFLOW)
			fail("nested");
	} else if (stage++ == 0) {
		if (strcmp(mode, "norearm")) {
			if (!_resetstkoflw())
				fail("_resetstkoflw");
			printf("rearmed limit+%#llx\n", (unsigned long long)(limit() - dealloc()));
		}
		fflush(stdout);
		recurse(0, 0);
		fail("recursion returned");
	}
	printf("ok\n");
	fflush(stdout);
	ExitProcess(0);
}

static int filter(DWORD code) {
	lastCode = code;
	return code == EXCEPTION_STACK_OVERFLOW ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

static void sehRun(void) {
	for (int i = 0; i < 2; i++) {
		__try {
			recurse(0, 0);
			fail("recursion returned");
		} __except (filter(GetExceptionCode())) {
			caught++;
		}
		report();
		if (!_resetstkoflw())
			fail("_resetstkoflw");
	}
	printf("ok\n");
	fflush(stdout);
	ExitProcess(0);
}

static void limits(void) {
	MEMORY_BASIC_INFORMATION mi;
	ULONG_PTR lo, hi;
	ULONG g = 0;
	char *d = dealloc(), *l = limit(), *b = base();
	GetCurrentThreadStackLimits(&lo, &hi);
	printf("reserve %#llx guard %#llx local %d\n", (unsigned long long)(b - d), (unsigned long long)(l - d),
		(char *)&mi > l && (char *)&mi < b);
	if ((char *)lo != d || (char *)hi != b)
		fail("GetCurrentThreadStackLimits");
	if (expectReserve && (ULONG_PTR)(b - d) != expectReserve)
		fail("reserve");
	if (!VirtualQuery(d, &mi, sizeof mi) || mi.AllocationBase != d || mi.BaseAddress != d ||
		mi.State != MEM_RESERVE || (char *)mi.BaseAddress + mi.RegionSize != l)
		fail("VirtualQuery of the reserved part");
	if (!VirtualQuery(l, &mi, sizeof mi) || mi.AllocationBase != d || mi.BaseAddress != l ||
		mi.State != MEM_COMMIT || mi.Protect != PAGE_READWRITE || (char *)mi.BaseAddress + mi.RegionSize != b)
		fail("VirtualQuery of the committed part");
	if (!SetThreadStackGuarantee(&g) || g != 0)
		fail("SetThreadStackGuarantee query");
	g = 0x8000;
	if (!SetThreadStackGuarantee(&g) || g != 0)
		fail("SetThreadStackGuarantee set");
	g = 0;
	if (!SetThreadStackGuarantee(&g) || g != 0x8000)
		fail("SetThreadStackGuarantee query 2");
	printf("guarantee %#lx guard %#llx\n", g, (unsigned long long)(limit() - dealloc()));
	if (limit() - dealloc() != 0xa000 || !VirtualQuery(limit() - 1, &mi, sizeof mi) || mi.State != MEM_RESERVE)
		fail("guard area after SetThreadStackGuarantee");
	// the handler of an overflow has the guarantee
	mode = "veh";
	stage = 1;
}

static void run(void) {
	safeSP = (((DWORD64)__builtin_frame_address(0) - 0x400) & ~15ull) - 8;
	if (!strcmp(mode, "limits"))
		limits();
	if (!strcmp(mode, "seh"))
		sehRun();
	if (strcmp(mode, "none"))
		AddVectoredExceptionHandler(1, veh);
	printf("start\n");
	fflush(stdout);
	recurse(0, strcmp(mode, "nested") ? 0 : 0x300);
	fail("recursion returned");
}

static DWORD WINAPI threadMain(void *p) { run(); return 0; }
static void CALLBACK fiberMain(void *p) { run(); }

int main(int argc, char **argv) {
	if (argc < 3)
		return 3;
	mode = argv[2];
	if (argc > 3)
		frame = atoi(argv[3]);
	if (!strcmp(argv[1], "thread")) {
		expectReserve = 0x40000;
		HANDLE h = CreateThread(NULL, expectReserve, threadMain, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
		WaitForSingleObject(h, INFINITE);
		return 4;
	}
	if (!strcmp(argv[1], "fiber")) {
		expectReserve = 0x80000;
		ConvertThreadToFiber(NULL);
		SwitchToFiber(CreateFiberEx(0x1000, expectReserve, 0, fiberMain, NULL));
		return 4;
	}
	expectReserve = 0x300000; // -Wl,--stack
	run();
	return 4;
}
