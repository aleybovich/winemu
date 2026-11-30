// APCs and alertable waits, ReadFileEx/WriteFileEx, Toolhelp32, thread-pool
// timers and waits, timer queues, stack capture, fail-fast.
// LDFLAGS: -lpsapi
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include <tlhelp32.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d %s (err %lu) ", __FILE__, __LINE__, #c, GetLastError()); printf(__VA_ARGS__); printf("\n"); } } while (0)

static DWORD apcThread, apcCount;
static ULONG_PTR apcArg;
static VOID CALLBACK apc(ULONG_PTR p) { apcThread = GetCurrentThreadId(); apcArg = p; apcCount++; }

static HANDLE ready;
static volatile LONG started;
static DWORD WINAPI waiter(LPVOID p) {
  started = 1;
  DWORD r = SleepEx(20000, TRUE);
  return r == WAIT_IO_COMPLETION ? apcCount : 1000 + r;
}
static DWORD WINAPI earlyThread(LPVOID p) { return apcCount; }

static DWORD ioErr, ioBytes, ioThread, ioCalls;
static LPOVERLAPPED ioOv;
static VOID CALLBACK ioDone(DWORD err, DWORD n, LPOVERLAPPED ov) { ioErr = err; ioBytes = n; ioOv = ov; ioThread = GetCurrentThreadId(); ioCalls++; }

static volatile LONG timerCalls, waitCalls, queueCalls;
static DWORD waitResult = 99;
static VOID CALLBACK onTimer(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_TIMER t) { InterlockedIncrement(&timerCalls); if (c) SetEventWhenCallbackReturns(i, (HANDLE)c); }
static VOID CALLBACK onWait(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_WAIT w, TP_WAIT_RESULT r) { waitResult = r; InterlockedIncrement(&waitCalls); SetEvent((HANDLE)c); }
static VOID CALLBACK onQueue(PVOID p, BOOLEAN fired) { if (fired) InterlockedIncrement(&queueCalls); }
static volatile LONG ioPool; static ULONG ioPoolBytes;
static VOID CALLBACK onIo(PTP_CALLBACK_INSTANCE i, PVOID c, PVOID ov, ULONG res, ULONG_PTR n, PTP_IO io) { ioPoolBytes = res ? 0 : (ULONG)n; InterlockedIncrement(&ioPool); SetEvent((HANDLE)c); }

__attribute__((noinline)) static USHORT capture(void **fr) { USHORT n = RtlCaptureStackBackTrace(0, 16, fr, NULL); __asm__ volatile("" ::: "memory"); return n; }

static void testAPC(void) {
  HANDLE t = CreateThread(NULL, 0, waiter, NULL, 0, NULL);
  while (!started) Sleep(1);
  DWORD tid = GetThreadId(t), code;
  CHECK(QueueUserAPC(apc, t, 0x1234) != 0, "queue");
  CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "apc did not end the wait");
  GetExitCodeThread(t, &code);
  CHECK(code == 1 && apcThread == tid && apcArg == 0x1234, "code %lu thread %lu/%lu", code, apcThread, tid);
  CHECK(QueueUserAPC(apc, t, 0) == 0 && GetLastError() == ERROR_GEN_FAILURE, "ended thread");
  // not alertable: queued only
  apcCount = 0;
  QueueUserAPC(apc, GetCurrentThread(), 1);
  QueueUserAPC(apc, GetCurrentThread(), 2);
  Sleep(5);
  CHECK(apcCount == 0, "ran in Sleep");
  CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apcCount == 2 && apcArg == 2, "count %lu", apcCount);
  CHECK(SleepEx(0, TRUE) == 0, "nothing queued");
  // queued before the thread runs
  apcCount = 0;
  t = CreateThread(NULL, 0, earlyThread, NULL, CREATE_SUSPENDED, NULL);
  QueueUserAPC(apc, t, 3);
  ResumeThread(t);
  WaitForSingleObject(t, 5000);
  GetExitCodeThread(t, &code);
  CHECK(code == 1, "early APC: %lu", code);
}

static void testFileEx(void) {
  HANDLE f = CreateFileA("apc_test.dat", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
  OVERLAPPED ov = {0};
  char buf[64] = {0};
  ov.Offset = 10;
  CHECK(WriteFileEx(f, "hello", 5, &ov, ioDone), "WriteFileEx");
  CHECK(ioCalls == 0, "ran at once");
  CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION, "wait");
  CHECK(ioCalls == 1 && ioErr == 0 && ioBytes == 5 && ioOv == &ov && ioThread == GetCurrentThreadId(), "calls %lu", ioCalls);
  ov.Offset = 8;
  CHECK(ReadFileEx(f, buf, 10, &ov, ioDone), "ReadFileEx");
  CHECK(WaitForSingleObjectEx(GetCurrentProcess(), 1000, TRUE) == WAIT_IO_COMPLETION, "wait");
  CHECK(ioCalls == 2 && ioBytes == 7 && memcmp(buf, "\0\0hello", 7) == 0, "bytes %lu", ioBytes);
  ov.Offset = 100;
  CHECK(!ReadFileEx(f, buf, 10, &ov, ioDone) && GetLastError() == ERROR_HANDLE_EOF, "eof");
  // plain overlapped reads: event and completion port
  OVERLAPPED o2 = {0};
  DWORD n = 0;
  o2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
  CHECK(ReadFile(f, buf, 12, NULL, &o2) || GetLastError() == ERROR_IO_PENDING, "read");
  CHECK(WaitForSingleObject(o2.hEvent, 1000) == WAIT_OBJECT_0 && GetOverlappedResult(f, &o2, &n, TRUE) && n == 12, "n %lu", n);
  o2.Offset = 100;
  CHECK(!ReadFile(f, buf, 12, NULL, &o2) && GetLastError() == ERROR_HANDLE_EOF, "eof");
  HANDLE port = CreateIoCompletionPort(f, NULL, 77, 0);
  CHECK(port != NULL, "port");
  CHECK(!ReadFileEx(f, buf, 1, &ov, ioDone) && GetLastError() == ERROR_INVALID_PARAMETER, "ReadFileEx with a port");
  o2.Offset = 0;
  ReadFile(f, buf, 3, NULL, &o2);
  ULONG_PTR key; LPOVERLAPPED pov;
  CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 3 && key == 77 && pov == &o2, "packet n %lu", n);
  CloseHandle(f);
  HANDLE sync = CreateFileA("apc_test.dat", GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
  CHECK(CreateIoCompletionPort(sync, port, 1, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "synchronous handle");
  CloseHandle(sync);

  // a pipe: the read pends until the other end writes
  HANDLE srv = CreateNamedPipeA("\\\\.\\pipe\\apc_test", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
  HANDLE cli = CreateFileA("\\\\.\\pipe\\apc_test", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
  DWORD st = 99, inst = 0;
  CHECK(GetNamedPipeHandleStateA(srv, &st, &inst, NULL, NULL, NULL, 0) && st == 0 && inst == 1, "state %lu inst %lu", st, inst);
  char user[64];
  CHECK(GetNamedPipeHandleStateA(srv, NULL, NULL, NULL, NULL, user, 64) && user[0], "user");
  DWORD coll;
  CHECK(!GetNamedPipeHandleStateA(srv, NULL, NULL, &coll, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "collect");
  OVERLAPPED po = {0};
  ioCalls = 0;
  CHECK(ReadFileEx(srv, buf, 16, &po, ioDone), "pipe ReadFileEx");
  CHECK(SleepEx(20, TRUE) == 0 && ioCalls == 0, "early completion");
  WriteFile(cli, "abc", 3, &n, NULL);
  CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && ioCalls == 1 && ioBytes == 3 && ioErr == 0, "pipe calls %lu bytes %lu", ioCalls, ioBytes);
  CHECK(ReadFileEx(srv, buf, 16, &po, ioDone), "again");
  CHECK(CancelIo(srv), "cancel");
  CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && ioErr == ERROR_OPERATION_ABORTED, "cancelled: %lu", ioErr);
  CHECK(WriteFileEx(srv, "xy", 2, &po, ioDone) && SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && ioBytes == 2, "pipe WriteFileEx");
  CloseHandle(cli);
  CHECK(!ReadFileEx(srv, buf, 16, &po, ioDone) && GetLastError() == ERROR_BROKEN_PIPE, "broken pipe");
  CloseHandle(srv);
}

static void testToolhelp(const char *self) {
  char cmd[600];
  STARTUPINFOA si = {sizeof si};
  PROCESS_INFORMATION pi;
  snprintf(cmd, sizeof cmd, "\"%s\" child", self);
  CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "child");
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
  PROCESSENTRY32W pe = {sizeof pe};
  int me = 0, kid = 0;
  for (BOOL ok = Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe)) {
    if (pe.th32ProcessID == GetCurrentProcessId()) me += !_wcsicmp(pe.szExeFile, L"apc_toolhelp.exe") && pe.cntThreads >= 1;
    if (pe.th32ProcessID == pi.dwProcessId) kid += pe.th32ParentProcessID == GetCurrentProcessId() && !_wcsicmp(pe.szExeFile, L"apc_toolhelp.exe");
  }
  CHECK(GetLastError() == ERROR_NO_MORE_FILES && me == 1 && kid == 1, "me %d kid %d", me, kid);
  THREADENTRY32 te = {sizeof te};
  int mt = 0, kt = 0;
  for (BOOL ok = Thread32First(s, &te); ok; ok = Thread32Next(s, &te)) {
    mt += te.th32ThreadID == GetCurrentThreadId() && te.th32OwnerProcessID == GetCurrentProcessId();
    kt += te.th32ThreadID == pi.dwThreadId && te.th32OwnerProcessID == pi.dwProcessId;
  }
  CHECK(mt == 1 && kt == 1, "threads %d %d", mt, kt);
  pe.dwSize = 10;
  CHECK(!Process32FirstW(s, &pe) && GetLastError() == ERROR_BAD_LENGTH, "size");
  CloseHandle(s);
  s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pi.dwProcessId);
  MODULEENTRY32 m = {sizeof m};
  int mods = 0, k32 = 0;
  for (BOOL ok = Module32First(s, &m); ok; ok = Module32Next(s, &m)) {
    if (!mods) CHECK(!_stricmp(m.szModule, "apc_toolhelp.exe"), "first module %s", m.szModule);
    mods++;
    k32 += !_stricmp(m.szModule, "kernel32.dll") && strstr(m.szExePath, "system32") != NULL;
  }
  CHECK(mods > 2 && k32 == 1, "mods %d k32 %d", mods, k32);
  CloseHandle(s);
  CHECK(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0xABCDE) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "pid");
  DWORD pids[64], need, found = 0;
  CHECK(EnumProcesses(pids, sizeof pids, &need), "EnumProcesses");
  for (DWORD i = 0; i < need / 4; i++) found += pids[i] == pi.dwProcessId;
  CHECK(found == 1, "EnumProcesses");
  HMODULE hm[64];
  char name[260];
  CHECK(EnumProcessModules(pi.hProcess, hm, sizeof hm, &need) && need >= 24, "EnumProcessModules");
  CHECK(GetModuleBaseNameA(pi.hProcess, hm[0], name, 260) && !_stricmp(name, "apc_toolhelp.exe"), "name %s", name);
  MODULEINFO mi;
  CHECK(GetModuleInformation(pi.hProcess, hm[0], &mi, sizeof mi) && mi.lpBaseOfDll == hm[0] && mi.SizeOfImage, "info");
  DWORD len = 260;
  CHECK(QueryFullProcessImageNameA(pi.hProcess, 0, name, &len) && strstr(name, "apc_toolhelp.exe") && len == strlen(name), "image %s", name);
  len = 3;
  CHECK(!QueryFullProcessImageNameA(pi.hProcess, 0, name, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "small");
  TerminateProcess(pi.hProcess, 9);
  WaitForSingleObject(pi.hProcess, 5000);

  snprintf(cmd, sizeof cmd, "\"%s\" failfast", self);
  CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "child");
  WaitForSingleObject(pi.hProcess, 5000);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  CHECK(code == 0xC0000602, "fail fast code %lx", code);
}

static void testPool(void) {
  HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
  PTP_TIMER t = CreateThreadpoolTimer(onTimer, ev, NULL);
  ULARGE_INTEGER u; FILETIME due;
  CHECK(!IsThreadpoolTimerSet(t), "set");
  u.QuadPart = (ULONGLONG)-100000LL; // 10 ms
  due.dwLowDateTime = u.LowPart; due.dwHighDateTime = u.HighPart;
  SetThreadpoolTimer(t, &due, 0, 0);
  CHECK(IsThreadpoolTimerSet(t), "not set");
  CHECK(WaitForSingleObject(ev, 3000) == 0 && timerCalls == 1, "timer");
  Sleep(40);
  CHECK(timerCalls == 1 && !IsThreadpoolTimerSet(t), "one-shot ran %ld times", timerCalls);
  SetThreadpoolTimer(t, &due, 5, 0);
  for (int i = 0; i < 300 && timerCalls < 4; i++) Sleep(10);
  SetThreadpoolTimer(t, NULL, 0, 0);
  WaitForThreadpoolTimerCallbacks(t, TRUE);
  LONG c = timerCalls;
  CHECK(c >= 4, "periodic %ld", c);
  Sleep(40);
  CHECK(timerCalls == c, "fires after being stopped");
  CloseThreadpoolTimer(t);

  HANDLE obj = CreateEventA(NULL, FALSE, FALSE, NULL), done = CreateEventA(NULL, FALSE, FALSE, NULL);
  PTP_WAIT w = CreateThreadpoolWait(onWait, done, NULL);
  SetThreadpoolWait(w, obj, NULL);
  Sleep(10);
  CHECK(waitCalls == 0, "early");
  SetEvent(obj);
  CHECK(WaitForSingleObject(done, 3000) == 0 && waitCalls == 1 && waitResult == WAIT_OBJECT_0, "wait %lu", waitResult);
  SetEvent(obj);
  Sleep(20);
  CHECK(waitCalls == 1 && WaitForSingleObject(obj, 0) == 0, "a wait fires once");
  SetThreadpoolWait(w, obj, &due);
  CHECK(WaitForSingleObject(done, 3000) == 0 && waitResult == WAIT_TIMEOUT, "timeout %lu", waitResult);
  WaitForThreadpoolWaitCallbacks(w, FALSE);
  CloseThreadpoolWait(w);

  HANDLE q = CreateTimerQueue(), qt, one;
  CHECK(CreateTimerQueueTimer(&one, q, onQueue, NULL, 5, 0, WT_EXECUTEONLYONCE), "queue timer");
  for (int i = 0; i < 300 && queueCalls < 1; i++) Sleep(10);
  Sleep(30);
  CHECK(queueCalls == 1, "once %ld", queueCalls);
  CHECK(CreateTimerQueueTimer(&qt, q, onQueue, NULL, 0, 5, 0), "periodic");
  for (int i = 0; i < 300 && queueCalls < 5; i++) Sleep(10);
  CHECK(queueCalls >= 5, "queue calls %ld", queueCalls);
  CHECK(ChangeTimerQueueTimer(q, qt, 100000, 0), "change");
  CHECK(DeleteTimerQueueTimer(q, qt, INVALID_HANDLE_VALUE), "delete");
  CHECK(!DeleteTimerQueueTimer(q, (HANDLE)0x1234, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "bad timer");
  CHECK(DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE), "delete queue");
  CHECK(!DeleteTimerQueue(q), "deleted twice");

  HANDLE f = CreateFileA("pool_test.dat", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
  PTP_IO io = CreateThreadpoolIo(f, onIo, done, NULL);
  CHECK(io != NULL, "CreateThreadpoolIo");
  OVERLAPPED ov = {0};
  StartThreadpoolIo(io);
  WriteFile(f, "1234", 4, NULL, &ov);
  CHECK(WaitForSingleObject(done, 3000) == 0 && ioPool == 1 && ioPoolBytes == 4, "pool I/O %ld %lu", ioPool, ioPoolBytes);
  WaitForThreadpoolIoCallbacks(io, FALSE);
  CloseThreadpoolIo(io);
  CloseHandle(f);
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "child")) { Sleep(30000); return 0; }
  if (argc > 1 && !strcmp(argv[1], "failfast")) {
    RaiseFailFastException(NULL, NULL, 0);
    return 3;
  }
  ULONG_PTR lo, hi; int local;
  GetCurrentThreadStackLimits(&lo, &hi);
  CHECK((ULONG_PTR)&local > lo && (ULONG_PTR)&local < hi, "stack limits");
  void *fr[16] = {0};
  USHORT n = capture(fr);
  HMODULE mod = NULL;
  CHECK(n >= 2 && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, fr[0], &mod) && mod == GetModuleHandleA(NULL), "frames %u", n);
  FlushProcessWriteBuffers();
  testAPC();
  testFileEx();
  testPool();
  testToolhelp(argv[0]);
  printf(fails ? "%d failures\n" : "all ok\n", fails);
  return fails != 0;
}
