// Two processes contend for a byte-range lock and for a file's share mode.
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d %s (err %lu) ", __LINE__, #c, GetLastError()); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define ROUNDS 200

// add one to the counter in the file ROUNDS times, each under an exclusive lock
static void count(HANDLE f) {
  for (int i = 0; i < ROUNDS; i++) {
    OVERLAPPED ov = {0};
    ov.Offset = 1000; // not the bytes themselves
    if (!LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) { printf("lock: %lu\n", GetLastError()); ExitProcess(9); }
    DWORD v = 0, n;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    ReadFile(f, &v, 4, &n, NULL);
    if (i % 16 == 0) SwitchToThread();
    v++;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    WriteFile(f, &v, 4, &n, NULL);
    if (!UnlockFileEx(f, 0, 1, 0, &ov)) { printf("unlock: %lu\n", GetLastError()); ExitProcess(9); }
  }
}

static HANDLE openShared(void) {
  return CreateFileA("counter.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
}

static PROCESS_INFORMATION spawn(const char *self, const char *arg) {
  char cmd[600];
  STARTUPINFOA si = {sizeof si};
  PROCESS_INFORMATION pi = {0};
  snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
  if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("spawn: %lu\n", GetLastError()); ExitProcess(8); }
  return pi;
}

static DWORD finish(PROCESS_INFORMATION pi) {
  DWORD code = 99;
  WaitForSingleObject(pi.hProcess, 30000);
  GetExitCodeProcess(pi.hProcess, &code);
  return code;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "count")) { count(openShared()); return 0; }
  if (argc > 1 && !strcmp(argv[1], "hold")) { // hold the lock, then die with it
    HANDLE f = openShared(), ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, "lock_share_held");
    LockFile(f, 0, 0, 100, 0);
    SetEvent(ev);
    Sleep(150);
    TerminateProcess(GetCurrentProcess(), 5);
  }
  if (argc > 1 && !strcmp(argv[1], "try")) { // what another process sees
    HANDLE f = openShared();
    DWORD v, n;
    int r = 0;
    if (!LockFile(f, 50, 0, 1, 0)) r |= GetLastError() == ERROR_LOCK_VIOLATION;
    SetLastError(0);
    if (!ReadFile(f, &v, 4, &n, NULL)) r |= (GetLastError() == ERROR_LOCK_VIOLATION) << 1;
    if (CreateFileA("exclusive.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE)
      r |= (GetLastError() == ERROR_SHARING_VIOLATION) << 2;
    return r;
  }
  PROCESS_INFORMATION a = spawn(argv[0], "count"), b = spawn(argv[0], "count");
  HANDLE f = openShared();
  count(f);
  CHECK(finish(a) == 0 && finish(b) == 0, "children");
  DWORD v = 0, n;
  SetFilePointer(f, 0, NULL, FILE_BEGIN);
  CHECK(ReadFile(f, &v, 4, &n, NULL) && v == 3 * ROUNDS, "counter %lu", v);

  HANDLE x = CreateFileA("exclusive.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
  CHECK(LockFile(f, 0, 0, 100, 0), "lock");
  DWORD seen = finish(spawn(argv[0], "try"));
  CHECK(seen == 7, "other process saw %lu", seen);
  CHECK(UnlockFile(f, 0, 0, 100, 0), "unlock");
  CloseHandle(x);
  seen = finish(spawn(argv[0], "try"));
  CHECK(seen == 0, "after the unlock: %lu", seen);

  // a terminated process loses its locks
  HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "lock_share_held");
  PROCESS_INFORMATION h = spawn(argv[0], "hold");
  CHECK(WaitForSingleObject(ev, 10000) == 0, "holder");
  OVERLAPPED ov = {0};
  CHECK(!LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov) && GetLastError() == ERROR_LOCK_VIOLATION, "held");
  CHECK(LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov), "granted when the holder died");
  CHECK(finish(h) == 5, "holder's exit code");
  printf(fails ? "%d failures\n" : "all ok\n", fails);
  return fails != 0;
}
