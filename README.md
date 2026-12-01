# winemu

Run **64-bit Windows console programs on macOS** (Apple Silicon and Intel) — and Linux —
with a single self-contained Go binary. No Wine, no Rosetta, no VM, no cgo.

```
$ winemu hello.exe
Hello from Windows!
$ echo '{"a":1}' | winemu tool.exe --flag file.txt
```

winemu is a user-mode emulator: it runs x86-64 machine code in software (on
Apple Silicon by translating it to native arm64 code), loads PE executables and
DLLs itself, and implements the Windows system DLLs (kernel32, ntdll, the C
runtime, Winsock, ...) in Go on top of the host system.

The current version is 0.3.1 (unreleased); see [CHANGELOG.md](CHANGELOG.md).

## Quick start

```sh
# build from source (Go 1.24.7+)
make            # builds ./winemu for this machine
make install    # installs it to /usr/local/bin (PREFIX=... to change)
make mac        # builds dist/winemu (universal), dist/winemu-arm64, dist/winemu-amd64

./winemu path/to/program.exe arg1 arg2
```

If macOS blocks a binary copied from another Mac:
`xattr -d com.apple.quarantine winemu`.

Usage:

```
winemu [options] program.exe [arguments...]

  -prefix dir    virtual Windows environment (default ~/.winemu, or $WINEMU_PREFIX)
  -cwd dir       initial Windows current directory (default: the shell's)
  -cmdline text  raw Windows command line, instead of one built from the arguments
  -lenient       unimplemented APIs return 0 instead of stopping the program
  -trace         log every Windows API call to stderr
  -v             verbose diagnostics (register dump + stack trace on crashes)
  -imports       list the imports of program.exe (and of the DLLs it would load)
                 that have no implementation, without running it
  -version       print the version and exit
```

`.exe` may be left out. The program's exit code becomes winemu's exit code (low
8 bits, as on any Unix).

## Platforms and engines

| host                     | default engine | status                                 |
|--------------------------|----------------|----------------------------------------|
| macOS on Apple Silicon   | `jit`          | main platform                          |
| macOS on Intel           | `block`        | builds                                 |
| Linux                    | `block`        | builds; 0.3.1 has not been run there   |

`WINEMU_ENGINE` selects the engine ([docs/engine.md](docs/engine.md)):

- `jit` translates guest code to native arm64 code; what it does not translate
  runs on the block engine, so results are the same. macOS on arm64 only
  ([docs/jit.md](docs/jit.md)).
- `block` runs predecoded basic blocks in Go.
- `interp` is the reference interpreter (slow).
- `check` and `checkjit` compare the block engine / the JIT with the reference
  interpreter (very slow, for debugging).

If the JIT cannot start, winemu says so and uses the block engine.

**Speed**: the start of a large Go server with embedded PostgreSQL, on an Apple
Silicon Mac, serves requests after about 22 s with the JIT, against 127.8 s with
the block engine of the first version. CPU-heavy programs are still much slower
than native, in particular without the JIT.

**Translation cache**: translations are shared between the processes of a run.
With `WINEMU_JITCACHE=1` (off by default) they are also kept in a file for later
runs of the same winemu build, which makes starts a little faster (about 1 s in
the benchmark above). The file is capped at 512 MiB and drops entries that go
unused; it is safe to delete.

## The virtual environment

On first run winemu creates a prefix (default `~/.winemu`):

| Windows path   | host path                             |
|----------------|---------------------------------------|
| `C:\`          | `~/.winemu/drive_c`                   |
| `Z:\`          | `/` (your whole file system)          |
| `D:\` etc.     | `~/.winemu/drive_d` etc., if you create it |
| current dir    | your shell's current directory, seen as `Z:\Users\you\...` |

So relative paths and Mac-style paths (`/Users/you/file.txt`) passed as
arguments just work. `C:\Users\<you>`, `AppData`, `Temp`, `ProgramData`,
`C:\windows\system32` exist inside the prefix. Paths are matched
case-insensitively, like on Windows. Network paths (`\\server\share`) are not
supported.

winemu is **not a sandbox**: the program can read and write all your files
(through `Z:`) and use the network with your rights.

Environment variables: the program gets a Windows-style environment
(`USERPROFILE`, `APPDATA`, `TEMP`, `PATH=C:\windows\system32;C:\windows`, ...),
not the host's. `TERM`, `LANG`, `LC_ALL`, `TZ`, `COLUMNS`, `LINES`, `NO_COLOR`
are passed through, and any `WINEMU_ENV_NAME=value` on the host side becomes
`NAME=value` inside.

### DLLs

A program's own DLLs are searched as on Windows: the program's directory,
`C:\windows\system32`, `C:\windows`, the current directory and the guest's
`PATH`; `LOAD_WITH_ALTERED_SEARCH_PATH`, the `LOAD_LIBRARY_SEARCH_*` flags,
`SetDllDirectory`, `AddDllDirectory` and `SetDefaultDllDirectories` change the
order the way they do there (`internal/win/dllsearch.go`). They are loaded
and run for real (DllMain, TLS, exports, forwarders), and unloaded when the
last reference goes (`internal/win/unload.go`).

The Windows system DLLs, the UCRT (`api-ms-win-crt-*`, `ucrtbase.dll`),
`msvcrt.dll` and the Visual C++ runtime (`vcruntime140*.dll`, `msvcp140*.dll`,
`concrt140.dll`) are **always emulated**; a copy next to the program or in
`system32` is ignored, so there is no need to copy Microsoft's DLLs.
`vcruntime140.dll` and `msvcp140.dll` are incomplete, see below.

## What works

Tested with C and C++ programs built with Clang for MinGW (exceptions, RTTI, STL,
iostreams, `std::thread`), Go programs, and Win32 API and Winsock programs (see
`testdata/src`). PostgreSQL 17 for Windows (create, start, query and stop a
database) has an opt-in test.

- **CPU**: x86-64 integer instructions, x87, MMX, SSE, SSE2, SSE3, SSSE3, SSE4.1,
  SSE4.2 (incl. `pcmpistri` & co.), POPCNT/LZCNT/TZCNT, CRC32, CMPXCHG16B.
  SSE floating point follows MXCSR: rounding modes, DAZ/FTZ, the status flags and
  unmasked exceptions (the CRT's math functions round to nearest and set no flags).
  Compared with real hardware by randomized instruction tests (`tools/cpudiff`),
  and the engines with each other.
- **Executables**: PE32+ exe and DLL loading, relocations, imports by name and
  ordinal, forwarded exports, API sets, delay-loading, static TLS + callbacks,
  `LoadLibrary`/`GetProcAddress`/`FreeLibrary`.
- **Exceptions**: real x64 SEH — unwind-info interpreter, `RtlDispatchException`
  semantics, vectored handlers, `RtlUnwindEx` with collided unwinds,
  `__C_specific_handler`, C++ exceptions of GCC/Clang programs, setjmp/longjmp,
  unhandled-exception reports.
- **Threads**: `CreateThread`, `_beginthreadex`, critical sections, SRW locks,
  condition variables, events, mutexes, semaphores, waitable timers,
  `WaitOnAddress`, `InitOnce`, TLS/FLS, fibers, thread pools, timer queues, registered
  waits, APCs and alertable waits, IOCP. The threads of one process take turns on one host thread; several
  processes run in parallel.
- **Processes**: all Windows processes of a run live in one host process
  ([docs/multiprocess.md](docs/multiprocess.md)): `CreateProcess` with handle
  inheritance and suspended start, `DuplicateHandle`, shared memory, access to
  another process's memory, job objects, `system()`, `_popen`. winemu ends when
  the first process ends; the others are terminated then.
- **`cmd.exe /C`** is built in: one command with quoting, `%VAR%`, redirection and
  a few internal commands (`echo`, `cd`, `cls`, `pause`, `exit`, `ver`, ...).
- **Pipes and I/O**: anonymous and named pipes, overlapped I/O, I/O completion
  ports.
- **Networking**: Winsock on real host sockets — TCP and UDP over IPv4/IPv6,
  blocking and non-blocking, `select`, `WSAPoll`, `WSAEventSelect`, overlapped
  calls and IOCP, `AcceptEx`/`ConnectEx`, name lookup, and sockets shared between
  processes. Servers are reachable from the host and the network like any
  other program's.
- **C runtime**: UCRT and msvcrt — stdio (buffered streams, text/binary modes),
  full printf/scanf families with MSVC formatting, strings, wide chars,
  UTF-8 multibyte, math, time, locale stubs, low-level I/O, `_findfirst`,
  `_stat`, conio (`_getch`, `_kbhit` with raw terminal mode). A few hot functions
  (`memcpy`, `memset`, `GetLastError`, ...) run as guest code inside the emulated
  DLLs ("guest CRT", [docs/jit.md](docs/jit.md)).
- **Files**: CreateFile/ReadFile/WriteFile & friends, directories,
  FindFirstFile, attributes, times, memory-mapped files, temp files, share
  modes and byte-range locks between guest processes, symbolic links and
  junctions (host symbolic links), directory change notifications, the
  native (`Nt*`) file calls.
- **Console**: colors (`SetConsoleTextAttribute` → ANSI), VT sequences pass
  through, cursor positioning, clear screen, window size from the terminal,
  legacy code page 437 output converted to UTF-8. Lines are edited by the
  terminal; single keys arrive as input records with virtual key and scan codes
  (arrows, function keys, modifiers), or as VT sequences if the program asks for
  them. Reading the console, a pipe or a FIFO blocks only the reading thread, and
  nothing is read ahead.
- **Ctrl-C and signals**: `SetConsoleCtrlHandler`, `signal`, Go's `os/signal` and
  process groups. SIGINT is `CTRL_C_EVENT`, SIGTERM and SIGHUP are
  `CTRL_CLOSE_EVENT` (five seconds to end). A program without handlers ends with
  `STATUS_CONTROL_C_EXIT` (exit status 58). One that does not react is ended by a
  further Ctrl-C while its handler has been running for a second, by the third
  Ctrl-C within two seconds, or by a second SIGTERM.
- **Security**: accounts, SIDs, tokens and ACLs; the service manager answers as
  on a machine without services.
- Over 2,200 distinct Windows/CRT function names in total; several hundred of
  them only return a fixed answer.

## What does not work

- **GUI programs** (windows, GDI, DirectX) and COM servers
  (`CoCreateInstance` always fails).
- **32-bit and ARM64 executables, .NET executables.** Only native x64 programs
  run; these are refused with a message.
- **AVX, AVX2, AVX-512, FMA, BMI1/BMI2 (except TZCNT), AES-NI, PCLMULQDQ and SHA**
  instructions. CPUID does not advertise them, so most programs pick their SSE
  code paths; a program that uses them anyway gets an illegal-instruction
  exception. So does one that makes system calls directly (`syscall`).
- **C++ exceptions of programs built with Visual C++ `/MD`**: the exception is
  raised, but `catch` blocks and destructors in frames that use the shared runtime
  (`__CxxFrameHandler3/4`) are not run, so it usually ends the
  program. Most of the C++ standard library in `msvcp140.dll` (for example
  iostreams) is missing too; only its threading and `exception_ptr` helpers exist. Programs linked with `/MT` bring their own
  runtime, but no test covers them.
- **Windows' own TLS and HTTP**: there is no SChannel (no security packages) and
  WinHTTP/WinINet are empty, so programs that use them cannot make HTTPS
  requests. The Windows certificate store is empty and chain validation fails:
  programs that verify certificates through it, as Go programs do by default,
  reject every server. `bcrypt.dll` offers random numbers only.
- **Networking gaps**: no Unix-domain sockets, no network adapter queries
  (`GetAdaptersAddresses` reports no adapters).
- **In `cmd.exe`**: batch files, pipes and command chaining (`|`, `&`), and
  interactive use. There is no PowerShell.
- **The registry stores nothing**: keys can be "created" and values "set", but
  opening or reading them fails.
- **Page protection is not enforced**: `VirtualProtect` succeeds without changing
  anything, so writes to read-only memory, guard pages and no-access pages do not
  fault. (Thread stacks do end in a guard area: endless recursion raises
  `STATUS_STACK_OVERFLOW`; docs/engine.md "Thread stacks".)
- **File locks and share modes** hold between the programs of one run only, not
  against host programs or another winemu.
- **Console**: reading the screen buffer (`ReadConsoleOutput`), pseudo consoles
  (ConPTY) and mouse input.
- **Services** cannot be installed or run.
- A call to an API that isn't implemented stops the program and names it (e.g.
  `unimplemented API called: kernel32!Foo`). Try `-lenient`, and please report it.

Known issues of this version are listed in [CHANGELOG.md](CHANGELOG.md).

## Troubleshooting

- `-trace` shows every API call with arguments, return values and call sites.
- `winemu -imports program.exe` lists missing functions and DLLs up front;
  `WINEMU_LOADLOG=1` (or `=<file>`) logs `LoadLibrary` and `GetProcAddress`
  calls that fail while a program runs.
- `-v` prints registers and a stack trace on crashes, and the program's
  `OutputDebugString` messages.
- A program misbehaves: try `WINEMU_ENGINE=block`. If that helps, the JIT is at
  fault; please report it.
- A run that seems stuck: `kill -QUIT <pid>` (or Ctrl-\, or Ctrl-T on macOS)
  writes a hang dump of every guest process and thread - state, wait objects and
  their owners, stack - plus the host goroutines to stderr, and the run goes on
  ([docs/multiprocess.md](docs/multiprocess.md), "Hang dump").

Environment variables:

| variable | default | meaning |
|----------|---------|---------|
| `WINEMU_PREFIX` | `~/.winemu` | virtual Windows environment (`-prefix` wins) |
| `WINEMU_ENV_NAME` | | sets `NAME` in the program's environment |
| `WINEMU_ENGINE` | `jit` on Apple Silicon Macs, else `block` | engine, see above |
| `WINEMU_JITCACHE` | off | `1` keeps the JIT's translations on disk for later runs |
| `WINEMU_JITCACHE_DIR` | `~/Library/Caches/winemu/jit` on macOS | where that file goes |
| `WINEMU_JITREUSE` | on | `0`: no reuse of translations (nor the cache on disk); `verify`: check every reused one (slow) |
| `WINEMU_GUESTCRT` | on | `0`: the guest CRT functions run as emulator functions (as under `-trace`) |
| `WINEMU_HANGDUMP` | off | seconds without progress after which a hang dump is written |
| `WINEMU_HANGDUMP_FILE` | stderr | file that hang dumps are appended to |
| `WINEMU_LOADLOG` | off | `1` (stderr) or a file: log failed `LoadLibrary`/`GetProcAddress` calls |
| `WINEMU_NO_TITLE` | | any value: do not set the terminal title |
| `GOGC` | `200` | memory/speed trade-off of the Go runtime; `100` uses less memory |

Diagnostics (off unless set): `WINEMU_STATS=1` (instruction count and speed per
process), `WINEMU_DEBUG=1` (Go stack on internal errors), `WINEMU_DEBUG_SEH=1`
(exception dispatch), `WINEMU_DEBUGSTRING=1` (`OutputDebugString` without `-v`),
`WINEMU_CPUPROFILE=<file>` (profile of winemu itself), `WINEMU_MEMSTATS=<dir>`
(memory samples and heap profiles), `WINEMU_JITSTATS=<file>` (JIT counters),
`WINEMU_JITCOUNT=1` (also count native memory accesses).

## How it works

```
cmd/winemu         CLI
internal/cpu       x86-64 decoder, reference interpreter, block engine
internal/jit       x86-64 → arm64 translator (macOS on arm64)
internal/mem       sparse 47-bit guest address space (64 KiB chunks, lazy)
internal/pe        PE32+ parser
internal/win       the Windows personality:
  loader.go        PE loader, builtin-DLL image synthesis, imports/exports, TLS
  process.go       process start-up, PEB/TEB, loader lists, KUSER_SHARED_DATA
  process_spawn.go child processes; child.go, cmd.go: system / _popen, cmd.exe
  emu.go           threads, scheduler, API dispatch, guest callbacks
  kernel.go        kernel objects shared by the processes of a run
  seh.go           structured exception handling and unwinding
  conctrl.go       console control events, host signals
  hostinput.go     terminal and pipe input; conkeys.go: key decoding
  kernel32*.go     kernel32/ntdll: memory, files, console, sync, time, ...
  winsock*.go      Winsock on host sockets
  crt*.go          ucrtbase/msvcrt; printf.go & scanf.go formatters
  hangdump.go      hang dump
tools/cpudiff      differential CPU tester (needs an x86-64 Linux host)
tools/mkfat        builds macOS universal binaries without lipo
tests/             end-to-end tests over testdata/bin/*.exe
docs/              engine, JIT and multi-process notes
```

Emulated DLLs are real in-memory PE images whose exports point at tiny
trampolines (`0F 04 imm32; ret`) — `0F 04` is an undefined x86 opcode that the
engines treat as a "hypercall" into the Go implementation. Callbacks from
API implementations back into guest code (qsort comparators, DllMain, exception
handlers, thread pools) run nested scheduler loops; blocking APIs park the
thread and are re-executed when it is resumed.

## Tests

The Windows test programs (`testdata/bin`) are not in git; build them first.
That needs Zig for the C and C++ ones:

```sh
pip install ziglang
make testbins      # builds testdata/bin/*.exe
make test          # go vet and the end-to-end tests
go test ./...      # unit tests as well
make cpudiff       # compares the interpreter with the host CPU (x86-64 Linux only)
```

The PostgreSQL tests (`tests/pg_e2e_test.go`, `tests/rtlib_test.go`) need an
embedded-postgres bundle for Windows (an `embedded-postgres-binaries-windows-amd64`
`.txz` archive) and are skipped unless `WINEMU_PG_BUNDLE` is its path:

```sh
WINEMU_INTEGRATION=1 WINEMU_PG_BUNDLE=/path/to/bundle.txz go test ./tests/ -run TestPostgresE2E
WINEMU_PG_BUNDLE=/path/to/bundle.txz go test ./tests/ -run TestNativeMSVCDLLs
```
