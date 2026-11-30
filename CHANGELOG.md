# Changelog

## v0.3.0 (unreleased)

### Added

- DLL search as on Windows: the DLL's own directory with `LOAD_WITH_ALTERED_SEARCH_PATH` or `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`, the other `LOAD_LIBRARY_SEARCH_*` flags, `SetDllDirectory`, `AddDllDirectory`/`RemoveDllDirectory`, `SetDefaultDllDirectories`, and `PATH`.
- `winemu -imports program.exe` lists the imports (delay-loaded ones and those of the DLLs it would load included) that have no implementation, without running the program.
- `WINEMU_LOADLOG=1` (stderr) or `WINEMU_LOADLOG=<file>` logs failed `LoadLibrary` and `GetProcAddress` calls.
- User APCs run on the thread they are queued to, in alertable waits (`SleepEx`, `WaitFor...Ex`, `MsgWaitForMultipleObjectsEx`, `NtDelayExecution`, ...) or before a new thread starts; `ReadFileEx` and `WriteFileEx`.
- Toolhelp32 snapshots, psapi enumeration of guest processes and their modules, thread-pool timers, waits, I/O and cleanup groups, timer queues, `RaiseFailFastException`, `RtlCaptureStackBackTrace`, growable function tables, `GetNamedPipeHandleState`, NUMA and volume queries, `EnumResourceNames`, shlwapi `Path*`/`Str*`, `PathCch*`, well-known SIDs, SDDL conversions, UUID functions, oleaut32 strings, variants and safe arrays (also by ordinal), environment blocks.
- Symbolic links and junctions: links can be opened themselves (`FILE_FLAG_OPEN_REPARSE_POINT`), read, set and removed (`FSCTL_GET/SET/DELETE_REPARSE_POINT`), and show up as reparse points in attributes and directory listings.
- `ReadDirectoryChangesW` and `FindFirstChangeNotification` (kqueue on macOS, inotify on Linux), synchronous, overlapped, with completion ports and completion routines.
- Byte-range locks (`LockFile`, `LockFileEx`, `_locking`, `NtLockFile`) between guest processes, blocking and overlapped.
- The native file layer: `NtQueryInformationFile`, `NtSetInformationFile`, `NtQueryVolumeInformationFile`, `NtQueryAttributesFile`, `NtQueryObject`, all common `NtQueryDirectoryFile` classes, `NtCreateNamedPipeFile`, `NtFsControlFile`, `NtCancelIoFileEx`, and the remaining common classes of `GetFileInformationByHandleEx`.
- msvcrt start-up symbols (`__lconv_init`, `_acmdln`, `_wcmdln`, ...), so that programs of msvcrt-based MinGW toolchains start.
- Console control events: handlers set with `SetConsoleCtrlHandler` are called, the last registered first, on a thread of their own; the ignore flag, `GenerateConsoleCtrlEvent` with process groups (`CREATE_NEW_PROCESS_GROUP`), `FreeConsole`, `AllocConsole`, `AttachConsole` and `GetConsoleProcessList`; C `signal` (`SIGINT`, `SIGBREAK`) and Go `os/signal`. SIGINT is `CTRL_C_EVENT`, SIGTERM and SIGHUP are `CTRL_CLOSE_EVENT` (a process gets five seconds to end).
- Console input records of terminal keys: arrows, Home, End, Page Up/Down, Insert, Delete, F1 to F12 with Shift, Ctrl and Alt, virtual key and scan codes, surrogate pairs, window size changes, focus reports; `WriteConsoleInput`, `ReadConsoleInputEx`, `ENABLE_VIRTUAL_TERMINAL_INPUT`, echo and processed input modes; `_getch` returns the two codes of keys without a character; `_getwche`, `_ungetwch`.
- `CancelSynchronousIo` and `NtCancelSynchronousIoFile`; `CancelIoEx` also ends synchronous reads, writes, locks and connects of other threads.
- Waits on the console input handle (`WaitForSingleObject` and relatives).

### Changed

- `LoadLibrary` with an absolute path that does not exist fails with `ERROR_MOD_NOT_FOUND` instead of loading a DLL of the same name from elsewhere, and two DLLs of the same name in different directories are two modules. A DLL that is not a usable x64 image fails with `ERROR_BAD_EXE_FORMAT`, one whose import is not exported by another DLL with `ERROR_PROC_NOT_FOUND`; a failed load leaves nothing behind.
- `ReadFile` with an `OVERLAPPED` at the end of the file fails with `ERROR_HANDLE_EOF`. Overlapped I/O on disk files sets its event and queues completion packets; `CreateIoCompletionPort` refuses file handles that were not opened with `FILE_FLAG_OVERLAPPED`.
- Share modes are enforced between the handles of a session: `CreateFile` can fail with `ERROR_SHARING_VIOLATION`, files opened without `FILE_SHARE_DELETE` (as the C runtime does) cannot be deleted or renamed while open, and `fopen_s` opens exclusively for writing. Transfers fail with `ERROR_LOCK_VIOLATION` on ranges locked by others.
- `GetFileAttributes`, `FindFirstFile` and directory listings describe a symbolic link instead of what it leads to; `GetFinalPathNameByHandle` resolves links.
- Files whose names begin with a dot are no longer reported as hidden; on macOS the hidden attribute is the Finder's hidden flag.
- `SetFileInformationByHandle` needs `DELETE` access to delete a file; opening a directory needs `FILE_FLAG_BACKUP_SEMANTICS`; unsupported `DeviceIoControl` codes fail with `ERROR_INVALID_FUNCTION`.
- `_fmode` is honoured by files opened without an explicit text or binary mode.
- `IsProcessorFeaturePresent` (and the copy in KUSER_SHARED_DATA) agrees with CPUID: it no longer reports 3DNow!, XSAVE, second-level address translation and an emulated FPU, and reports CMPXCHG16B and ERMS.
- Ctrl-C no longer ends winemu at once: guests without handlers end with `STATUS_CONTROL_C_EXIT` (exit status 58, also on SIGTERM, where it was 1), those with handlers decide. A guest that does not react is ended by another SIGINT while a handler has been running for a second, by the third SIGINT within two seconds, or by a second SIGTERM.
- Reading the terminal, redirected standard input, pipes and FIFOs keeps only the reading thread waiting, for `ReadFile`, `ReadConsole`, `ReadConsoleInput`, `NtReadFile`, `_getch` and the C runtime streams alike; so does opening a FIFO with `CreateFile`. Standard input is not read ahead: what the guest did not ask for is left for its children and for the program that reads it after winemu. Reading a pipe in large blocks is about ten times faster.
- The console input mode and the unread input are shared by the processes of a session, as on Windows.
- `ReadFile` on a terminal returns lines that end in CR LF; Ctrl+C ends a pending line read without data (`ERROR_OPERATION_ABORTED`).
- In raw input (line input off, `ReadConsoleInput`, `_kbhit`, ...) Enter is CR, and Ctrl+Z, Ctrl+S and Ctrl+Q are keys; with processed input off, so is Ctrl+C. `SetConsoleMode` refuses echo without line input (the mode is set nevertheless).
- The null device is no console: `GetConsoleMode` fails for it.
- `PeekNamedPipe` on a piped standard input reports the number of bytes there, and `ERROR_BROKEN_PIPE` at the end.
- A process with control handlers is never reported as deadlocked.
- `GenerateConsoleCtrlEvent` fails for a process group that does not exist.

### Fixed

- Managed (.NET) executables built for any CPU are reported as such, not as 32-bit programs; 32-bit ARM and ARM64EC images are named too.
- The loader data in the PEB has the real path of a DLL instead of one in system32.
- `_initterm` no longer runs past its table when an initialiser changes RDX.
- Type-ahead and data that one guest process had buffered from a shared standard input no longer disappear for another one.
- Terminal echo is off while a guest has switched it off (password prompts).
- `CONIN$` opens the console input also when the standard input handle was replaced or closed, and closing it no longer closes a pipe.

### Known issues

- No screen buffer (`ReadConsoleOutput`) and no pseudo consoles; no mouse records.
- Ctrl+J cannot be told from Enter. Ctrl+Break has no key; a host signal for it does not exist either.
- Linux builds were only compiled, not run; newer Linux kernels may refuse to have unread keys typed again for the shell.

## v0.2.0 (2026-11-30)

### Added

- JIT engine: guest x86-64 code is translated to native arm64 code on Apple Silicon Macs, in pure Go without cgo; it covers the common integer, memory, branch and SSE instructions.
- Engine selection: `WINEMU_ENGINE` now also accepts `jit` and `checkjit` (JIT compared with the reference interpreter), next to `block`, `interp` and `check`.
- Translations are reused between the guest processes of a session; `WINEMU_JITREUSE=0` turns this off, `WINEMU_JITREUSE=verify` checks every reused translation (slow).
- Opt-in translation cache on disk for later runs of the same build: `WINEMU_JITCACHE=1` (off by default), directory `WINEMU_JITCACHE_DIR` (default `~/Library/Caches/winemu/jit` on macOS); the file is capped at 512 MiB and drops entries that go unused.
- The C runtime functions `memcpy`, `memmove`, `memset`, `memcmp`, `strncmp` and `_errno`, and `GetLastError`, `SetLastError` and `TlsGetValue`, run as guest code for the common cases; `WINEMU_GUESTCRT=0` or `-trace` switches back to the emulator functions.
- Hang dump: `kill -QUIT <pid>` (or Ctrl-T on macOS) writes the state of every guest process and thread and lets the run continue; `WINEMU_HANGDUMP=<seconds>` does it automatically when nothing progresses, `WINEMU_HANGDUMP_FILE=<path>` sends it to a file.
- Diagnostics: `WINEMU_MEMSTATS=<dir>` (memory samples and heap profiles), `WINEMU_JITSTATS=<file>` (JIT counters), `WINEMU_JITCOUNT=1` (also count native memory accesses).
- Documentation of the JIT in `docs/jit.md`.

### Changed

- The JIT is the default engine on macOS arm64; other hosts keep the block engine. `WINEMU_ENGINE=block` turns the JIT off, and winemu falls back to the block engine by itself if the JIT cannot start.
- `SIGQUIT` (Ctrl-\\) no longer ends winemu; it writes a hang dump instead.
- RDFSBASE and RDGSBASE now raise an invalid-opcode exception (#UD), because CPUID does not advertise FSGSBASE.
- The `GOGC` environment variable is respected (default 200).
- Up to 128 recently closed regular files stay open on the host so that reopening them is cheap; deleting or replacing a file releases it.
- The clock fields that guest code reads directly from memory are refreshed on API calls at most every 50 microseconds, and always after an API call that reports the time.

### Performance

- The benchmark serves requests after about 22 s with the default engine, against 127.8 s with the v0.0.1 block engine (23.4 s before the latest round of changes).
- The C runtime functions that run as guest code save about 2.5 % of the host instructions of the benchmark.
- With a warm `WINEMU_JITCACHE=1` cache the benchmark served about 1 s earlier in the verification run.
- Block engine: more instructions run without falling back to the interpreter (multiply/divide, bit operations, CRC32, locked operations outside shared memory, SSE), and each thread caches more memory lookups.
- Aligned accesses to memory shared between processes run in native code under the JIT.
- File reads and writes go directly between the host file and guest memory.
- Looking up missing files is cheaper in case-insensitive directories on macOS.

### Fixed

- Memory of exited guest processes is released at once instead of staying in use while a handle or a job object still refers to them; image files are no longer kept in memory after loading.
- A guest server can bind its TCP port again while connections of an earlier run are in TIME_WAIT, as on Windows.
- Sockets and console input work with host file descriptors above 1023; before, such sockets counted as always ready and the network poller could crash.
- String and memory comparison and search functions (`strcmp`, `strncmp`, `memcmp`, `strstr`, the wide-character and `lstrcmp` variants and others) no longer fault by reading past the byte that decides the result.
- SSE opcodes with an invalid mandatory prefix, and memory-only or register-only instructions with the wrong kind of operand, raise an invalid-opcode exception instead of running wrongly.
- EMMS empties the x87 tags and has the correct length; CLWB no longer writes memory.
- `CVTDQ2PD xmm, m64` reads 8 bytes instead of 16.
- A jump to a non-canonical address raises a guest exception instead of crashing winemu.
- The block engine no longer executes extra instructions after a stop request at the end of a time slice.
- winemu builds for Intel Macs again.

### Known issues

- A child process can hang in rare cases: about 1 in 15 starts of the benchmark, seen on the old block engine and never reproduced, so the cause is unknown. A hang dump helps if it happens.
- Memory page protection is not enforced: `VirtualProtect` succeeds without changing the protection.
- The JIT exists only for macOS on arm64; Intel Macs and Linux use the block engine.
- RDFSBASE and RDGSBASE are not available (#UD, see Changed).
- `strncmp` on strings that are equal for more than 35 bytes is slower as guest code than as an emulator function.
- Linux builds were only compiled in this round, not run.
- The other limits of v0.0.1 still apply, except the Intel Mac build.

## v0.1.0 (2026-11-27)

First working version.

### Added

- Runs 64-bit Windows console programs on macOS and Linux from one Go binary, without Wine, Rosetta, a VM or cgo.
- CPU: x86-64 integer, x87 and SSE to SSE4.2 instructions, with a reference interpreter and a faster block engine as default (`WINEMU_ENGINE=block`, `interp`, or `check` to compare the two).
- Programs: PE32+ executables and DLLs, relocations, forwarded exports, delay loading, TLS, `LoadLibrary`/`GetProcAddress`.
- Exceptions: structured exception handling, vectored handlers, unwinding, setjmp/longjmp, C++ exceptions of GCC/Clang programs.
- C runtime: UCRT and msvcrt are built in, with the parts of `vcruntime140` and `msvcp140` that PostgreSQL's libraries use.
- Threads and synchronisation: events, mutexes, semaphores, timers, critical sections, condition variables, thread pools, registered waits, fibers.
- Several processes: all guest processes of a session run in one host process, with handle inheritance, `DuplicateHandle`, suspended start, access to another process's memory, shared memory and job objects.
- Pipes and I/O: anonymous and named pipes, overlapped I/O, I/O completion ports, memory-mapped files.
- Networking on real host sockets: Winsock (IPv4/IPv6, `select`, event model, overlapped calls, `AcceptEx`/`ConnectEx`, name lookup) and sockets shared between processes.
- Security and system APIs: accounts, SIDs, tokens and ACLs; service manager and SSPI answer as on a machine with no services or security packages.
- Built-in `cmd.exe /C` with quoting and redirection.
- Console: colours, VT sequences, cursor and raw input.
- Virtual Windows environment in `~/.winemu`, configurable with `-prefix`; the host file system is drive `Z:`, matched case-insensitively.
- Runs Go programs and PostgreSQL 17 for Windows (create, start, query and stop a database).

### Known issues

- Memory page protection is not enforced.
- No GUI programs, no 32-bit, ARM64 or .NET executables, no AVX.
- The registry stores nothing; batch files and an interactive `cmd.exe` are not supported.
- C++ exceptions of programs built with Visual C++ `/MD` are not handled.
- The commit does not contain `cmd/winemu` (excluded by `.gitignore`), so a fresh checkout does not build the program.
- The build for Intel Macs fails (a missing host constant).
