# Changelog

## v0.3.1

### Fixed

- A DLL whose `DllMain` returns FALSE (or a DLL it needs) stays not loaded: it gets its detach call, what the load brought in is unloaded, and the next `LoadLibrary` starts again instead of succeeding.
- `LoadLibraryEx` with `DONT_RESOLVE_DLL_REFERENCES`, `LOAD_LIBRARY_AS_DATAFILE` or `LOAD_LIBRARY_AS_IMAGE_RESOURCE` no longer loads or needs the DLL's imports; data files are mappings of their own, not modules.
- `FreeLibrary`, `FreeLibraryAndExitThread`, `FreeLibraryWhenCallbackReturns` and `LdrUnloadDll` count references and unload DLLs (detach calls, TLS, memory); `GetModuleHandleEx` takes references, `GET_MODULE_HANDLE_EX_FLAG_PIN` pins. DLLs are detached in the reverse order of their initialisation, at process exit too.
- The DLL an export is forwarded to is initialised when `GetProcAddress` loads it. A thread that loads or unloads a DLL, starts or ends waits while another one is doing so.
- `ExitProcess`, `_exit`, a program that returns without the C runtime, an unhandled Ctrl+C and the like detach the DLLs (`DLL_PROCESS_DETACH` with `lpReserved`), as `exit` did; meanwhile the other threads stand still.
- An exception that leaves a `DllMain` makes the load fail with its code (`ERROR_NOACCESS` for an access violation) and is ignored in the other calls, instead of ending the process.
- `lpReserved` of `DLL_PROCESS_ATTACH` is not NULL for the DLLs loaded with the program. `DLL_THREAD_ATTACH` comes in the order of initialisation, `DLL_THREAD_DETACH` in the reverse; threads winemu uses for overlapped operations and idle timers are not announced.
- `LOAD_LIBRARY_AS_DATAFILE` maps the file as it is (resources are found there too), and like `LOAD_LIBRARY_AS_IMAGE_RESOURCE` accepts 32-bit, ARM and .NET images.
- SSE floating-point arithmetic honours MXCSR: the rounding control, denormals-are-zero and flush-to-zero apply to every arithmetic instruction and conversion (they were always rounded to nearest), in every engine.
- The MXCSR status flags (invalid, denormal, divide by zero, overflow, underflow, inexact) are set with x86's rules from the first instruction of a thread and are visible to `STMXCSR`, `FXSAVE`, thread and exception contexts and the CRT. `_controlfp`, `_control87`, `_controlfp_s`, `_clearfp`, `_statusfp`, `_fpreset` and the `fe*` functions work on them (they were stubs).
- A floating-point exception the guest unmasks is raised as `STATUS_FLOAT_DIVIDE_BY_ZERO`, `STATUS_FLOAT_INVALID_OPERATION`, `STATUS_FLOAT_OVERFLOW`, `STATUS_FLOAT_UNDERFLOW`, `STATUS_FLOAT_INEXACT_RESULT` or `STATUS_FLOAT_DENORMAL_OPERAND` at the instruction, which has no effect.
- `LDMXCSR`, `FXRSTOR` and `XRSTOR` with reserved MXCSR bits raise an access violation as the processor's #GP does; contexts are loaded without them. `feraiseexcept` and `feupdateenv` deliver unmasked exceptions, and `_controlfp` reports no precision control bits (x64 has none).
- `DPPS` adds its products pairwise as the processor does; a tiny `RCPPS`/`RCPSS` result is a zero.
- Resources: `FindResource(Ex)`, `LoadResource`, `LockResource`, `SizeofResource`, `LoadString`, `FormatMessage` with `FORMAT_MESSAGE_FROM_HMODULE` (message tables), `GetFileVersionInfo(Ex)`, `GetFileVersionInfoSize(Ex)` and `VerQueryValue` work, for modules and data files, with the language order and the errors of Windows; they were stubs. Resource names are compared as Windows does it (argument in upper case, stored name as it is).
- The process ends with the exit code of the thread that ends last, and detaches its DLLs then. The TLS callbacks of the program get `DLL_PROCESS_DETACH`. `TerminateThread` of the own thread makes no detach calls.
- At process exit `GetExitCodeThread` has the exit code of the other threads, their mutexes are abandoned, and a detach call that needs a critical section, SRW lock or one-time initialisation one of them has ends the process (with its exit code), as on Windows.
- A failed `LoadLibrary` in an import cycle no longer leaves a DLL loaded with `DONT_RESOLVE_DLL_REFERENCES` marked as resolved.
- A vectored handler, unhandled-exception filter or stack pointer at an address without memory ends the process (`STATUS_STACK_OVERFLOW` or the exception's code) instead of raising exceptions forever.
- `IsBadReadPtr`, `IsBadWritePtr` and `IsBadCodePtr` check the whole range; `IsBadStringPtr` and `IsBadHugeReadPtr`/`WritePtr` are new.
- MMX: all instructions on MMX registers (MMX, SSE, SSE2, SSSE3) are executed; CPUID advertised MMX but they raised an illegal-instruction exception. `LOCK` before an SSE or MMX instruction is an illegal instruction.
- Thread and exception contexts hold the x87 and MMX registers (`FltSave`), and setting or continuing one restores them. `FNSAVE`/`FRSTOR`/`FNSTENV`/`FLDENV` keep the tag word, `FRSTOR` the status word, 80-bit forms the payload of NaNs.
- The scheduler asks every thread once per round; some were asked twice and others not, which also gave wrong time slices.
- A program whose entry point returns without calling `exit` ends only its first thread; the process goes on while there are others, as on Windows.
- `LoadLibraryEx` of an empty file as a data file fails with `ERROR_FILE_INVALID`, `FreeLibrary` of a bad data-file handle with `ERROR_BAD_EXE_FORMAT`.
- `WriteFile` to an anonymous pipe waits until the rest of its data fits into the pipe (`CreatePipe`'s size, 4096 by default), can be cancelled, and fails with `ERROR_BROKEN_PIPE` when the reader goes away.
- Toolhelp lists only the thread that ends the process while it ends.
- Vectored continue handlers (`AddVectoredContinueHandler`) are called after an exception handler continued the execution; they were never called. They are also called for an exception nothing handles on a stack that is not the thread's: Go programs report such an exception with a trace and end with code 2, as on Windows.
- Thread stacks have a guard: the lowest pages of the stack of the main thread, of created threads and of fibers are not committed, so endless recursion no longer writes into the memory below. It raises `STATUS_STACK_OVERFLOW`, which vectored and `__try`/`__except` handlers can catch with the guarantee of `SetThreadStackGuarantee` (at least 8 KiB) to run on; `_resetstkoflw` (new) arms the guard again, a second overflow without it or an unhandled one ends the process with 0xC00000FD, and an exception raised with the stack nearly full becomes the stack overflow. TEB `StackLimit`/`DeallocationStack`, `VirtualQuery` and `GetCurrentThreadStackLimits` agree. `CreateThread`/`_beginthreadex` honour `STACK_SIZE_PARAM_IS_A_RESERVATION`, `CreateFiberEx` its reserve size, and size 0 means the image's `SizeOfStackReserve` (it was 1 MiB). Stacks are committed whole (docs/engine.md "Thread stacks").
- An exception handler more than 4096 frames up the stack (8192 for the unwind) was not found; the limit is now far above what a stack holds.
- `FXSAVE`, `XSAVE`, `FNSAVE` and `FNSTENV` whose image ends in an inaccessible page store nothing and fault at that page (they stored the part before it, and `FXSAVE` did not fault when only the unused end of its 512 bytes was inaccessible).
- `VirtualFree(MEM_DECOMMIT)` of a mapped view fails with `ERROR_INVALID_PARAMETER` instead of zeroing the view.
- Every decommit and unmap invalidates the instruction fetch caches of the process's threads (`HeapDestroy` and `DeleteFiber` did not).
- Reserved but uncommitted memory faults per 4 KiB page: an access to an uncommitted page next to a committed, used page of the same 64 KiB (after `VirtualAlloc(MEM_COMMIT)` of part of a reservation, or `VirtualFree(MEM_DECOMMIT)`) was performed without an access violation, and bytes written there showed up when the page was committed. It now faults with the exact address and read/write kind in every engine (loads, stores, instruction fetch, string instructions, accesses across a page end, API copies), a handler that commits the page and continues works, a decommit takes effect at once for every thread and for another process's `VirtualFreeEx`, and committed pages start as zeros. Page protection (`VirtualProtect`) is still not enforced.
- JIT: the probe for partly committed chunks is one copy per executor that the lookups call, not code in every block: a short Go program's translation cost is back below what it was before that probe (host instructions 1032 M → 963 M, 971 M before the probe; code 7.3 → 6.2 MB). A decommit inside a fully committed 64 KiB chunk evicts that chunk from the threads' lookup caches instead of emptying them.
- An exception takes about 1.5 KB of the stack it is raised on; the 8 KB it took were more than a goroutine's stack has, so Go programs that recover from a nil dereference had other memory overwritten.
- `GetThreadContext`, `SetThreadContext` and `NtContinue` fill and change only what `ContextFlags` names; `NtGetContextThread` and `NtSetContextThread` are new. A waiting thread that is sent elsewhere is out of its wait.
- A thread-pool, timer or wait callback that calls `system`, `_pclose`, `TransactNamedPipe` or `CallNamedPipe` no longer stops winemu.
- `InitOnceExecuteOnce` no longer hangs when the thread it waited for failed; a callback and the code after `InitOnceBeginInitialize` no longer see the wait of the call before as theirs.
- C runtime writes (`_write`, `fwrite`, `printf`, ...) to a full anonymous pipe wait, as `WriteFile` does; a write of the thread that ends the process does not.
- Broken resources, version information and images with headers or sections outside them make the API fail; some raised an access violation or made `VerQueryValueA` write behind its buffer.

## v0.3.0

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
