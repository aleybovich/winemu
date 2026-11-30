# Changelog

## v0.2.0 (unreleased)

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
