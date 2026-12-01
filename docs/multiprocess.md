# Multi-process model (WS-D)

All Windows guest processes of one session run inside **one host winemu
process**. Each guest process is one `*win.Emu` (own address space, handle
table, threads, CRT, console state) running on **its own goroutine**; the
processes share a `*win.Kernel` (`internal/win/kernel.go`).

## Kernel object model

```
Kernel (one per session, thread-safe)
  mu            kernel lock: object state of every waitable, namespace, process table
  procs         pid -> *Process (live processes)
  names         "event:<name>" / "mutex:<name>" / "sem:<name>" -> object
  nextID        shared PID/TID allocator (multiples of 4, like Windows)
  gen, wake     change generation + broadcast channel for cross-goroutine wake-ups
Process (kernel side of one Emu)
  pid, parent, exe, exit code, exited, kill request, *Emu (hook for WS-E1)
Emu (= the process, owned by its goroutine)
  Mem, handles (per-process table: value -> shared object), threads, scheduler,
  CRT, console, cvWaiters, addrWaiters, views, deadlock bookkeeping
```

Kernel objects are ordinary Go values (`*eventObj`, `*mutexObj`, `*semObj`,
`*timerObj`, `*processObj`, `*threadObj`, `*fileObj` + `*pipeBuf`, ...). A handle
table entry holds a pointer to the object, so two processes holding handles to
the same object (inheritance, named open, later `DuplicateHandle`) see the same
state. The `waitable` interface (`signaled(t)`, `acquire(t)`) is unchanged; it
is always called **with the kernel lock held**, and implementations must not
take it themselves. Anything that changes the state a waiter could be waiting
for calls `k.notify()` afterwards (after releasing the lock).

Named objects are refcounted by handle: the name disappears when the last
handle is closed. Process exit closes every handle of the process.

**Per-process state** stays on the `Emu`: memory, handle table, threads, TLS/FLS,
CRT, console, critical sections / SRW / condition variables / `WaitOnAddress`
(these live in process memory and are process-local on Windows too), file views.
**Cross-process state** is on the kernel. There are no mutable package globals
left in `internal/win` other than the API registry (written only by `init`).

## Scheduling and wake-ups

Threads of one process are still scheduled cooperatively on that process's
goroutine (deterministic within a process, unchanged code). Processes run in
parallel. When every thread of a process is waiting, the scheduler sleeps
until the earliest deadline, a kernel notification, or a short poll interval
(1 ms growing to 10 ms; the poll catches conditions on shared memory, which do
not notify). Lost wake-ups are avoided with the generation counter: the
scheduler reads `gen` before scanning its threads, registers as a sleeper, and
skips the sleep if `gen` moved; `notify` bumps `gen` and closes the broadcast
channel only when somebody sleeps (cheap when nobody does).

## Deadlock detection

A process is *blocked forever* when all its live threads wait without a deadline
(waits on waitable timers count as having the timer's due time as deadline;
reads of the console and of host pipes are waits on the host, see below). A
process with console control handlers, attached to the session's console, is
never "forever" blocked: a host signal can make it go on. Waits on host-completed work (sockets, name lookups) use
`e.blockHost(ready, timeout)`: the thread is marked `waitHost`, `idle` keeps
polling it with the 1->10 ms backoff and never counts the process as blocked
forever; host goroutines that complete work (DNS lookups) call `k.notify()`.
A process with an active `WSAEventSelect` is likewise never blocked forever,
so `pollNet` keeps running while it idles; it sets the event under the kernel
lock and notifies. The kernel counts blocked-forever processes. A deadlock is declared
only when **every** live process of the session is blocked forever and no
kernel notification happened for ~2 s; then only the **youngest** live process
exits with `STATUS_POSSIBLE_DEADLOCK` (0xC0000194). Its exit signals its process
object, so a parent waiting for it wakes up and the detector re-evaluates. A
parent in `WaitForSingleObject(child, INFINITE)` is therefore never reported
while the child runs.

## Console

`hostinput.go`: the state of one host input (terminal, pipe) is shared by all
processes of the session. A guest read is a request; a goroutine that exists
only while requests wait selects on the host file and reads what the first
request wants, never more. The terminal has its own line mode for line reads and
is raw while a process uses event functions; keys that were read and not
consumed begin the next line, and at the end of the session they are typed into
the terminal again (`TIOCSTI`).

`conctrl.go`: control events, process groups, and the mapping of host signals.
An event is queued to a process under the kernel lock; `schedule` starts a guest
thread for it.

## Hang dump

A diagnostic for a session that seems stuck (`internal/win/hangdump.go`).
A dump is written, and the run continues, when

- the host winemu process gets `SIGQUIT` (`kill -QUIT <pid>`, Ctrl-\) or, on
  macOS, `SIGINFO` (Ctrl-T). This replaces the Go runtime's own SIGQUIT
  behaviour (goroutine dump and exit); the goroutine stacks are part of the
  dump instead. A guest that switched the terminal to raw input may keep the
  keys from raising the signals; `kill` always works;
- `WINEMU_HANGDUMP=<seconds>` is set (fractions allowed) and no guest thread
  of any process made progress for that long. Progress is instructions
  executed or API calls made, sampled every quarter of the timeout (at most
  once a second); a process appearing or exiting counts too. One dump is
  written per stall; the detector re-arms when progress resumes. A guest
  that legitimately sits in one long wait (an idle server in an INFINITE
  wait, a prompt waiting for input) is "stalled" by this definition, so pick
  a timeout longer than its longest expected wait.

The dump goes to stderr, or is appended to the file `WINEMU_HANGDUMP_FILE`
names. It contains:

- per guest process: pid, parent pid, image path, thread counts, whether
  termination was requested and whether every thread waits without a timeout
  (the deadlock detector's "blocked forever");
- per thread: tid, state, RIP with module+offset (the API name when it is in
  an emulated DLL), RSP, instruction count, what it waits for, a stack scan
  and its last 8 API calls. States: `runnable (guest code)`, `runnable, at
  the call of <dll>!<api>`, `blocked in <dll>!<api>` (with the remaining
  timeout or `no timeout`, and `waits for host I/O` for sockets and name
  lookups), `sleeping in ...Sleep`, `suspended (count n)`, `parked` (a guest
  callback of an API call has returned), `exited (code)`. A dump is taken
  with the process stopped between two time slices, so no thread is shown
  mid-instruction: `runnable` threads are the ones executing guest code;
- wait objects: for `WaitForSingleObject`/`WaitForMultipleObjects` and
  relatives every handle with its object - kind, name, state and, for a
  mutex, the owning tid/pid and recursion count (`owner exited (abandoned)`
  where that is so); for `EnterCriticalSection` the section address with its
  owning tid and recursion count; for SRW locks, condition variables and
  `WaitOnAddress` the address (and lock state). Other blocking calls show the
  object of their first argument (file, pipe, socket, completion port, ...).
  A blocked call is re-executed when its wait ends, so its arguments are
  still in the thread's registers and stack: that is where they are read
  from, nothing is recorded when a wait starts;
- `waited objects`: every object some thread waits on, once, with its owner
  and all its waiters across processes - the place to look for a cycle;
- the stack scan lists stack slots (up to 16, from the first 512 qwords above
  RSP) whose value points into a loaded module, as module+offset. These are
  return-address candidates, not an unwound call stack: stale slots and
  pointers to module data show up too;
- `goroutines (host)`: the stacks of all goroutines of the host process
  (`runtime.Stack`), for hangs that are host-side (a host lock, a host call
  that does not return).

How it stays safe and cheap: a process's private state is read only while the
dumper holds that process's run lock, the same handshake a cross-process API
uses ("Hooks for WS-E1"), so the process is stopped at a scheduler boundary
(or idle) and nothing is read racily; kernel objects are read under the
kernel lock. Unlike a cross-process API the dumper gives up after 1 s per
process: a process whose goroutine never reaches a boundary (it is inside one
API call or host call that does not return) is reported as `busy`, and its
goroutine's stack in the host part shows where it is. If a host lock is never
released the guest part is abandoned after 15 s and the dump says
`INCOMPLETE`, still followed by the goroutines. A process that was not
started yet (being created, or `CREATE_SUSPENDED`) is listed without detail.
Nothing runs until a dump or a progress sample is taken; the only standing
cost is the ring of last API calls, two plain stores into the `Thread` per
API call (`Emu.hyper`). A progress sample (only with `WINEMU_HANGDUMP`) stops
each process for the time it takes to add up its threads' counters.

## Shared memory and atomics

`mem.Section` is shareable backing store (lazily materialised 64 KiB chunks,
`atomic.Pointer` per chunk). `Memory.MapSection` maps a section range into an
address space; several `Memory` instances (processes) can map the same section,
at the same or different addresses. Shared chunks are **not** entered into the
private chunk table, so every access to them falls to the slow path, where
`mem` uses host atomics (`sync/atomic`, sequentially consistent on amd64 and
arm64): aligned scalars use 32/64-bit atomic loads/stores, sub-word stores use a
CAS loop on the containing word, bulk copies go word by word. The private fast
path is untouched (same instructions as before), so processes without shared
memory pay nothing. Under the `jit` engine, naturally aligned 1/2/4/8-byte
plain accesses to shared chunks also run in native code with `LDAR*`/`STLR*`
(the instructions Go's `sync/atomic` loads and stores compile to on arm64;
docs/jit.md "Shared memory"); everything else still goes through Go.

`LOCK`-prefixed instructions: `CPU.Run` picks, per slice, the normal step
loop (no shared mapping: unchanged hot path) or `stepShared`, in which a
`LOCK`-prefixed instruction or `XCHG` with memory runs in *locked mode*: the CPU
snapshots registers and flags, `mem` records the first shared read
(address, size, value) and turns the matching write into a CAS. If the CAS fails
the instruction is rolled back (registers, flags, RIP) and re-executed - a
classic LL/SC-style retry that gives exact x86 RMW atomicity for every lockable
instruction (ALU ops, INC/DEC/NOT/NEG, BTS/BTR/BTC, XADD, CMPXCHG, CMPXCHG8B)
without per-instruction code. `XCHG reg, mem` is implicitly locked the same way.
Fences are no-ops: all shared accesses are already SC atomics. Limits: an
access that straddles an 8-byte boundary, and `CMPXCHG16B`, cannot be one host
atomic; they serialise on a host-wide bus lock (`mem.busLock`), which is atomic
against other locked operations but not against a concurrent plain store to
the same bytes. Code fetched from a shared chunk is read without atomics. Because the loop
is chosen per slice, code that maps the first section (WS-E1) should end the
current slice (`e.yield()`) so locked instructions after it are atomic.

## Process creation, handles, stdio

`CreateProcess` of a PE image creates a child `Emu` on the same kernel, copies
the handles to inherit **with identical values** into the child table before
anything else is allocated (handle allocation skips occupied values), points
the child's std handle slots at the objects given in `STARTUPINFO`
(`STARTF_USESTDHANDLES`) or at the parent's std objects, loads the image on the
parent's goroutine (so "file not found"/"bad format" fail synchronously) and
starts the child goroutine. Without `bInheritHandles` nothing but stdio is
shared. Anonymous pipes (`CreatePipe`, `_popen`) are kernel pipes
(`pipeBuf` with its own lock + kernel notify). `ReadFile`, `NtReadFile` and
CRT `_read` on an empty pipe block only the calling thread (`blockOnEmptyPipe`:
the call is re-executed when data or EOF arrives); CRT stream reads
(`fgets`/`fread`/`getc`/`scanf`) still block the whole process (`hostWait`),
because those calls cannot be re-executed safely. `WriteFile` and `NtWriteFile` put all
their data into the pipe and keep only the calling thread waiting until no more
of it than the size of the pipe is unread (`pipeWrite`; not with `PIPE_NOWAIT`,
nor the thread that ends the process). CRT writes (`_write`, `fwrite`, `printf`,
`fflush`, ...) do the same after the call, which returns through a builtin that
waits (`writeWait`), as they cannot be re-executed; what winemu flushes of its own
accord (before input, at exit) does not wait. `system`/`_popen` run
`%COMSPEC% /c <command>` through the builtin `cmd.exe` (`cmd.go`), in-process
too; `system`/`_pclose` block only the calling thread (the child is kept in
`Thread.xop` across the re-execution).

Exit: `ExitProcess`/return from `main`/`TerminateProcess` (asynchronous request
checked by the target's scheduler between slices and in host waits) flush the
CRT, close all handles (so pipe readers see EOF), mark threads exited, record
the exit code and signal the process object. `GetExitCodeProcess`,
`WaitForSingleObject(process)`, `GetProcessId`, `OpenProcess(pid)` work across
processes. The root process has the host pid as its pid; others get kernel ids.
The host winemu exits when the **root** process exits, with its exit code;
every other guest process still running is terminated then (asked to exit,
given up to 2 s to close its handles).

Nothing launches a guest `.exe` as a separate host process any more; non-PE
targets keep failing with `ERROR_BAD_EXE_FORMAT` as before.

## Hooks for WS-E1

`e.processOf(h)` resolves a process handle to its `*Process`; `Process.Emu()`
gives the target's `Emu`/`Mem`. A process can be prepared without being
started (`newChildProcess`, then `(*Emu).startProcess`), which is the support
point for `CREATE_SUSPENDED` (today the flag is ignored and the child starts). Touching another process's **private** memory or thread
state from a different goroutine is only safe while the target is not running
(not yet started, or suspended at a scheduler boundary) - E1 must add that
synchronisation; shared sections are safe at any time. `Handles` is locked,
so inserting into another process's table (DuplicateHandle) is safe. New
cross-process object kinds (e.g. tokens, sockets) just go into handle tables
as pointers; embed `kname` for named/refcounted objects, keep their state
under `Kernel.mu` and call `notify` when a waiter could become ready.
