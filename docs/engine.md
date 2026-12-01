# Execution engine (Perf-P2): predecoded basic blocks

`cpu.CPU.Run(n)` executes guest code with one of these engines, chosen by
`WINEMU_ENGINE` (read once at start-up into `cpu.DefaultEngine`; `cmd/winemu`
decides it, `selectEngine` in `cmd/winemu/main.go`):

| value | engine |
|---|---|
| unset / empty | `jit` where the native translator can run (`jit.Available`: darwin/arm64), `block` elsewhere; when `jit.Enable` fails, `block` after a one-line error |
| `block` | predecoded block engine (on every host) |
| `interp` | the original interpreter (`step` / `stepShared`), kept as the reference |
| `check` | block engine with every block re-executed by the reference and compared |
| `jit` | block engine with each block first offered to the registered `cpu.BlockExecutor` (`internal/cpu/blockexec.go`; `cmd/winemu` registers the native translator, `internal/jit`): it runs a prefix natively, the block engine the rest (`jitBlock` in `block.go`); without an executor identical to `block` |
| `checkjit` | `check` with the registered `BlockExecutor` as a third participant (`internal/cpu/check_jit.go`): each block is first run by the executor on a snapshot and compared with the reference (state, exact store set, fault, retired count, exit protocol), the part it did not run is checked as under `check`; without an executor identical to `check` |

Any other value runs `block` after a one-line warning. Guest child processes
run inside the same host process and share the engine. Without `cmd/winemu`
(unit tests of `internal/cpu`) an unset `WINEMU_ENGINE` still means `block`.

The interpreter is unchanged and remains the reference implementation and the
fallback for every instruction the block engine does not specialise.

## Blocks and IR

A *block* is decoded once, starting at a guest RIP, and ends after a control
transfer (jcc, jmp, call, ret, indirect jmp/call, hypercall `0F 04`), after an
instruction the engine does not specialise (*fallback op*), before an
instruction that starts on another 4 KiB page, or after 64 instructions.
Each instruction becomes one `op` (`internal/cpu/block.go`):

```
op { fn handler; ip, next uint64; disp, imm uint64; base, idx, scale, seg;
     r, rm (register numbers, byte registers pre-resolved to index+high flag);
     sz (operand size), sub (ALU op / condition code / shift op), name }
```

Handlers are specialised by form and operand size (`mov r64,[ea]`,
`alu32 r,r`, `jcc rel`, ...). The effective-address recipe is precomputed:
`ea = disp + R[base] + R[idx]<<scale + segbase(seg)`; RIP-relative operands are
folded into an absolute `disp` at decode time (using exactly the immediate
length the reference passes to `decodeModRM`); FS/GS bases are read at
execution time because blocks are shared by all threads of a process.
Anything else (x87, SSE, string ops, `0x67`, LOCK/XCHG-mem in shared mode,
rare opcodes, odd prefix orders) is a fallback op: `RIP = ip; step()` (or
`stepShared()` when the slice runs in shared mode), which ends the block.

Blocks are cached per address space (`mem.Memory.Code`, so all threads of a
process share them; each process has its own) in a map plus a direct-mapped
lookup table. Code in shared-section chunks is never cached: it runs through
the fallback, one instruction at a time.

## Exactness rules

- Every handler performs the reference's side effects in the reference's order
  (same flag helpers: `add`, `sub`, `logic`, `shift`, `cond`, ...), so faults
  leave the same register/flag/memory state. `IP0` is set before each op, so a
  fault reports the instruction's address and `runSlice` resets `RIP` to it as
  before. RIP is stored only when the block is left (branches write their
  target; other exits write `next`).
- `Run(n)` executes exactly `n` instructions unless `Stop` is set: the block
  loop is cut at the remaining budget. `ICount` is updated exactly as before
  (at the end of the slice, or `+done` when `Stop` ends it; nothing on a panic).
  `Stop` can only be set inside API code, i.e. by a hypercall, which is always
  the last op of a block; it is checked after hypercall and fallback ops.
- Shared mode is chosen per slice as before (`Mem.HasShared()`). LOCK-prefixed
  read-modify-write forms with a memory destination (ALU, NOT/NEG, INC/DEC,
  BTS/BTR/BTC, CMPXCHG, XADD) and `XCHG r,m` are *locked ops*
  (`block_ops_int.go`): blocks are shared by all slices, so the handler
  decides at execution time. Outside shared mode LOCK has no effect on the
  reference (`step` ignores it) and the op runs as the plain one; in shared
  mode it is exactly a fallback op (`stepShared`/`execLocked`, host atomics
  unchanged) and ends the block. Locked ops are not `ext`: their effects are
  on the CPU and memory only, so the checker runs them on both engines.
  Other LOCK-prefixed instructions remain fallback ops.
- Nested `Run` (API callbacks into the guest from a hypercall) keeps all
  per-run state in locals.

## SSE floating point and MXCSR

The reference executes the SSE floating-point instructions in integer arithmetic
(`internal/cpu/fpx.go`): ADD/SUB/MUL/DIV/SQRT/MIN/MAX and CMP PS/PD/SS/SD, HADD, HSUB,
ADDSUB, DPPS/DPPD, COMIS/UCOMIS, every conversion between the floating-point formats
and to and from integers, ROUNDPS/PD/SS/SD. MXCSR is honoured completely:

- rounding control (all four modes), DAZ and FTZ;
- the six sticky status flags with x86's rules: IE for an SNaN, an invalid operation and
  (MIN, MAX, COMIS, the ordering predicates of CMP) any NaN; DE for a denormal operand
  unless a NaN or an invalid operation or a division by zero decides the result, never
  for the conversions to integer and ROUND; tininess detected after rounding; UE only
  together with PE when masked; FTZ gives a zero with UE and PE; overflow gives OE and
  PE and the infinity or the largest finite number the rounding mode asks for;
- x86's NaN results (first NaN operand quieted, the QNaN indefinite for invalid
  operations) and integer indefinites;
- an unmasked exception: the flags are set, nothing is written and the instruction
  raises `*cpu.Exception` with STATUS_FLOAT_INVALID_OPERATION, _DIVIDE_BY_ZERO,
  _DENORMAL_OPERAND, _OVERFLOW, _UNDERFLOW or _INEXACT_RESULT (parameters 0 and
  MXCSR), which goes the way of every other guest exception. A fault before the
  computation (IE, DE, ZE) leaves the flags of the computation unset. DPPS and DPPD
  determine the exceptions of the multiplications, the first and the second additions
  one after the other (SDM), so a fault in one leaves the later ones' flags unset;
- DAZ also for MIN and MAX: a denormal they forward is a zero;
- LDMXCSR, FXRSTOR and XRSTOR with a reserved bit (outside MXCSR_MASK, 0xFFFF) raise #GP
  (an access violation at address -1); a context (NtContinue, SetThreadContext) is loaded
  without them. A flag loaded with its mask clear faults only when an instruction raises
  the exception anew.

Evidence: internal/cpu/fpx_native_test.go compares every form in the 16 combinations of
rounding control, DAZ and FTZ with hashes recorded from native x86-64 code
(tools/cpudiff/native/fprunner.c under Rosetta 2). Not covered by it (Rosetta keeps every
exception masked): unmasked exceptions, which follow the SDM's text.

The flags are exact from the first instruction of a thread and are what STMXCSR,
FXSAVE/XSAVE, CONTEXT records and the CRT (`_statusfp`, `_clearfp`, `_controlfp`,
`fetestexcept`, ...; internal/win/crt_math.go) show. RSQRTPS/RCPPS raise nothing (their
rule); DAZ applies and a tiny RCP result is a zero.

The block handlers of block_ops_sse2.go use the host's arithmetic only where it, with
PE, is the reference's whole effect: default control bits and an operation that raises
no other flag (no denormal operand, no NaN or infinite result, no tiny product or
quotient; `CPU.FPExact`, `plain64`, `fastResult64`). While PE is clear they find out
whether the result is inexact from the residual of the operation (two-sum, `math.FMA`,
the conversion back) and set PE. Otherwise the handler is a fallback op at execution time
(`opFallback`, like the locked ops; not `ext`, so the checker compares it). The JIT has
its own rules (docs/jit.md, "Floating point and MXCSR").

Limits: the CRT's math functions are Go's (`math`): round to nearest, no flags;
x87 is separate (double precision, its own control word).

## MMX

`internal/cpu/mmx.go` executes every instruction of MMX, SSE, SSE2 and SSSE3 on MMX
registers, in all engines (they are fallback ops). MMn is the significand of physical
x87 register n: where bit n of `FPU.MM` is set, the bits of `FPU.Regs[n]` are the whole
significand (sign and exponent are ones), so MMX values go exactly through FXSAVE,
XSAVE, FNSAVE, FSTP/FLD m80, CONTEXT records and context switches. Every MMX instruction
sets TOP to 0 and the tags to valid, EMMS empties them. The values were compared with
Rosetta 2 (`tools/cpudiff/native/mmxrunner.c`, testdata/mmx.txt); Rosetta does not alias
the MMX and the x87 registers, so TOP, tags and exponents follow the manual.

Limits: an x87 operation that reads an MMX value sees it as a double (an infinity or a
NaN with the upper bits), also FXCH and FLD st(i); an MMX instruction sees of an x87
value the significand of the double it is kept as (FILD of 64 bits has lost the low
bits). No x87 exception is ever pending, so MMX instructions raise no #MF.

## Self-modifying code and invalidation

`mem` keeps a second chunk table for **stores** (`w1`), identical to the read
table except that chunks containing decoded code are absent. The store fast
path (`W8`..`W64`) is therefore unchanged in cost; a store into a code chunk
falls to the slow path, which checks a per-chunk 16-bit mask of watched 4 KiB
pages (a paged chunk, "Commit state per page", is in neither table: its store
word is 0 while it holds a watched page). Every write path (`writeSlow`, `Write`, `Fill`, `Zero`, unmap/decommit
via `dropChunks`) calls `noteWrite(a, n)`; when it hits a watched page, the
page is unwatched, `Memory.OnCodeWrite(page)` drops every block on that page
and `Memory.CodeWritten` is set. This covers guest stores, Go-side API writes
(`WriteProcessMemory` into another process writes through the target's
`Memory`), `VirtualFree`, unmap, decommit and heap free. Shared-section chunks
are not cached, so stores from another process into them need no tracking.
`FlushInstructionCache` needs no extra work.

Rule inside a block: after every op that stores to memory the handler checks
`CodeWritten`; if set, the block is left after that instruction and the next
instruction is fetched from a freshly decoded block. This is stricter than x86
(which only guarantees SMC after a serialising jump for cross-modification)
and identical to the reference interpreter, which re-fetches every instruction.

## Memory access cache

Each CPU fronts its `Memory` with a `mem.Cache`: two tables (loads, stores)
of 64 slots indexed by the low bits of the chunk number, two entries (ways)
per slot. One entry per slot is not enough: an image at `0x140000000` and low
allocations (chunks `0x14000+i` and `i`), and heap chunks 4 MiB·k apart, share
slots and evicted each other on every alternating access (PostgreSQL `initdb`
under jit: 23.6 M memory slow-path exits with one entry per slot, 1.0 M with
two). Way 0 is the only one the inlined hit paths look at (`load`, `store`,
`Hit*`/`Put*`; the first probe of native code), way 1 is looked at after a
miss in way 0 (`loadSlow`/`storeSlow`; native code out of line). A fill puts
the new chunk into way 0 and moves the former way 0 to way 1, so a slot keeps
the two chunks filled last; hits move nothing (native code never writes the
tables). An entry's tag is the complement of the chunk number (0: empty).
`cacheIndex`/`cacheTag` are the one definition of slot and tag; the JIT
derives its lookup from the same constants. A hit does not look at the
`Memory` generation; the CPU revalidates the cache (`Cache.Sync`) wherever
chunks can have left the chunk tables: at `Run` entry, after every hypercall
and fallback op, after a block is decoded (`WatchCode` removes chunks from the
store table) and after the cache's own slow paths. This relies on the
invariant that chunk tables change only in API code on the process's own
goroutine, while decoding, or from another process holding the run lock
(`internal/win/xproc.go`), which is released only between slices and inside
API calls. New Go code that runs during `Run` and can unmap, decommit or
watch memory must call `Sync` afterwards.

## Commit state per page

A `VirtualAlloc` reservation tracks which 4 KiB pages are committed
(`Region.commit`, internal/mem/commit.go), and an access to an uncommitted page
is an access violation in every engine and every Go path, with the exact
address and the read/write kind, also when the page lies in a 64 KiB chunk
whose other pages are in use. Memory is materialised per chunk and the fast
lookups (`l1`, `w1`, `Cache.r`/`w`, the JIT's inline lookup) test the chunk
only, so a materialised chunk is in one of two states:

- **full**: every page committed. In `l1` (and `w1`), as every chunk of a
  region without commit state (images, emulator heaps, views) and all of a
  thread stack but its lowest 64 KiB ("Thread stacks"). Nothing changed for
  these: the same lookups, the same instructions.
- **paged**: some page not committed. In neither table but in `Memory.paged`,
  as a `pchunk`: the chunk and two live 16-bit words, the pages a load (`r`)
  and a store (`w`) may access directly. `r` is the committed pages; `w` is
  `r`, or 0 while stores must take the slow path (a watched code page in the
  chunk, check mode), so `w` is a subset of `r`. Page protection (not
  implemented) would clear bits of the same words.

`SetCommitted` moves a chunk between the states. full → paged removes it from
`l1`/`w1` and evicts it from every thread's `Cache`, and with it from the
native tables, at the `Cache`'s next `Sync` (another process holds the run
lock). Only that chunk goes: a generation is a sequence number plus a count of
evictions, the `Memory` remembers the last eight evicted chunks
(`Memory.evict`), and a `Cache` that is behind by no more than those drops
them, with the page record it may still hold of an earlier paged period of
the chunk (`Cache.reset`); one that is further behind, and every other removal
from the tables (unmap, a chunk without a committed page, code watch), gets a
new sequence number, which discards everything as before. A Go guest's
scavenger returning single pages therefore no longer empties the tables.
A change of the pages of a paged chunk only changes its words: whoever holds
the `pchunk` reads them at its next access, so there is no generation change
and nothing to flush. paged → full enters the chunk into `l1`/`w1`; the last
committed page gone drops the chunk (its words become 0). A decommit zeroes the
pages, and nothing can be stored into an uncommitted page, so a committed page
starts as zeros.

Who checks the page:

- `chunkFor` (the page of the address) and `span` (the piece of an access that
  is accessible: to the end of the chunk, or of the run of committed pages)
  for the `Memory` slow and bulk paths: `readSlow`, `writeSlow`, `Read`,
  `Write`, `Fill`, `Move`, `CStrBytes`, `ReadFunc`, `WriteFunc`; `CanAccess`,
  `AccessibleLen` and `Valid` agree with them. A scalar store, and a `Write` of
  at most 16 bytes (one instruction's operand), across a page or chunk end
  stores nothing when its second part faults; longer `Write`s, `Fill` and
  `Move` store the bytes before the faulting page. An instruction that stores
  an image in several pieces (`FXSAVE`/`XSAVE`, `FNSAVE`, `FNSTENV`) checks
  the whole image first (`Memory.ProbeWrite`): it stores all of it or nothing
  and faults at the first inaccessible byte, so `FNSAVE` does not reset the
  FPU before a fault. (The architecture lets `FXSAVE` leave a partial image;
  all-or-nothing is one of the permitted outcomes and the simplest rule.)
- `mem.Cache` has a table for paged chunks (`Cache.p`, same slots and ways,
  entry = tag and `pchunk`), probed by the slow halves of its accessors after
  the load/store table missed and filled by them; a hit needs the bits of the
  first and last page of the access. The inlined hits (`load`, `store`, `Hit*`,
  `Put*`) never see a paged chunk.
- Instruction fetch: `Memory.CodeRun` returns the accessible bytes around an
  address (a chunk, or the run of committed pages of a paged one); the
  interpreter's fetch cache (`CPU.code`) and the block decoder read only those,
  so an instruction that starts or continues in an uncommitted page faults at
  the first such byte. A decommit reports the pages to `OnCodeWrite` like a
  store (decoded blocks and translations of them are dropped), and the fetch
  caches are invalidated (`CPU.InvalidateCode`) by the memory itself: after
  every decommit and unmap it calls `Memory.OnRelease`, which a process sets
  to a function that does this for all its threads (`Emu.invalidateCode`), so
  no caller can forget it (heap destruction, fiber and view unmaps, stack
  guard changes, another process's `VirtualFreeEx`).
- `REP MOVS`/`STOS` move the elements before the first inaccessible byte in
  bulk and then run the per-element loop, which faults at the exact element
  with RSI, RDI and RCX as on x86; a handler that commits the page and
  continues resumes there.
- The Go CRT string helpers (internal/win/crt_fast.go) read blocks that stay
  inside the page of their first byte.
- Native code: docs/jit.md "Paged chunks".

Tests: internal/mem/paged_test.go (each path, the state changes, a differential
run of random commits, decommits and accesses through three `Cache`s against
a page map), internal/cpu/paged_test.go (random programs with commit and
decommit hypercalls under interp, block, check, jit and checkjit against a page
model, with a handler that commits and resumes; fetch at page ends; changes by
another thread between slices; native hits), internal/win/vmem_paged_test.go.

Cost (host instructions retired, `/usr/bin/time -l`, engine jit, median of three
alternating runs against the tree before paged chunks): `t_bench` 1407 M →
1413 M (+0.4 %, no paged chunk); `gohello` 971 M → 963 M (nearly all of it
translation: 11 M guest instructions and 3950 translated blocks; the paged
probe is one copy per executor that the lookups call, docs/jit.md "Paged
chunks", and the code is 6.18 MB against 6.27 MB; with one probe per block it
was 1032 M and 7.3 MB). A Go program that does nothing but allocate, collect
and return memory to the OS (70 % of its chunks paged at exit, 7 M accesses
into them) was measured with the per-block probe only: 25.7 G → 26.2 G
(+2.3 %, with a run-to-run spread of ±5 %; slow-path exits went down, 898 K →
535 K, because paged chunks have a table of their own); a prototype that left
paged chunks to the slow path alone (no native probe) needed about 16 % more
on that program.

Mapped views have no commit state: `VirtualFree(MEM_DECOMMIT)` of one fails
with `ERROR_INVALID_PARAMETER` as on Windows (it used to zero the pages), and a
view of a `SEC_RESERVE` section is accessible as a whole (`VirtualAlloc(MEM_COMMIT)`
inside it succeeds and changes nothing): page state for shared chunks would
have to live in the section, for every process that maps it.

## Thread stacks

A guest stack (main thread, `CreateThread`, `_beginthreadex`, fibers;
internal/win/stack.go) is one reservation, committed as a whole when it is made
except for its lowest part:

    DeallocationStack (TEB+0x1478)   the allocation base
      +0        one page that is never committed
      +0x1000   the guard area: the stack guarantee plus a page, at least two
                pages; not committed while the guard is armed
    StackLimit (TEB+0x10)            the lowest committed page
      ...                            committed, read/write
    StackBase (TEB+0x08)             the end of the reservation

- **Why committed whole.** Windows commits a stack on touch behind a
  `PAGE_GUARD` page. Here page protection is not enforced, and growth on touch
  would make most of every stack paged chunks (no anchors, a probe call per
  access). Committing at once keeps every chunk of a stack but the lowest in
  the fully committed state, costs no host memory (chunks are materialised on
  first use) and gives the guest the same usable addresses. `StackLimit` is
  constant, which is what `__chkstk` needs: it compares with it and probes only
  below, i.e. into the guard area. `VirtualQuery` reports the lowest part as
  `MEM_RESERVE` and the rest as one `MEM_COMMIT` run up to `StackBase`
  (Windows shows the guard pages as committed `PAGE_GUARD`); the Go runtime,
  which takes its system stack bounds from `AllocationBase` + 16 KiB, stays
  above the guard area.
- **Overflow.** The guard area faults like every uncommitted page. In
  `checkDispatch` (seh.go) `stackOverflow` turns an access violation there, on
  the thread's own current stack, into `STATUS_STACK_OVERFLOW` (0xC00000FD)
  and commits the area: the guard is disarmed, `StackLimit` becomes
  `DeallocationStack + 0x1000`, and vectored and frame-based handlers run on
  the area (8 KiB by default; `SetThreadStackGuarantee` enlarges it, per
  thread, also for the fibers it creates later). The same happens when the
  records and the first handler of *another* exception would not fit above
  the guard area: that exception becomes the stack overflow, as on Windows,
  where raising it touches the guard page.
- **Re-arming.** `_resetstkoflw` decommits the area again when the stack
  pointer is at least a page above it (else it returns 0). Without it the next
  overflow reaches the page that is never committed with no room to dispatch
  anything, and the process ends with 0xC00000FD, as does an overflow nobody
  handles.
- **Sizes.** The main thread gets the image's `SizeOfStackReserve` (1 MiB to
  64 MiB); a thread or fiber created with size 0 gets the same, one created
  with `STACK_SIZE_PARAM_IS_A_RESERVATION` (or `CreateFiberEx`'s reserve) that
  size rounded up to 64 KiB, and a commit size larger than the default the
  next MiB that holds it. Commit sizes are otherwise ignored.
  A stack of a single 64 KiB chunk is a paged chunk throughout (slower
  accesses, see docs/jit.md "Paged chunks").
- Frame walks of a dispatch or an unwind are bounded by `maxFrames` (4 M, more
  than a 64 MiB stack holds) instead of 4096/8192 frames, so a recursion that
  overflowed a large stack is unwound to its handler.
- Not modelled: `PAGE_GUARD` as a protection (`VirtualProtect`), growth of
  `StackLimit` on touch, `STATUS_GUARD_PAGE_VIOLATION`.

Tests: tests/stack_test.go (`TestEngineStackGuard` with
testdata/src/c/engine_stack.c: endless recursion on the main thread, a thread
and a fiber, small and probing frames, without a handler, with a vectored and
a `__try`/`__except` handler, twice with `_resetstkoflw` and once without,
`RaiseException` with the stack nearly full, and the TEB / `VirtualQuery` /
`GetCurrentThreadStackLimits` / `SetThreadStackGuarantee` values), under
every engine.

## Differential checker (`WINEMU_ENGINE=check`)

Before a block runs, the checker snapshots the architectural state (GPRs, RIP,
RFLAGS, XMM, MXCSR, x87, FS/GS base) and turns on the `mem` write journal
(old bytes of every store; in check mode all stores take the slow path). It
runs the block engine, restores state and memory, runs the reference for the
same number of instructions, and compares registers, flags, the set of
written bytes and their values, and the fault (type, code, address). On a
divergence it replays instruction by instruction to find the first diverging
instruction and panics with its address, bytes, decoded op and the
differences. Hypercall and fallback ops are executed once (they are the
reference). Instructions that touched shared memory are not compared (another
process may change it in between). Fuzz tests (`internal/cpu/block_fuzz_test.go`)
generate random instruction sequences over the specialised forms and compare
both engines on random state (`-blockfuzz.mult=N` scales the iteration counts,
`-blockfuzz.seed=S` offsets the seeds; cases that may contain RDTSC/RDTSCP/
RDRAND/RDSEED are skipped because the reference returns host-time values).

## JIT readiness (Perf-P3)

An `op` is a fully decoded, size-specialised instruction with explicit operand
descriptors, so a JIT translates a block op by op: register operands map to
loads/stores of `CPU.R[i]` (or host registers allocated per block), the EA
recipe to an add/shift sequence, memory accesses to an inline chunk-table
lookup with a slow-path exit, flags to host NZCV/flag words, branch ops to
block exits carrying the target RIP. Fallback and hypercall ops are exits to
Go. Each op carries `ip`, giving the PC map needed for precise faults. The
store-path invalidation (`OnCodeWrite`) is shared: a JIT registers its code
per page the same way.
