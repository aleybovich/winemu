# JIT code cache, block chaining and register pinning (J2d3, J3a)

Native code (internal/jit) is cached **per address space** (one guest process) and
**chained**: an exit stub whose target RIP is a constant is patched to branch straight
into the translation of the block there, so loops and straight-line block sequences
run without returning to Go.

The JIT is winemu's default engine where it can run (`jit.Available`: darwin/arm64):
with `WINEMU_ENGINE` unset or empty `cmd/winemu` calls `jit.Enable()` and runs engine
`jit`; `WINEMU_ENGINE=block` turns it off, `checkjit` checks it against the reference.
Elsewhere the default stays `block` (docs/engine.md).

## Data structures

- `cpu.ExecSpace` (internal/cpu/blockexec.go): the executor's state for one address
  space, kept in the block cache (`Memory.Code`, slot list `blockCache.xs`, one entry per
  executor). cpu calls `BlockDead(b)` from `invalidatePage` for every block it kills and
  `Release()` from `cpu.ReleaseCode(m)`. internal/cpu does not import internal/jit.
- `jit.space` (internal/jit/space.go), the ExecSpace of `jit.Executor`:
  - `ar`: its own arena (`DefaultArenaSize` = 96 MiB per process, created at the first
    translation; see "Arena exhaustion");
  - `cache`: `*cpu.Block` → translation;
  - `regions`: the live translations by arena offset (`regions[offset >> 14]` = the
    translations whose slot starts in that 16 KiB region, a short sorted slice of
    16-byte `slotRef`s). `exitAt(Aux)` finds the exit of a host address: the translation
    with the last slot at or below it (its region, or the end of the nearest non-empty
    region below), then a binary search of the translation's `exits` by offset. `ExecBlock`
    searches the entered translation first (an unchained exit needs no region search),
    and `exitAt` keeps the exits found lately in `recent` (256 entries, direct-mapped by
    address, emptied whenever a translation is dropped, on flush and on release). Every
    exit has an address of its own: each stub (Aux of a stub exit = the stub address),
    each memory slow-path exit (Aux = the address of its own code, `ADR`), and the budget
    exit (Aux = the block's chained entry);
  - per translation `exits`: one packed, pointer-free 12-byte `exitRec` per exit (offset
    in the slot, op, retired count, native and `cpu` reason, side/indirect flags, op kind,
    index of its link record), sorted by offset; `links`: one 32-byte `stubLink` per
    linkable stub (owner, `linked` target translation, guest target RIP, offset); `in`:
    the `stubLink`s linked to it (reverse index);
  - `pending`: the last linkable stub exit taken; `epoch`: bumped by a flush;
  - `ind`: the indirect lookup table (see "Indirect lookup"), `indUsed` its filled
    slots, `indPending`/`indRIP` the last ret/indirect exit to Go.
- The per-block handle (`Block.SetExecHandle`, still an `atomic.Value` holding only
  `*translation`) names executor, space and epoch; a handle of another space or epoch is
  ignored.

## Translator scratch state (C1)

Translating a block allocates only what outlives it: the `translation` and its
exits (one exact-size slice, and one of link records when it has linkable stubs). Everything else — the `a64.Asm` (buffer, labels,
fixups; `Asm.Reset`), the plan's ops, the per-op/per-stub slices, the emitter and
its list of shared-variant tails — lives in a `translator` (translate.go) that is
reused. Ownership: one translator per space (`space.tr`, created with the arena,
dropped by `Release`), used only by the goroutine that may modify the space
(quiescence invariant below), one translation at a time; an Executor shared by
several goroutines therefore shares no scratch state. Nothing retained aliases
it: the code is copied into the arena, the exits into their own slice.
`jit.Probe` translates outside any space for `TestJITTranslateIdentical` (emitted
bytes equal the hash recorded before the change, in any order, and those of a
fresh translator) and `BenchmarkJITTranslate` (internal/cpu/jit_alloc_test.go).

## Quiescence invariant

One goroutine runs all guest threads of a process; other goroutines touch its memory
(and so reach `OnCodeWrite` → `invalidatePage` → `BlockDead`) only under the process's
run lock, i.e. while it is at a slice boundary or blocked in an API call
(docs/multiprocess.md). Native code never calls Go. Hence whenever a space is modified
(translate, link, unlink, free, flush, release) no native code of its arena is executing
and nothing can be inside, or about to branch into, code being freed: no cross-thread
protocol is needed. `space.inNative` is set around `Call`; every mutating path calls
`assertQuiet`, which panics if it is set (except `Release`: after a fault in native code
the process ends with the flag set, and the arena is then left mapped).

## Exits

`Call` may return from another block than the one entered. The exit record found by
`exitAt(Aux)` gives the exiting translation (hence its `*cpu.Block`), op, retired count and
kind; the native `Reason`, `Op` and `Retired` fields must match it (bookkeeping guard).
The whole call retired `budget before − budget after` (J0b rule), so
`BlockExit.Chained = total − Retired`, `BlockExit.Block` = the exiting block. The guard
also requires `total ≥ Retired`, and `total > Retired` or another exiting block only when
the space has links or filled indirect-lookup entries and the engine is `jit`. `jitBlock` then continues from the exiting
block: `ExitLeft` → from `RIP`; a stop-before exit runs `ops[Op:]` of the exiting block on
the block engine, or the reference steps when the rest of that block exceeds the remaining
slice. runBlocks keeps the exiting block as the predecessor for its successor cache.

## Linking

A stub is linkable when its RIP is a constant of the stub: a taken jcc (`Disp`), the
fall-through block end (`last.Next`), and a block ending in `jmp`/`call` (`Disp`). Ret,
indirect jmp/call, untranslated/ext/bail stops are never linked. Policy: **link the first
time the exit is taken**: after such a stub exit (engine `jit` only) its link record becomes
`pending`; the next `ExecBlock` on the block whose IP equals its target (the run loop
fetched or decoded it, with its Sync) links the stub to that block's chained entry. The
target is always a translation of the same arena starting at op 0. Under `checkjit`
nothing is ever linked (the checker also rejects chained exits).

## Indirect lookup (J6a)

Ret, ret n, jmp r/m and call r/m end their block with a run-time target. Such a block
probes a per-space table before its final stub and, on a hit, branches into the target's
translation without returning to Go (internal/jit/indirect.go).

- **Table**: 4096 direct-mapped entries `{tag = guest RIP, entry = chained entry}` (16
  bytes, 64 KiB per space: the hot targets of a process fit and the table stays in L2).
  Slot = `(rip ^ rip>>12) & 4095`: code addresses differ mostly in their low bits; folding
  in the page bits keeps function starts at the same page offset apart. The table is a Go
  heap array owned by the space (the Go heap does not move objects; the space keeps it
  referenced and never reallocates it). Native code reaches it through
  `cpu.JITExit.IndTable`, which `ExecBlock` sets before every `Call` (all CPUs of a process
  share the space, so the value is the same for each). Every 64-bit value is a possible
  target, so an empty slot `i` holds the tag `i^1`, whose own slot is `i^1 ≠ i`: no target
  that probes slot `i` can match it.
- **Probe** (after every guest-visible effect of the op: RSP, the pushed return address,
  `RIP` = target in X0; so a miss, or a hit whose target fails its budget check, leaves the
  state of the reference after the block):

        LDR   X16, [X19, #IndTable]
        EOR   X17, X0, X0, LSR #12
        UBFIZ X17, X17, #4, #12      ; slot * 16
        ADD   X16, X16, X17
        LDP   X17, X16, [X16]        ; tag, entry
        EOR   X17, X17, X0
        CBNZ  X17, miss              ; full 64-bit tag compare
        BR    X16                    ; the target's chained entry (budget check)
    miss: (the final stub: ExitLeft to Go as before)

  X16/X17 only (Call contract); NZCV untouched. No refund: the final exit of such a block
  retires the whole block (translate emits the probe only then). The flags are in memory
  at the end of every block (a block's last record is never deferred, "Dead record stores"); the pinned guest registers stay live in their host registers through a hit
  into the target's chained entry, and a miss falls into the final stub, which writes them
  back (see "Register pinning").
- **Fill**: an exit through such a final stub (`exitRec.ind`) under engine `jit` records
  `CPU.RIP`; the next `ExecBlock` whose block starts there (translations always start at op
  0) writes `{IP, chain}` into its slot, replacing whatever was there. Never under
  `checkjit`, where the table stays empty and every probe misses.
- **Invariant**: a filled slot names a live translation of the current epoch whose block
  starts at its tag. `drop` (`BlockDead`) clears the slot of the dying translation before its
  arena slot is freed, so a freed and reallocated slot is never reachable through the table;
  `flush` (arena full, generation change by `SetCountMem`/`SetBroken`) empties the table;
  `Release` drops it. All writes happen in Go under the quiescence invariant.
- **Sync / self-modifying code**: a hit enters only blocks translated earlier (their
  `WatchCode` + `Sync` happened at their decode) and native code runs no Go code, so the
  memory tables cannot change inside a chain (as for links). A write to a page with a
  target's code goes through Go (watched chunk: a native store misses; Go stores call
  `OnCodeWrite` → `invalidatePage` → `BlockDead` → entry cleared) before any later return
  can probe it; the next return to it misses and runs the new code.
- **Counters** (appended to `WINEMU_JITSTATS`): `IndExits` (ret/indirect exits that still
  reached Go), `IndFills`, `IndClears`. Hits stay native and are not counted.

## Shared memory (J4b)

Shared-section chunks are never in the private load/store tables (every Go
access to them goes through `sharedRead`/`sharedWrite`, host atomics). Native
code reaches them through a third table of the per-CPU `mem.Cache` (plan-jit.md
rule 11).

- **Table**: `Cache.s`, 64 direct-mapped entries `{tag = ^chunk number,
  host chunk}`, same index (`mem.CacheIndex`) and entry layout as the private
  tables, but one entry per slot where they have two (docs/engine.md "Memory
  access cache"; the private lookup probes the second entry out of line,
  `emitWay`, before it gives up)
  (`mem.CacheLayout.Shared`, `cpu.CPULayout.SharedTable`). One table serves
  loads and stores: code in a shared chunk is never decoded, so no shared page
  is ever watched (cpu `decodeBlock`, `decoder.u8`).
- **Used by native code only.** The Go accessors and `Hit*`/`Put*` never read
  it (test `TestCacheSharedTable` poisons an entry).
- **Fill** (`Cache.fillShared`, internal/mem/cache.go): the Cache's scalar slow
  paths, after the Go access and its `Sync`, enter the chunk of the accessed
  address when it is shared — only while `SetSharedFill(true)` is in effect and
  the write journal is off. `runBlocks` calls `SetSharedFill(engine == jit)`
  at every Run, so under `check`/`checkjit` the table is empty (disabling empties
  it) and every shared access goes through Go, as the checker requires. The
  section's chunk pointer is set once (`atomic.Pointer` CAS from nil in
  `sharedChunk`, never replaced), and an entry is made only for a materialised
  chunk.
- **Invalidation**: the generation mechanism of the private tables.
  `MapSection` and `unmapShared` (every unmap of a shared view) give the Memory
  a new generation; `Sync` (Run entry, after hypercalls, fallbacks, decode)
  then discards all three tables, so a chunk of an unmapped or replaced view
  is never accessed again.
- **Native path** (`sharedVariant`, `sharedProbe` in translate.go): the memory
  forms of `emitMem` (loads, stores, `movzx`/`movsx`/`movsxd`, ALU/TEST with a
  memory operand, non-LOCK read-modify-write ALU/INC/DEC) are emitted twice.
  The first private lookup's tag miss branches to an out-of-line copy of the
  op (Tail) that re-runs its effect-free prefix, then

        UBFX X9, X6, #16, #6 ; ADD X9, X19, X9, LSL #4   ; slot = mem.CacheIndex (cacheProbe)
        LDR  X11, [X9, #shared+tag] ; EON X11, X11, X6, LSR #16
        CBNZ X11, slow                 ; not in the shared table: Go
        TST  X6, #n-1 ; B.NE slow      ; (n > 1) unaligned: Go (aligned never straddles)
        LDR  X8, [X9, #shared+chunk] ; AND X10, X6, #0xffff ; ADD X8, X8, X10
        ... the op, its accesses as LDARB/LDARH/LDAR W/LDAR X, STLRB/STLRH/STLR W/STLR X [X8]
        B    after the private copy

  A read-modify-write is one `LDAR` and one `STLR` (the store lookup of the
  private copy is not repeated: same chunk), as the Go path is `sharedRead`
  then `sharedWrite` outside `execLocked`. Push/pop, call/ret and `jmp/call [m]`
  have no shared variant (the stack is not shared in practice; they exit).
  LOCK forms and `xchg m` are not translated (execLocked unchanged).
- **Ordering**: Go's `atomic.LoadUint32/64` and `StoreUint32/64` compile to
  `LDARW`/`LDAR` and `STLRW`/`STLR` on arm64 (cmd/compile ARM64.rules
  `AtomicLoad32/64`, `AtomicStore32/64`; internal/runtime/atomic/atomic_arm64.s
  `Load`, `Store`). Byte and halfword stores in Go are CAS loops on the
  containing word (CASAL): a native `STLRB`/`STLRH` is a single-copy-atomic
  release store of exactly those bytes, so neighbours cannot be lost either way
  and x86 byte stores touch no neighbours; sub-word loads in Go are `LDARW` of
  the word then a shift, natively `LDARB`/`LDARH` (single-copy atomic, acquire).
  LDAR/STLR are RCsc, so shared accesses stay sequentially consistent among
  themselves and with Go's atomics (fences stay no-ops).
- **Counters**: `SharedFills` (Go fills, `mem.SharedFills`, all CPUs) and, with
  the counting switch, `FastShared` (native accesses through the table),
  appended to the `WINEMU_JITSTATS` line.

## Integer forms of J2e5

- `MovRI` (mov r8/r16, imm), `IncDecR` (inc/dec r8/r16), `CmovM` (cmov r16/32/64, m: a
  load-only memory op with a shared variant; the load happens whatever the condition).
- **CF of a SHIFT record** (`shiftCarry`): `carry` now computes it from the record's op,
  a, count and size at run time (SHL: bit `8sz-n` of a; SHR/SAR: bit `n-1` of a /
  signExt(a)), so INC/DEC/ADC/SBB after a shift, or at the block entry on a pending shift
  record, no longer stop. The bail-out stub of an entry reader remains for a record kind
  that does not exist.
- **setcc / cmov r,r / cmov r,m of B, AE** on a record without a native condition (unknown
  at translation time, ADD, INC, DEC, SHIFT): CF from `carry` (`condOf`). The other
  conditions of such records stay untranslated (no run-time dispatch on the record kind).
- `MulDivR` (`mulDiv`): MUL/IMUL of every size with eager flags (kind `LazyNone`; CF = OF =
  high half significant, AF = 0, ZF/SF/PF of the low half, as `setFlags`). DIV/IDIV change
  no flag; a zero divisor, a quotient that does not fit, and any 64-bit division whose
  dividend does not fit in RAX (DIV: RDX != 0; IDIV: RDX != sign of RAX) branch to the
  op's bail-out stub (`mayBail`: `ExitUntranslated` at the op, RIP = the op, nothing
  changed), and the Go handler divides or raises #DE.
- Not translated then: `Bt*`, `BitScan*`, rotates (see "Integer forms of J2e6"),
  `XchgRM`, `Lock*`, `MulDivM`, `SetccM`.

## Integer forms of J2e6

- **Materialisation** (`materialise`, internal/jit/int2.go): `cpu.flags()` as an inline
  sequence — the six arithmetic flags of the pending record replace those of `Flags`, the
  record kind becomes `LazyNone`. A kind known at translation time emits only that kind's
  computation; an unknown one (block entry, after a shift by CL) dispatches on the kind
  read at run time (`LazyNone`: nothing; a kind that does not exist: only the kind is
  cleared, as `flags()`). The record size is read at run time: operands are shifted to the
  top of a 64-bit register (`k = 64 - 8sz`), so ADDS/SUBS give CF/OF/SF/ZF of ADD, SUB,
  INC, DEC (INC/DEC then take CF from the record's `cf`), AF is bit 4 of `a^b^r`, PF the
  parity fold of the low byte; LOGIC has CF = OF = AF = 0; SHIFT recomputes `cpu.shift`
  (SHL: CF = bit `8sz-n` of a, OF = sign ^ CF; SHR: CF = bit `n-1`, OF = sign of a; SAR:
  CF = bit `n-1` of the sign-extended a, OF = 0). It uses X0..X4 and X12 only. After a
  materialising op the translator's state is `flagsNone` (`materialises`, `nextFlags`).
- **Conditions**: `Jcc`, `SetccR`, `CmovR` (16 bits too), `CmovM` of every condition on
  every record: a condition without a native form on the record (`condNative`; B / AE of
  setcc/cmov still through `carry`) materialises, then reads `Flags` as `cpu.cond`
  (`condOf`). `lcond` gives the same truth value; the Go engine may leave the record
  pending where native code materialised it (equivalent states, as for `carry`).
  `CmovM` materialises after its load, so its slow-path exit leaves the record pending.
- `BtRR`/`BtRI` (bt/bts/btr/btc r16/32/64; `bt`): materialise, CF = the bit (offset
  modulo the width), bts/btr/btc write by `setR`. `BitScanR` (`bitScan`): bsf/bsr
  (zero source: ZF set, destination untouched — a 32-bit one not zero-extended; else ZF
  cleared), tzcnt/lzcnt (CF = source zero, ZF = result zero), popcnt (ZF = source zero,
  the other five flags 0, no materialisation needed).
- Rotates (`rotate`): rol/ror/rcl/rcr of a register by an immediate or CL, every size
  (AH..BH too): materialise whatever the count (as `shiftL`), masked count 0 = nothing
  more; otherwise CF and OF as `cpu.shift` computes them, also when the count is a
  multiple of the width (rol/ror) or of width+1 (rcl/rcr, `UDIV`/`MSUB` for CL).
- `Imul2M` (imul r16/32/64, m): a load-only memory op with a shared variant, then `imul`.
- Not translated: `Bt*M`, `BitScanM`, `Lock*`, `XchgRM`, `MulDivM`, `SetccM`, `ShiftM`,
  `Crc32*`, 8/16-bit `AluRM`.

## Invalidation

`invalidatePage` marks a block dead and, for every space, `BlockDead(b)` drops its
translation: every stub linked to it is patched back (`Arena.Unlink`), its own outgoing
links leave their targets' reverse lists, it leaves `regions` (so none of its exits is found any more), `pending` is cleared if it
was one of them, its slot is freed (`Arena.Free`), and the dead block's handle is replaced by
the executor's `gone` marker so that whoever still holds the block does not keep the
dropped translation, its exit records and links reachable (as `forget` does for a flush;
`TestJITDropForgetsHandle`). Unmap and decommit reach the same
path (`dropChunks`/`Zero` → `noteWrite` → `OnCodeWrite`). `ExecBlock` declines dead blocks.
Self-modifying code is unchanged: a native store into a chunk with watched code misses
(the chunk is never in the store table), exits to Go, the Go handler stores, `OnCodeWrite`
invalidates (and unlinks) before any native re-entry, and `stored()` leaves the block.

## Sync rule with chains

`Cache.Sync` points are Run entry, block decode, and every Go code that can change the
chunk tables (hypercalls, fallback ops). A chain runs no Go code, so the tables cannot
change inside it; it enters only blocks that were decoded and translated earlier, whose
`WatchCode` + `Sync` happened at their decode. A new block decoded on a chunk while older
blocks stay linked syncs at its decode, so the next native store of the chain into that
chunk misses (test `TestJITChainStaleStoreTable`).

## Register pinning (J3a)

Guest RAX..R9 live in host registers while native code runs; R10..R15 stay in the
CPU struct (`cpu.CPU.R`) and are loaded/stored per op as before. Lazy-flag records
(except those a block overwrites itself: "Dead record stores"), RIP, Flags and XMM
state stay in memory.

- **Host map** (`pinnedHost`, translate.go): RAX X20, RCX X21, RDX X22, RBX X23,
  RSP X24, RBP X25, RSI X26, RDI X27, R8 X14, R9 X15. These are the registers the
  Call contract lets generated code clobber that nothing else uses: X0–X11 are the
  body temporaries, X12/X13 `rC`/`rV` (setcc/cmov, narrow writes, eager flags), X16
  `ScratchReg` (head, exits), X17 the indirect probe, X19 `StateReg`; X18, X28–X30,
  SP are preserved. So 10 host registers for 16 guest registers.
- **Choice of the memory-resident six** by static counts of guest-register operand
  references in translated code (every `load`/`store`/RSP update emitted, summed over all
  translations; xz extraction of the 101 MB postgres archive, and one initdb run, all
  processes):

  | reg | xz | initdb | | reg | xz | initdb |
  |-----|----|--------|-|-----|----|--------|
  | RAX | 24,938 | 654,770 | | R8  | 6,482 | 153,532 |
  | RCX | 31,403 | 453,905 | | R9  | 5,728 | 85,236 |
  | RDX | 25,630 | 288,829 | | R10 | 3,885 | 40,341 |
  | RBX | 13,500 | 285,452 | | R11 | 3,209 | 26,733 |
  | RSP | 36,466 | 819,218 | | R12 | 1,662 | 65,607 |
  | RBP | 4,545 | 152,916 | | R13 | 803 | 59,817 |
  | RSI | 13,492 | 171,326 | | R14 | 2,410 | 101,403 |
  | RDI | 9,913 | 203,997 | | R15 | 355 | 79,186 |

  R10, R11, R12, R13, R15 are among the six least referenced in both; the sixth is R14
  (xz) or R9 (initdb): by share of each run's total R14 averages 2.1 %, R9 2.8 %, so R14
  stays in memory. The pinned set RAX..R9 is contiguous, so the load and the write-back
  are five `LDP`/`STP` pairs (20 bytes each).
- **Invariant**: whenever native code is at an op boundary, a pinned register's value is
  in its host register (its CPU-struct copy may be stale); whenever Go runs (after any
  return from `Call`), the CPU struct holds every register. `jit.ExitLayout.Pins` (a
  `PinSet`) carries the pins into the block layer, so every emitter of an exit writes
  back without the translator's help:

  | way out / in | where |
  |--------------|-------|
  | Call entry (`Entry`) | `EmitHead`: `MOV X19, X0`, 5 × `LDP`, then the chained entry |
  | chained entry (`Chain`: linked stubs, table hits) | registers already live, no load |
  | budget exit of any head | `emitBudgetExit` → `emitExitReg`: `ADR X16, chain`, `STR X16, Aux`, fields, `B tail` |
  | every stub: final (fall-through, jmp/call, ret/indirect miss, ext, untranslated), side exit, INC/DEC/ADC/SBB bail | `emitStub`, unlinked path: `NOP` (patch site), `ADR X16, self`, `STR X16, Aux`, fields, `B tail` (40 bytes); linked: `B target.Chain` at the patch site, before anything else |
  | memory slow path | translate's Tail: RIP, refund, `ADR X16`, `emitExitReg`: `STR X16, Aux`, fields, `B tail` |
  | shared tail (T1), once per block after the budget exit | `emitSharedTail`: 5 × `STP`, `RET` (24 bytes) |

  **Shared write-back tail (T1).** Inside an assembled block no exit carries the
  write-back: each stores its own exit fields and branches (`B`, never `BL`: R30 still
  points into `Call`) to the block's one tail, `asmScratch.wb`, emitted by `assemble`
  between the budget exit and the block's out-of-line code. The fields are thus stored
  before the write-back; pins overlap no exit field (`ExitLayout.Validate`) and nothing
  runs in between, so Go sees the same state. An exit to Go costs one more direct
  branch; linked and table-hit paths are unchanged. The standalone emitters
  (`EmitExitImm`/`EmitExitReg`/`EmitStub`/`EmitBudgetExit`, and a layout without pins)
  keep the inline form: write-back, fields, `RET`.

  The refund of a stub stays before its patch site (both paths); the write-back follows
  the `ADR`, so the two-word stub signature (`NOP`/`B` + `ADR X16, self`) that
  `Link`/`Unlink`/`StubTarget` check is unchanged, and so is the head signature at the
  chained entry (`LDR X16, [X19, #Budget]`; `SUB`), which `Link` requires of a target
  (the Call entry, now `MOV` + loads, is still rejected). A stub in a block is `StubSize` = 40 bytes; a standalone `EmitStub` is `StubSizeOf(l)` = 40 + 20.
- **Emitters** reach guest registers only through `load` (a pinned register: `MOV Xd, Xh`,
  or `MOV Wd, Wh` for a zero-extending 32-bit read), `store` and `storeRaw` (RSP updates,
  without the `BrokenResult` bug): `MOV Xh, Xs` of the complete 64-bit value. Narrow
  writes build that value first as before (`setNarrow`: 32-bit zero-extended, 16-bit by
  `BFI` into the old value; `setR`: 8-bit low or AH..BH by `BFI`), so the widths are those
  of the memory version.
- **Stop-before exits**: every register write of a memory op (pop's RSP and destination,
  push/call's RSP, ret's RSP, AluRM's destination, loads) follows its last lookup, as the
  memory version's stores did, so a slow-path exit writes back the pre-op values.
- **Go side**: unchanged. `ExecBlock`, the checker (`checkBlockJIT`: one block per Call
  through `Entry`) and the exit decoding see the CPU struct exactly as before. A native
  fault leaves it stale; that is fatal for the guest process already.
- **Code size**: every translation grows by 20 bytes (entry load) plus 24 for the shared
  tail (before T1: 20 per exit record — stubs, slow-path exits, budget exit; the
  translator-test corpus shrank from 1273 to 1174 bytes per block); loads/stores of
  pinned registers become moves of the same size. `WINEMU_JITSTATS` reports `codeBytes pinBytes` (fields 25 and 26, before the flush counters).

## Dead record stores (J3b)

A flag-setting op stores its lazy-flag record (`emitter.storeRecord`: kind, size, the
kind's fields — 5 to 8 instructions, 3 to 6 stores). Most records are overwritten by a
later op of the same block before anything reads them. `translator.deadRecords`
(internal/jit/deadrec.go) finds them per block and `emitter.record` keeps them off the
hot path; the exits on the way store them, so **whenever Go runs the CPU holds the
record the handlers would have left** (every field the kind lists; unlisted fields
are never read, `cpu.JITLayout`).

- **Span** of a producer `i`: the ops after it up to and including the first op `j`
  that overwrites the flags unconditionally without reading them (`flagWrite`: the ALU,
  TEST, NEG and immediate-shift forms through `record`, IMUL/MUL through `eagerFlags`),
  when every op between is `flagNone` (register moves, LEA, extensions, NOT, loads,
  stores, push/pop: no flags, no exit but a memory slow path). Anything else
  (`flagBarrier`: every reader of the record — jcc, setcc, cmov, INC/DEC, ADC/SBB,
  bt, bit scans, rotates —, shifts by CL or by 0, DIV, SSE, transfers, an untranslated
  rest) ends the search and the record is stored inline as before; so is the last
  record of a block (chained transfers, the indirect probe and the final exit find it
  in memory), and everything under a `Broken` executor.
- **Ways out inside a span** and what stores the record (`flushRec`, out of line):

  | way out | code |
  |---------|------|
  | slow-path exit of a memory op `k`, `i < k <= j` (a stop before `k`) | `translator.tail`: `flushRec` of `i`'s record (`recPend[k]`) at the exit's label, before RIP/refund/exit fields |
  | taken exit of `i` itself, a fused cmp/test+jcc | the jcc's out-of-line code: `flushRec`, then RIP and `B stub` — before the stub, so also before a linked stub's branch |
  | budget exit | at the head only: no span is open |
  | bail-out stubs, other side exits, final stub, indirect probe | never inside a span (their ops are barriers, or follow the block's last op) |

- **Modes** (`recMode`): `recElide` — no exit in the span, nothing is emitted;
  `recSide` — only the producer's own taken jcc: nothing inline, the side code stores
  from `rA`/`rB`/`rR`, which `cond` leaves untouched for the fused 32/64-bit forms;
  `recHold` — memory slow paths in the span: one `MOV` per field into the hold
  registers X7 (a), X17 (b, or cf), X5 (r), which no other body code uses (X17: the
  indirect probe, after the last op; X5: `rBug`, Broken executors only), and the exits
  store from them. A memory producer's shared variant defers the same way (both copies
  call `record` after their last lookup).
- **Measured** (static counts of emitted inline instructions weighted by block
  executions, xz / initdb): record stores were 19 % of the inline host instructions;
  10.7–14.4 % were dead in this sense (4.3 % with no exit in the span).
- **Tests**: internal/cpu/jit_deadrec_test.go (`TestJITDeadRecordExits`: each way out,
  the flag state field by field against the handlers; `TestJITDeadRecordChain`;
  `TestJITDeadRecordRandom`).

## Floating point and MXCSR (FP1)

The reference executes every SSE floating-point instruction exactly under MXCSR
(internal/cpu/fpx.go, docs/engine.md). Native code (internal/jit/sse2.go: scalar
ADD/SUB/MUL/DIV, COMIS/UCOMIS, CVTSI2SS/SD, CVTTSS2SI/CVTTSD2SI) must give the same
result **and the same MXCSR**; FPCR is still never written.

- **Control bits** (rounding control, DAZ, FTZ, exception masks). The host computes in
  round to nearest without flushing, which is x86's default. A thread whose control bits
  are not the default (`cpu.CPU.FPExact`) must not run native floating-point code. The
  bits change only in LDMXCSR, FXRSTOR, XRSTOR and API code, all exits to Go, never
  inside native code, so `ExecBlock` checks at the call (`space.setFP`): the space is
  flushed and from then on plans end before these kinds (`fpMode`; `noFP`, bit 1 of the
  settings byte of the template key, so such translations are templates of their own);
  the Go handler then runs the instruction on the reference. The setting is per space,
  i.e. per guest process: a default-mode thread of that process stays correct (its
  handlers decide per thread) and loses only native floating point. After 2^16 calls
  without a thread in the exact mode the space is flushed back. An unmasked exception
  is a non-default control bit, so it is always raised by the reference.
- **IE, ZE, OE, PE** are the host's. `CallFP` (rt_darwin_arm64.s) clears FPSR before the
  generated code is entered and reads it when it returns, before any Go code runs
  (Go's own arithmetic pollutes FPSR; a signal restores it on return); `ExecBlock` ORs
  IOC, DZC, OFC and IXC into MXCSR (`mxcsrOf`). For the operations that complete
  natively ARM raises each exactly when x86 raises the corresponding flag. Cost: two
  system-register instructions per call, nothing per operation; PE need not be set.
- **DE, UE and NaNs** have no usable host counterpart (IDC needs FPCR.FZ; UFC is
  tininess *before* rounding, x86 detects it after). Such an operation leaves through
  the op's bail-out stub **before** the host's floating-point instruction, decided on the
  operands' bits: a denormal, infinite or NaN operand, a zero divisor, a MUL or DIV
  whose exponents allow a tiny result (`ex + ey < bias + 2`, `ex + bias < ey + 2`; a
  zero operand is exempt), a CVTT source whose exponent reaches the destination width.
  A bail-out after the host instruction is not allowed: FPSR would then hold a flag of
  an instruction that was not retired, and the state at the exit would not be the
  reference's (checkjit compares MXCSR and found exactly this in the first version).
- **Cost in the default state** (host instructions per operation): five per operand
  (the bits, the exponent field less one against its range, one branch), three more for
  MUL and DIV; the test of a zero operand and everything a bail-out needs (RIP) are out
  of line (`fpTail`). The former test of the result (FCMP, RIP stored, a branch) is gone;
  CVTSI2 pays nothing. Measured against the state without MXCSR support, host
  instructions retired: a loop of scalar double arithmetic (two divisions, a
  multiplication, two additions, a conversion and a compare per iteration) +22 % (wall
  time within noise); `t_bench.exe` (sieve, 120×120 matrix product, string hashing)
  +2 %; integer programs within noise. Candidates if it matters: native packed forms with
  the same guards; skipping the test of an operand the block has tested already.
- **Tests**: internal/cpu/fpx_test.go (`TestFPExactOracle`: every scalar form × 16
  MXCSR modes × all engines against a math/big oracle; `TestFPNativeDefault`: native in
  the default mode, flags from FPSR; `TestFPModeSwitchLoop`, `TestFPThreads`: mode
  changes in a hot loop, across chained blocks, slices and threads of one space;
  `TestFPModeTemplates`: templates of both modes, the way back to native code;
  `TestFPUnmasked`, `TestFPDPStages`, `TestFPLoadControl`), internal/cpu/jit_sse2_test.go (`TestJITSse2Bail`: the bail-out
  rules); the differential tests compare MXCSR (`outcome`).

## Probe reuse (MA1)

The inline lookup of a memory access is 8–9 host instructions with two dependent
loads before the access itself. A block that accesses memory several times through one
unmodified base register (`[rsp+d]` locals, push/pop/call/ret, `[reg+d]` fields) runs it
once (internal/jit/reuse.go).

- **Anchor**: the first such access runs the full lookup (way 1, shared variant and slow
  path as before) and then keeps the host address of its guest address A in X16
  (`ScratchReg`: used by the head before the body, by exits and stubs, which leave, and by
  the indirect probe after the last op; free inside a body):

        ADD  X16, X8, X10           ; host address of A
        ADD  X11, X10, #hi-1        ; (hi > n) last byte of the range the block needs
        TBNZ X11, #16, fix          ; beyond the chunk
        SUB  X11, X10, #-lo         ; (lo < 0) its first byte
        TBNZ X11, #63, fix          ; before the chunk
        ...
    fix: MOV X16, #0 ; B back       ; out of line

  `[A+lo, A+hi)` is the range of the later accesses through that base which
  `translator.planReuse` found in the block (at most ±2048 bytes around A).
- **Reused access** at `A+off`, `lo <= off`, `off+n <= hi`: no address computation, no
  table load, no straddle test:

        CBZ  X16, full              ; the range is not in one chunk: the full lookup
        LDR  X0, [X16, #off]        ; (ADD/SUB X11, X16, #|off| first when off has no encoding)

  `full` (out of line, `emitReuse`) computes the address, runs the lookup as without
  reuse (miss: the op's slow-path exit, or its shared variant), performs the access at
  `[X8, X10]` and comes back; so a frame that straddles a chunk end stays native.
- **Exactness**: `X16 != 0` says that the anchor's lookup hit chunk C for A in the load or
  store table (so C is fully committed: a hit in the paged table leaves `X16 = 0`, "Paged
  chunks") and that the whole range lies in C, so the reused access neither leaves C nor straddles, and the full
  lookup would hit the same entry: native code never writes the tables and runs no Go
  code ("Sync rule with chains"), and an anchor lives inside one execution of one block
  (translator state starts empty per block; nothing enters a block after its head; every
  exit leaves). Nothing is written before a reused access's full path can take the slow
  exit (reusable ops have one lookup, immediately before their access: `memRef`).
- **Tables**: an anchor made by a load lookup serves loads only — a store through its
  base runs the full store lookup (code-watched, shared and fast-write-disabled chunks
  miss there as before) and becomes the anchor. An anchor made by a store lookup serves
  loads too: a chunk in `w1` is the chunk of `l1` (`publishW1` is only called with the
  chunk just entered into `l1`, internal/mem/mem.go, codewatch.go; removals remove from
  both), so the load reads what the Go path reads, which at most fills the load table.
  Under checkjit the store table is empty, so every anchor is a load anchor.
- **Base tracking**: every guest register write goes through `storeRaw`, which drops an
  anchor on that register (partial-width writes, pop, xchg, cmov, ... all end there).
  Kept, with the bias moved: the RSP updates of push/pop/call/ret (`bump`) and
  `add/sub r64, imm`, `lea r, [r+d]` (`constAdjust`). `planReuse` only predicts where an
  anchor pays (at least one later use, more than the anchor it replaces still has); what
  is reused is decided from the emitter's own state. The shared variant of an op that
  made the anchor leaves `X16 = 0`. Not reusable: indexed or segment addresses,
  read-modify-write forms (two lookups), SSE memory forms, `jmp/call [m]`; a Broken
  executor translates without reuse. One anchor at a time.
- **Also**: effective addresses read pinned registers in place (`src`, `addReg`:
  `ADD X6, X23, #d` instead of `MOV`/`MOV`/`ADD`), and push/pop/call/ret update RSP in
  place (`bump`). Translated code still depends only on the block's ops, `Broken` and the
  counting switch, and holds no address.
- **Measured** (xz extraction of the 101 MB postgres archive): 6.18 G fast accesses,
  0.39 per guest instruction; 42 % are reused (25 % through RSP, 17 % through other
  bases); host instructions retired 173.8 G → 141.3 G.
- **Tests**: internal/cpu/jit_probe_reuse_test.go (each form, the anchor's range checks,
  base tracking, the fuzz `genReuseInstr`); internal/cpu/jit_combo_test.go combines it
  with deferred records, SSE memory forms, shared memory and self-modifying stores.

## Paged chunks

A chunk with an uncommitted page (docs/engine.md "Commit state per page") is in
neither the load nor the store table, so the inline lookup and its second-way
probe miss. Such a miss alone would end in the slow-path exit (correct, about 760
host instructions per access), so the out-of-line second-way probe (`emitWay`,
internal/jit/translate.go) goes on to the paged table of the `mem.Cache`
(`mem.CacheLayout.Paged`, `cpu.CPULayout.PagedTable`) before it gives up. The
probe is not part of the translation: the executor keeps **one copy per table
and access width** (loads and stores of up to 1, 2, 4, 8 and 16 bytes) in a
small arena of its own (`Executor.makePaged`, `emitPagedHelper`), and Go puts
their addresses into the CPU before native code is entered
(`cpu.JITExit.Paged`, as `IndTable`). A lookup's out-of-line code is

    lab:  ADD  X9, X9, #16 ; LDR X11, [X9, #table+tag] ; EON X11, X11, X6, LSR #16
          CBZ  X11, back              ; the second entry hit: into the lookup
          ADR  X8, ret                ; in neither entry: the paged table
          LDR  X11, [X19, #helper]    ; cpu.JITExit.Paged[table][width]
          BR   X11
    ret:  B    miss                   ; the lookup's miss, as before
          B    done                   ; behind the lookup and its anchor code

and the probe, called with its return pair in X8:

        UBFX X9, X6, #16, #6 ; ADD X9, X19, X9, LSL #5   ; the slot
        LDR  X11, [X9, #paged+tag] ; EON X11, X11, X6, LSR #16
        CBZ  X11, hit
        ADD  X9, X9, #16                                 ; second entry
        LDR  X11, [X9, #paged+tag] ; EON X11, X11, X6, LSR #16
        CBNZ X11, out
    hit:
        LDR  X9, [X9, #paged+chunk]      ; the chunk's page record (mem pchunk)
        LDRH W11, [X9, #r or #w]         ; pages a load / a store may access, live
        UBFX X10, X6, #12, #4 ; LSRV W11, W11, W10
        TBZ  W11, #0, out                ; not this page: Go (the fault, or the store slow path)
        AND  X10, X6, #0xfff ; ADD X10, X10, #n-1 ; TBNZ X10, #12, out   ; (n > 1) across the page end: Go
        AND  X10, X6, #0xffff            ; what the lookup leaves
        ADD  X11, X8, #4 ; LDR X8, [X9, #chunk]
        BR   X11                         ; hit: ret+4
    out:
        BR   X8                          ; miss: ret

- **Fully committed chunks run what they ran**: the inline lookup is unchanged
  instruction for instruction, and a hit in the second entry is one
  instruction shorter (`CBZ back` in place of `CBNZ miss; B back`).
- **Code size.** The probe costs four instructions per lookup (the call and
  the two continuations) instead of a copy of itself. It holds no address and
  reaches the tables through X19, so the same copy serves every address space
  and every installed template: translations stay position independent, with
  no relocation. The two indirect branches are the only ones in a body
  besides the indirect probe (`BR X11`; the register audit knows it).
- **The full path of a reused access** ("Probe reuse": taken when the anchor's
  range is not in one chunk, or the chunk is paged) is out of line already and
  calls a complete lookup the same way (`emitLookupHelper`,
  `cpu.JITExit.Lookup`: both entries of the slot, the straddle test, then the
  paged probe), in place of an inline copy of the lookup with its own
  second-way code: `ADR X8, ret; LDR X11, [X19, #lookup]; BR X11; ret: B miss`
  and the access. That path costs about five host instructions and two
  indirect branches more per access than the inline copy did; it is the
  fallback of the anchor, not the hit path of a fully committed chunk (which
  is the anchor's `LDR X0, [X16, #off]`).
- **Measured** (`gohello`, a short Go guest whose cost is translation: 3950
  blocks with 23,100 lookups, 8,500 of them full paths of reused accesses;
  host instructions retired, median of three alternating runs): before paged
  chunks 971 M with 6.27 MB of code; one probe per block (the previous form)
  1032 M, 7.3 MB; this form 963 M, 6.18 MB. `t_bench` (no paged chunk, hot
  loops): 1407 M / 1414 M / 1413 M.
- **Live words**: the entry points at the page record; the word is loaded at
  every access, so a commit or decommit inside a paged chunk (this thread's
  API call, another thread, another process under the run lock) needs no
  generation change, and a decommitted page misses at the very next access.
  A chunk that becomes paged leaves the load/store tables at the next
  `Cache.Sync`, as every chunk that leaves them ("Sync rule with chains"),
  but alone: the generation only counts an eviction (docs/engine.md).
- **Stores**: the store word is 0 for a chunk with a watched code page and
  under checkjit (fast writes disabled), so those stores miss as they do in
  the store table. It is a subset of the load word.
- **No anchor from a paged hit** ("Probe reuse"): an anchor promises a range
  of up to ±2048 bytes without further checks; in a paged chunk the pages of
  that range may differ, so a paged hit leaves `X16 = 0` (its hit
  continuation is the anchor's own out-of-line `MOV X16, #0; B done`, or sets
  it) and every later access through that base runs the complete lookup.
- **The shared variant** of an op is entered from the paged probe's miss
  exactly as it was from the way-1 miss.
- Guest CRT bodies are guest code: their accesses take the same path.
- Templates hold no addresses, so the cross-space cache is unaffected; the
  file format version of persistent templates is 4 (the identity hash covers
  the CPU layout too).
- **Tests**: internal/cpu/paged_test.go (`TestPagedNative`: a loop over a
  paged chunk runs with native loads and stores and a handful of slow exits;
  it takes one slow exit per iteration without the probe; `TestPagedEngines`,
  `TestPagedChangeBetweenRuns` under jit and checkjit).

## Translation reuse across address spaces (R2)

Every guest process translates into its own arena, and most of that code is the same in
many processes (the same image at the same address: the backends of one PostgreSQL
server). The executor keeps each translation as a **template** and a space whose block
has the same key copies the code instead of translating (internal/jit/template.go).

- **Store**: one `tplStore` per `Executor` (`Executor.reuse`), so one per host process:
  all guest processes of a session share it (they run in one host process). It is the
  only JIT state shared between spaces besides the counters.
- **Key** (`appendKey`): everything `translate` reads — `Broken`, the counting switch,
  the block's address and every field of every op of the block (kind, sizes, registers,
  scale, segment, sub-op, counts, displacement, immediate, addresses). The encoding is
  injective (`TestJITReuseKeyRoundTrip` decodes it); a `maphash` of it selects the shard
  and the bucket, and a hit requires the **whole key to be equal**, never the hash alone.
  The layouts (`ExitLayout`, `cpu.CPULayout`) are fixed per executor and need no key.
- **Why a copy is valid**: emitted code is position-independent (branches, `ADR` and a
  stub's self-reference are relative to the block's own code; guest addresses are
  immediates from the ops; CPU state, lookup tables and the indirect table are reached
  through `X19`; no `ADRP`, literal or `BL`), and a translation's records are offsets
  from its slot plus guest addresses. A template holds the key, the code as captured
  **before** the translation was registered (every stub unlinked), the exit records
  (shared read-only with the copies) and the guest targets of the linkable stubs.
- **Path** (`space.lookup`, only after a miss in the space's own cache): `reuseKey` →
  `tplStore.get`. Hit: `install` allocates a slot, copies the code and builds the same
  `translation` record a fresh translation has; no planning, no assembling. Miss:
  plan, translate, `capture` (read the code back, `put`), then `register` — the same
  registration for both, so linking, the indirect table, the exit index, invalidation,
  flush and release do not know the difference. An arena-full `install` flushes the
  space and retries, like a translation.
- **Self-modifying code** needs nothing: a code write kills the page's blocks in that
  space, the new code decodes into other ops, and other ops are another key; templates
  are immutable, so other processes keep finding the code they still have.
- **Cap and eviction**: `DefaultReuseBytes` = 64 MiB of accounted bytes (key + code +
  12 bytes per exit record + 8 per link target + 192 bytes overhead per template), split
  evenly over 64 shards (1 MiB each; a shard has its own mutex, map and queue, so spaces
  on different goroutines rarely contend, and only on the translate slow path). A shard
  over its cap evicts by second-chance FIFO: the oldest template goes unless it was hit
  since it was queued, in which case it is requeued once with the mark cleared. Room is
  made **before** the new template is entered, so a put never evicts what it just stored
  (finding 1.1 of the base-31 review: a shard full of hit templates used to rotate once
  and then evict the newcomer; `TestJITReuseStorePutKeepsNewcomer`). A template larger
  than a shard is not stored. `ReuseConfig.StoreSecond` (off by default) stores at the
  second sighting of a key instead of the first, through a small per-shard filter.
- **Modes** (`WINEMU_JITREUSE`, read once: `reuseEnv`; tests use `Executor.SetReuse`):
  unset — on; `0` — off, every space translates everything itself; `verify` — on, and
  every installed template is checked against a fresh translation of the block (same
  bytes, entry offsets, exit records and links; the second translation's slot is freed
  again) with a **panic on any difference**. A hit that cannot be checked because the
  arena has no room for the second translation is counted, not failed. Verify mode is a
  diagnostic: it costs a translation per hit.
- **Counters** (`Stats`, and fields 31–34 of the `WINEMU_JITSTATS` line):
  `templatesStored` (ever), `templateHits` (translations installed from a template; they
  are part of `translated`), `templateBytes` (accounted bytes stored now),
  `templateEvictions`. `Executor.ReuseInfo` adds the number of templates, key and code
  bytes, and verify mode's `Verified` / `Unchecked`. The stats line is also written on
  SIGINT / SIGTERM, so a server run that is stopped still reports.
- **Measured** (start of a large Go server with embedded PostgreSQL, paired runs): 64 % of 322k translations were hits, host
  instructions −6.6 %, CPU time to serving −1.6 s. The 64 MiB cap was binding there
  (80k evictions): a tuning candidate. Verify-mode initdb: all 35,815 hits identical.
- **Tests**: internal/jit/template_test.go (key round trip, cap and eviction, the
  newcomer, concurrent puts and gets), internal/cpu/jit_reuse_test.go (a second space
  installs byte-identical code with the same exit tables, misses, settings keyed apart,
  checkjit still detects a Broken executor through templates, self-modifying isolation,
  flush and reinstall, concurrent spaces).

## Persistent templates (I2, `WINEMU_JITCACHE=1`)

The template store of R2 lives for one run. With `WINEMU_JITCACHE=1` (off by default;
ignored under `WINEMU_JITREUSE=0`) its contents are written to a file and the next run
of the **same build** installs from that file instead of translating
(internal/jit/tplfile.go; host side in tplfile_unix.go, stubs in tplfile_other.go).

- **Where**: `os.UserCacheDir()/winemu/jit/` (macOS: `~/Library/Caches/winemu/jit/`), or
  the directory `WINEMU_JITCACHE_DIR` names; one file `<first 16 hex digits of the
  identity>.tpl` per build. At open, files of that naming form of *other* identities not
  modified for 30 days are deleted, and writers' temporary files (`….tpl.tmp-<pid>-<n>`)
  older than a day; nothing else in the directory is touched. The file in use is touched
  (mtime) at most once a day so that another build's sweep keeps it.
- **Identity**: SHA-256 over the contents of the running executable (`os.Executable()`),
  the format version, GOOS/GOARCH and the executor's `ExitLayout` and `cpu.CPULayout`
  (printed with `%#v`). The whole 32 bytes are in the header and compared; the name holds
  8 of them. Any rebuild is another identity, so a file is only ever read by the
  translator that wrote it. `Broken` and the counting switch are in every key already
  (`appendKey`), and nothing else parameterises `translate` (no other environment switch
  is read by the translator; `WINEMU_JITCOUNT` is the counting switch). Hashing costs
  about 3 ms for a 4 MiB executable, so the hash is not cached.
- **Format** (little-endian): an 80-byte header (magic `WEMUJTPL`, version, identity,
  record count, index offset, file size, index CRC, header CRC); the records, each a
  multiple of 8 bytes (length, CRC, key length, code length, entry and chain offsets,
  exit and target counts; then the key, the code, the 12-byte exit records and the
  8-byte link targets); the index, 24 bytes per record (FNV-1a 64 of the key, the
  record's offset, its age, a zero), sorted by hash and offset. The version (2 since the
  ages) is part of the identity, so a file of an older format has another name and is
  never opened (and swept after 30 days). FNV because the memory store's `maphash` seed changes per
  run. All checksums are CRC32-C.
- **Tiers** (`tplStore.get`): the memory store first, then the file. The file is mapped
  read-only (`mmap`, shared) and never changed; a lookup is a binary search of the index
  and, per record of that hash, a bounds check, the **record's CRC**, and a comparison of
  the **whole key**. A match is decoded into a `template` whose key and code alias the
  mapping (exit records and targets are copied) after a structural check of everything
  `install`, `exitAt` and `ExecBlock` index with (entries and exits inside the code, exits
  sorted, link indexes within the targets, packed reasons in range). The result goes
  through the unchanged `install` path and is **not** entered into the memory store; a
  miss goes on as before (translate, `capture`). So a record's bytes are used only after
  its checksum held, on every install (about 0.5 µs for a 1 KiB record, 0.8 µs with the
  search and decoding, against 13.5 µs for a translation).
- **Integrity failures**: the header and the whole index are checked at open (checksums,
  identity, sizes, order, every offset inside the record area), a record whenever it is
  looked up or copied by the writer. Any failure is a miss, turns the file off for the
  rest of the run, deletes it (if the name still holds the mapped file) and prints one
  line; nothing of the failing record was used. The mapping stays until the process ends
  (a template handed out a moment earlier may still be copied from it). The run's own
  translations are written to a new file as usual.
- **Trust**: the directory must be a real directory (not a symbolic link) of mode exactly
  0700 owned by the effective user; the file is opened with `O_NOFOLLOW` and must be a
  regular file of mode exactly 0600 owned by the effective user. Otherwise the cache is
  **ignored** for the run (one warning; nothing read, written or deleted). This keeps
  other users out. It is **not tamper-proof against the same user** (or root): whoever
  can write the file can make this process run native code of their choice, exactly as
  they could replace the executable; CRCs detect corruption, not forgery. Truncating the
  mapped file in place — which winemu never does — would fault the process (SIGBUS).
- **Writing** (`tplDisk.save`): never in place — a temporary file created `O_EXCL`, mode
  0600, in the same directory, then `rename` (no fsync: a torn file fails its checksums
  and is dropped). The new file holds the records of the mapped file that still pass
  their checks and are not too old (ageing, below), and the memory store's templates
  whose key the mapped file does not have.
  Written at a normal exit, on SIGINT / SIGTERM (cmd/winemu `saveJITCache`, before the
  stats line) and by a checkpoint goroutine: every 60 s when at least 5,000 templates
  were stored since the last write (`Executor.CacheCheckpoint(now)`; the clock is a
  parameter). Without a mapped file nothing is written when no template was stored since
  the last write. At exit a **mapped** file is rewritten only when it is worth the copy
  (`needRewrite`): the templates new since the last write number at least 1 % of its
  records (`tplRewriteDiv`; translating fewer again next time costs less than copying the
  file), or the last write was a checkpoint, or at least 1 % of the records were hit and
  are at the last age (below). So a stable workload leaves the file alone. A writer holds each store shard's mutex only
  while copying that shard's queue of template pointers (templates are immutable), and
  does checksums and file I/O without any store lock, so guest threads keep translating;
  writers of one process are serialised by `tplDisk.wmu` (the exit path waits for a
  checkpoint in progress). The mapped file is not remapped after a write.
- **Ageing**: every run translates blocks no other run will (next item), so a file that
  kept everything would grow for ever. The age of a record is the number of rewrites in a
  row whose run did not hit it. A rewrite writes the records hit in its run and the new
  ones with age 0, the others with their age + 1, and leaves out those that reach
  `tplMaxAge` = 4. The file therefore holds what the last four rewriting runs used.
  - *Several writes of one run* (checkpoints, then the exit) age a record once: the ages
    come from the mapped file, which is never remapped, plus all hits of the run so far.
    A checkpoint knows only a part of the run's hits, so the write at exit is not skipped
    after one; it starts from the mapping again and puts back what the checkpoint aged
    out or left unhit.
  - *A skipped rewrite* ages nothing and its run's hits are lost: ages count rewrites, not
    runs or time. A workload that is stable on its own can be skipped for ever and loses
    nothing. The case that needs care is a stable guest A sharing the cache (one file per
    build) with a guest B that has churn and rewrites every time: B ages A's records.
    Hence the third condition of `needRewrite`: when a run hits records at the last age
    that number 1 % of the file, it rewrites for its hits alone (about every third run of
    A in strict alternation).
  - *Two guests in turns*: neither is translated again as long as it runs at least once
    per three rewrites of the other; the file holds both working sets and four runs'
    churn of each. A guest that comes back after four or more rewrites without it
    translates its blocks again (it runs as in a cold cache, never wrongly) and is stored
    again if it is at least 1 % of the file. A guest smaller than 1 % of the file is
    neither stored nor refreshed by its own runs: translating it costs less than the copy.
  - *Runs that always end by SIGKILL* write only checkpoints; those age as well.
- **Why the misses of a warm run do not go to 0**: not the keys. Of the 2,711 misses of a
  fifth start of a large Go server with embedded PostgreSQL, 2,262 (83 %) were blocks that start **in the middle of a known
  block** because a time slice ended there: `Run(n)` retires exactly n instructions (the
  reference interpreter finishes the slice inside a block, `refSteps`), and the next slice
  decodes a block at that RIP. Which RIP depends on when events arrived, so it differs in
  every run. 148 (5 %) more are the blocks such a block falls through to (64 ops, page
  end) up to the next branch; 302 (11 %) are ordinary entries of code this run reached and
  earlier ones did not. Only 10 had an IP the file knew with another key — different code
  at that address (another image of the session; the first op differs in kind each time).
  The file had 261 IPs with two records among 115,358. A block of a resumed slice is stored
  like any other and leaves after four rewrites unless some run hits it.
- **Size**: the file is capped at 512 MiB (`DefaultCacheFileBytes`), a backstop since the
  ageing. Over the cap the order of survival is: records of the mapped file hit in this
  run, the memory store's templates (all translated in this run), then the records not
  hit, the youngest first. With the cache on
  the memory store's cap is 256 MiB instead of 64 MiB (`CacheReuseBytes`), so that a
  cold run keeps everything until it is written.
- **Several instances**: guest child processes are goroutines of one host process and
  share the one store and file mapping. Separate winemu processes each map the file
  they found and each write a whole file; the last rename wins, and a mapping of a
  replaced or unlinked file stays valid.
- **Verify**: `WINEMU_JITREUSE=verify` covers templates from the file exactly as those
  of the memory store (same `lookup` path): each is compared with a fresh translation
  and a difference panics.
- **Counters** (`Stats`, fields 37–43 of the `WINEMU_JITSTATS` line): `diskHits` (part
  of `templateHits`), `diskMisses` (lookups a mapped file did not answer), `diskRecords`
  and `diskBytes` (the file mapped at the start), `diskWrites`, `diskFailures`; field 43
  `diskAged`: records the last write left out for their age.
  `Executor.CacheInfo` adds the path and the times of hashing, opening and the last write.
- **What a cold run pays** (a large Go server with embedded PostgreSQL, measured around the exit write): the write costs
  0.12 s user and 0.12 s system for 220 MB (checksums and encoding 0.065 s, FNV of the
  keys 0.035 s, the rest copying and the write calls) in 0.44 s of wall time; hashing the
  9 MB executable takes about 6 ms; without evictions the run translates 11–15 % less. The
  process used 0.70 s user and 0.19 s system in that window: the guest threads go on
  running until the write is done (`saveJITCache` precedes `os.Exit`), which accounts
  for the 0.7 s more user time of a cold run (19.2 against 18.5 s), all of it after serving.
- **Limits**: after an integrity failure the blocks already installed from the file are
  in no store, so the file written by that run lacks them (the next run translates and
  adds them). A rewrite copies the whole file (about 0.3 s per 125 MiB).
- **Tests**: internal/jit/tplfile_test.go (round trip; a flipped bit in every header
  field, the index and every part of a record; truncation and extension; another
  identity; modes, symbolic links, directory modes; random damage and
  checksum-correct structural damage — never a panic, never a template that was not
  stored; concurrent writers; the cap; a bad record at rewrite; the checkpoint with an
  injected clock; the sweep; costs at 123.6k records), tplfile_age_test.go (ageing, the
  plateau under per-run churn, alternating guests, checkpoints, the old format),
  internal/cpu/jit_cache_test.go
  (cold then warm under verify mode with real translations against the reference
  interpreter, a damaged file under a real run).


## Guest CRT (I1)

A call of a builtin export runs its thunk: a hypercall that leaves the translated code,
runs the Go function and comes back, about 1,400 host instructions for the round trip
(more with the function's own work). A handful of tiny routines make up most API calls of
a busy guest (the PostgreSQL start: 6.4 M of 9.2 M calls), so for them a builtin module
also holds a **body**: hand-assembled x86-64 code that every engine runs like any other
guest code (internal/win/guestcrt.go; the bytes with their listings are in that file).

| function | exported by | body handles | to the thunk |
|----------|-------------|--------------|--------------|
| `memcpy`, `memmove` | ucrtbase, msvcrt, vcruntime140, ntdll (and their API sets / aliases) | n <= 256, overlap in either direction | n > 256, dst == src |
| `memset` | same | n <= 256 | n > 256 |
| `memcmp` | same | n <= 256, each operand inside one 64 KiB chunk | n > 256, an operand crossing a chunk |
| `strncmp` | same | n <= 2^31, answer within 32 bytes (or at most 3 bytes left behind them) | n > 2^31, longer equal runs |
| `_errno` | ucrtbase, msvcrt | the thread's errno cell exists | first call on a thread (the Go side allocates) |
| `GetLastError`, `SetLastError` | kernel32 (kernelbase, API sets) | always | - |
| `TlsGetValue` | kernel32 (kernelbase, API sets) | index < 64 (the TEB's TlsSlots) | any other index |

- **Placement**: bodies lie in the last page of the builtin image's mapping (the mapping
  is rounded up to 64 KiB and ends at least a page behind the data exports), so thunk and
  data addresses are the same with and without them and no store to a data export hits a
  page of decoded code. `Module.exports` / the PE export directory / `GetProcAddress` /
  import resolution give the body; the thunk stays where it was. `moduleAt`,
  `GetModuleHandleEx(FROM_ADDRESS)`, `RtlPcToFileHeader` and `symbolize`
  (`dll!name+0x..`) cover the bodies.
- **Fallback**: for every case a body does not handle it jumps to the function's thunk
  with RCX, RDX, R8, R9 and RSP as the caller left them, so the Go function does the whole
  call. A registration opts in with `regGuest(dlls, name, &blob)` next to its `reg`.
- **Exactness**: RAX and every byte of guest memory are those of the Go function
  (`memcmp`/`strncmp`: 0, 1 or all ones by the first differing byte, unsigned;
  `SetLastError` returns 0; `TlsGetValue` clears the last error). Only RAX, RCX, RDX,
  R8–R11, XMM0–XMM5 and the flags are written (the Win64 volatile set); no rep prefix,
  call or push. A body reads and writes only bytes of `[p, p+n)` (overlapping words inside
  it), `strncmp` strictly `a[i]`, `b[i]`, byte by byte, so an access violation carries the
  true address and read/write flag.
- **Differences a guest can see** (all as with a real C runtime): after the call the
  volatile registers and flags hold the body's leftovers instead of being untouched; an
  access violation is raised at an address inside the body, possibly with part of the
  destination written, where the Go version raised it at the thunk with nothing or
  everything written (`memcmp`/`strncmp` fault in the same calls at the same data address
  either way: bodies and Go versions access nothing a bytewise walk up to the first
  difference, NUL or n does not access, at chunk granularity); another
  guest thread can be scheduled in the middle of a copy; guest instruction counts shift
  (identically in all engines).
- **Unwinding**: builtin images have no `.pdata`; `lookupFunction` returns no entry, so
  `RtlVirtualUnwind` and the emulator's dispatcher (`unwindFrame`) do a leaf unwind, which
  is right: a body never changes RSP.
- **`_errno`**: `CRT.errnoAddr` (which still allocates the cell lazily with
  `heapAllocRaw(16)`, so heap addresses do not move) mirrors the pointer into
  `gs:[0x2000]` (`tebCrtErrno`): a slot in the emulator's 64 KiB TEB region behind the
  two pages of a Windows TEB, used by nothing else.
- **Written for this JIT**: only translated instruction forms (no 8-bit `cmp r, m`, `add r, 1`
  rather than `inc`, which has to keep CF and measured slower); RAX, RCX, RDX, R8, R9 are pinned host registers
  while R10/R11 live in memory; `[base+disp]` byte loads share one chunk lookup ("Probe
  reuse").
- **Kill switch**: `WINEMU_GUESTCRT=0` places no bodies (every export is its thunk, as
  before); so does `-trace`, which logs calls at the thunks.
- **Measured** (host instructions per call, a guest loop calling through a function
  pointer, loop overhead of about 150 included; `WINEMU_GUESTCRT=0` → default):
  `memcpy` 16 B 1,944 → 208, 64 B 1,960 → 331, 256 B 2,041 → 804; `memset` 64 B 1,744 →
  300; `memcmp` 32 B 1,829 → 339; `strncmp` 16 B 2,345 → 785; `_errno` 1,433 → 136.
  Slower than before: `strncmp` of strings equal for more than 35 bytes (64 B: 2,419 →
  3,774, the 32 bytes of the body are compared twice) and sizes just above 256 (about
  +100 for the dispatch).
- **Tests** (internal/win/guestcrt_test.go): `TestGuestCRTStatic` decodes every placed
  body with the block decoder (`cpu.DecodeBlockAt`) and requires: every byte in exactly
  one instruction, every block fully translated (`jit.Translatable`), an allowed op kind
  with a volatile destination, addresses formed from volatile registers or `gs:disp`,
  every branch to an instruction of the body or to its thunk. The differential tests run
  body and thunk on the reference, block, check, JIT and checkjit engines (sizes 0–300,
  16 alignments, both ends of a mapping, a chunk boundary, overlap distances −40..40 and
  beyond n; first differences at every position with high-bit bytes; NUL and n limits;
  TLS indices, last-error side effects, several threads). `TestGuestCRTFaults` raises
  access violations inside bodies and compares the exception, the full CONTEXT and the
  unwind to the caller across engines; `TestGuestCRTKillSwitch` compares the module
  layouts.

## Arena exhaustion, settings, process exit

When `translate` finds the arena full, the space is **flushed**: `Arena.Reset`, all
translations and links forgotten, `epoch++` (unlinking is moot: all code goes), then the
block is translated again; a block larger than the whole arena is declined.

**Size (J7c).** A `MAP_JIT` mapping is committed lazily by macOS: 40 untouched 128 MiB
mappings raise the resident size by under 0.3 MiB (address space +5 GiB), and pages
count only once written (`TestManyDefaultArenasLazy`: 32 arenas of 96 MiB, one page
written each, +0.8 MiB resident). A guest process therefore costs 96 MiB of address
space and resident memory only for the code it translated. With 16 MiB, one initdb run
flushed one space 12 times (13 flushes, 110,458 of 193,325 translations were
re-translations); with 64 MiB nothing flushed and the largest space peaked at 52 MiB
(`maxArenaHighWater`), hence 96 MiB for headroom. Link's `B` reaches ±128 MiB and every
stub and chained entry lie in the same arena, whose largest internal distance is its size
minus 4 bytes, so the arena must stay below 128 MiB (`TestDefaultArenaBranchRange`
keeps a 16 MiB margin); intra-block branches (`B.cond`, `CBZ`, `TBZ`, `ADR`) do not
depend on the arena size.

**Counters** (appended to `WINEMU_JITSTATS`): `retranslated` — translations of a block IP
that a flush of the same space dropped (a flush records the IPs of its translations; the
next translation of such an IP counts once and removes it; a block only invalidated by
`BlockDead` is not counted), `flushSpaces` (spaces flushed at least once),
`maxSpaceFlushes` (most flushes of one space), `maxArenaHighWater` (largest arena
high-water mark of a space at its release).
`SetBroken`/`SetCountMem` bump the executor generation; a space flushes before its next
block. Process exit: `endProcess` (internal/win) calls `cpu.ReleaseCode(e.Mem)`, which
calls `Release` (arena closed) and forgets the space; a later run would make a new one.

## Liveness

Every chained entry checks the budget, so any cycle is bounded by the budget of the call.
`ExecBlock` passes at most `MaxCallBudget` = 250,000 instructions per `Call` (≈ 0.25 ms at
≈ 1 ns per instruction, well under the 10 ms of plan-jit.md §3.1); the rest of a larger
slice continues in Go and in the next `Call`.

## Failures, degraded operation and the escape hatch

The JIT never ends a session because it cannot translate something; whatever it does
not run natively runs on the Go block engine, which is exact on its own.

| situation | what happens | visible as |
|-----------|--------------|------------|
| first op of a block not translatable | block declined for good (handle `decline`) | `untranslated` kinds, nothing else |
| arena full | space flushed, block translated again; larger than the arena: declined for good | `flushes`, `retranslated` |
| a branch of the block out of range (`a64.ErrRange`) | declined for good | — |
| **translator-internal error** (any other error of `translate`: an emitter bug) | block declined for good and run by the block engine; nothing of it stays in the arena (`translate` frees the slot of a translation that failed after its code was written, `assemble` the slot of a failed write) | `translateErrors` (field 35 of the `WINEMU_JITSTATS` line) and one stderr line per host process: `winemu: jit: translator error at block …` |
| **`NewArena` fails** for a guest process (address space or `MAP_JIT` refused) | that address space runs on the block engine entirely (`space.arErr`; nothing is retried) | `arenaFailures` (field 36) and one stderr line per host process: `winemu: jit: no code arena for a guest process …` |
| `jit.Enable` fails at start-up | `cmd/winemu` runs engine `block` after a one-line error (docs/engine.md) | that line |
| template differs from a fresh translation under `WINEMU_JITREUSE=verify` | panic (a diagnostic mode) | the panic |
| a persistent template file fails a check (`WINEMU_JITCACHE=1`: checksum, size, structure) | the lookup is a miss, the file is deleted and not used for the rest of the run; nothing of it is installed | `diskFailures` (field 42) and one stderr line: `winemu: jit: template cache …` |
| the cache directory or file is not a 0700 directory / 0600 regular file of the effective user | the cache is ignored for the run (nothing read, written or deleted) | one stderr line: `winemu: jit: template cache: …; not used` |
| inconsistent exit bookkeeping, a link or free that fails | panic: the code cache's state is unknown | the panic |

The two warnings are printed once per host process, however many blocks, guest processes
or executors are affected (`warnOnce`); the counters say how many. A run with a non-zero
`translateErrors` is still exact — report the block address of the warning.
`BrokenTranslate` (a `Broken` setting, tests only) injects such an error after the code is
in its slot; `Executor.SetArenaSource` replaces `NewArena` (tests:
internal/cpu/jit_harden_test.go).

**Escape hatch: `WINEMU_ENGINE=block`.** It turns the native translator off for the whole
session: `cmd/winemu` does not call `jit.Enable`, no arena is mapped, and every guest
process runs on the predecoded block engine (same results, slower: the PostgreSQL
end-to-end test took 22 s instead of 12 s in the final verification of base-31). Use it to rule the JIT out when a guest misbehaves; if the
problem disappears, `WINEMU_ENGINE=checkjit` (slow) names the first block whose native
execution differs from the reference. Narrower switches: `WINEMU_JITREUSE=0` (no
templates), `WINEMU_JITREUSE=verify` (check every template hit, those of a persistent
file included); the persistent file is opt-in (`WINEMU_JITCACHE=1`) and off otherwise.

## Register conventions (audit)

The host registers of generated code and who may write them. Until H1 only comments said
so; `TestJITRegisterConventions` (internal/cpu/jit_regaudit_test.go) now translates a
corpus of about 2,500 blocks (every generator of the JIT tests, alone and mixed, under
the plain, counting and three `Broken` settings), decodes every emitted instruction for
the general registers it writes and fails on a write outside the sanctioned forms.

| register | role | sanctioned writes |
|----------|------|-------------------|
| X19 `StateReg` | the `*cpu.CPU` | the Call entry's `MOV X19, X0` (first instruction) and nothing else |
| X20–X27, X14, X15 | pinned RAX..RDI, R8, R9 | the Call entry's `LDP` from `[X19]`; `MOV Xp, Xs` (64-bit: `store`, `storeRaw`); in place `ADD/SUB Xp, Xp, #imm` or `ADD Xp, Xp, X4` (`bump`). No 32-bit write, no load, no ALU destination |
| X16 `ScratchReg` | head, exits, anchor, probe | `LDR X16, [X19, #off]`, `ADD/SUB X16, X16, #imm` (budget charge, refund); `ADR X16` and `MOVZ/MOVK W16` (exit Aux and fields); `ADD X16, X8, X10` and `MOV X16, #0` (probe-reuse anchor); the indirect probe |
| X17 | hold register b / cf of a deferred record; indirect probe | `MOV X17, Xs`; the 8 instructions of the indirect probe right before the final stub |
| X7, X5 | hold registers a, r of a deferred record | `MOV X7, Xs`, `MOV X5, Xs` (X5 also `EOR X5, Xs, #1` under a `Broken` executor: `rBug`) |
| X0–X4, X6, X8–X13 | body temporaries (operands, result, constants, memory lookup, `rC`/`rV`) | anything |
| X18, X28, X29, X30, SP | preserved for Go and the platform | never written: no `BL`/`BLR`, no writeback to SP |
| V0, V1 | SSE temporaries | not audited (no V register is reserved) |

Also checked: exactly one `RET` per block, directly after the write-back of the pinned
registers (the shared tail); `BR` only as `BR X16` ending the indirect probe and as
`BR X11`, the call of the executor's paged probe or complete lookup ("Paged chunks"); the
write-back stores exactly the pinned set above (a changed pin set fails the test until
the table and the audit are updated). The decoder (`a64Writes`) knows the instruction
classes internal/jit/a64 emits; **an encoding it does not know fails the test**, so a new
encoder class is entered there, with its destination, before it can be emitted.
`TestJITRegisterAuditDetects` proves the audit: one body instruction replaced by a
violation of each row is reported.

What the audit does not check: reads (an op reading a hold register or the anchor at the
wrong time), the order of writes within a sanctioned sequence, and NZCV. Those remain
with the execution tests (jit_deadrec_test.go, jit_probe_reuse_test.go,
jit_combo_test.go).
