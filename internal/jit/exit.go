package jit

import (
	"fmt"
	"unsafe"

	"winemu/internal/jit/a64"
)

// Exit protocol (plan-jit.md §3 rules 2–4, 9).
//
// Generated code reaches the state block through one pointer and knows it
// only through an ExitLayout of byte offsets; it never assumes a Go type.
//
// Register convention inside generated code:
//   - StateReg (X19) holds the state pointer for the whole block and across
//     linked blocks. The Call entry of a block copies it from X0 (the Call
//     contract); the chained entry, which linked stubs branch to, assumes it
//     is already set.
//   - ScratchReg (X16) is clobbered by the block head and by every exit
//     sequence and stub. Nothing else is used: the head leaves NZCV intact
//     (TBNZ, not SUBS + B.cond), exits clobber only X16 and memory in the
//     state block. R18, R28, R29, R30, RSP and FPCR are never touched; exits
//     return with RET, so R30 still points into Call (§3.1).
//   - The host registers of ExitLayout.Pins hold the pinned state words
//     between the Call entry and the exit (PinSet); exits store them back
//     and change no register but ScratchReg.
//   - X0 on return is unspecified (Call's result is not used by the protocol);
//     the exit is described by the fields of the state block.
const (
	StateReg   = a64.X19
	ScratchReg = a64.X16
)

// Exit reasons written by the fragments of this package. Reason 0 is never
// written, so a state whose Reason is still 0 after Call did not exit through
// the protocol. Other values are the translator's own.
const (
	ExitReasonNone   uint32 = 0
	ExitReasonStub   uint32 = 1 // an unlinked exit stub: Aux = the stub's address
	ExitReasonBudget uint32 = 2 // a block head found the budget too small: Aux = that block's chained entry
	ExitReasonSlow   uint32 = 3 // a memory access missed the inline lookup (translate.go): Op = the op, Aux = the address of the exit's own code
)

// ExitLayout gives the byte offsets, from the state pointer, of the exit
// fields: Reason, Op and Retired are uint32 (4-byte aligned), Aux is uint64
// and Budget is int64 (8-byte aligned). Fields must not overlap and must lie
// within the scaled 12-bit unsigned offset range of LDR/STR (offset/size <
// 4096). Pins lists the state words held in host registers while native
// code runs (see PinSet).
type ExitLayout struct {
	Reason, Op, Retired, Aux, Budget int32
	Pins                             PinSet
}

// MaxPins is the largest number of pinned state words.
const MaxPins = 16

// Pin is a 64-bit state word at byte offset Off held in host register Host.
type Pin struct {
	Host a64.Reg
	Off  int32
}

// PinSet is the set of state words that live in host registers while
// native code runs (register pinning, docs/jit.md "Register pinning"):
// P[:N]. Invariant: at every point inside native code the current value of
// a pinned word is in its host register (the copy in the state block may be
// stale); after every return to Call the state block holds it. Hence a
// block's Call entry loads every pinned word (EmitHead, before the chained
// entry, which assumes them live), and every exit to Call stores them all
// back before it returns (EmitExitImm, EmitExitReg, EmitBudgetExit, an
// unlinked EmitStub; a linked stub branches to another chained entry before
// the write-back). Consecutive words (Off, Off+8) in consecutive entries are
// moved with one LDP/STP.
type PinSet struct {
	N int
	P [MaxPins]Pin
}

// pinHostOK reports whether r may hold a pinned word: an X register the Call
// contract lets generated code clobber that the protocol itself does not use
// (not ScratchReg, X17 of the indirect probe, X18, StateReg, X28..X30).
func pinHostOK(r a64.Reg) bool {
	return r <= a64.X15 || r >= a64.X20 && r <= a64.X27
}

// validate checks the pins against the exit fields fs.
func (p PinSet) validate(fs []layoutField) error {
	if p.N < 0 || p.N > MaxPins {
		return fmt.Errorf("jit: exit layout: %d pins, at most %d", p.N, MaxPins)
	}
	for i, x := range p.P[:p.N] {
		if !pinHostOK(x.Host) {
			return fmt.Errorf("jit: exit layout: pin %d host register %v not allowed", i, x.Host)
		}
		if x.Off < 0 || x.Off%8 != 0 || x.Off/8 >= 4096 {
			return fmt.Errorf("jit: exit layout: pin %d offset %d must be a non-negative multiple of 8 below %d", i, x.Off, 8*4096)
		}
		for _, f := range fs {
			if x.Off < f.off+f.size && f.off < x.Off+8 {
				return fmt.Errorf("jit: exit layout: pin %d [%d,+8) overlaps %s", i, x.Off, f.name)
			}
		}
		for j, y := range p.P[:i] {
			if y.Host == x.Host || y.Off == x.Off {
				return fmt.Errorf("jit: exit layout: pins %d and %d share a register or an offset", j, i)
			}
		}
	}
	return nil
}

// run returns the run of the pins that starts at entry i (0 <= i < N): one
// pin x, or (two) x and y, two consecutive entries whose words are adjacent
// (and reachable by LDP/STP). The next run starts at i+1 or i+2.
func (p *PinSet) run(i int) (x, y Pin, two bool) {
	x = p.P[i]
	if i+1 < p.N {
		if y = p.P[i+1]; y.Off == x.Off+8 && x.Off <= 63*8 {
			return x, y, true
		}
	}
	return x, Pin{}, false
}

// emitPinLoad loads every pinned word into its host register.
func emitPinLoad(a *a64.Asm, l ExitLayout) {
	for i := 0; i < l.Pins.N; i++ {
		x, y, two := l.Pins.run(i)
		if two {
			a.LDP(x.Host, y.Host, a64.Off(StateReg, int64(x.Off)))
			i++
		} else {
			a.LDR(x.Host, a64.Off(StateReg, int64(x.Off)))
		}
	}
}

// emitWriteBack stores every pinned host register into its word. It changes
// no register and leaves NZCV alone.
func emitWriteBack(a *a64.Asm, l ExitLayout) {
	for i := 0; i < l.Pins.N; i++ {
		x, y, two := l.Pins.run(i)
		if two {
			a.STP(x.Host, y.Host, a64.Off(StateReg, int64(x.Off)))
			i++
		} else {
			a.STR(x.Host, a64.Off(StateReg, int64(x.Off)))
		}
	}
}

// WriteBackSize is the size in bytes of the write-back (and of the pin
// load) of l.
func (l ExitLayout) WriteBackSize() int {
	n := 0
	for i := 0; i < l.Pins.N; i++ {
		if _, _, two := l.Pins.run(i); two {
			i++
		}
		n += 4
	}
	return n
}

// layoutField is one exit field of an ExitLayout (Validate).
type layoutField struct {
	name string
	off  int32
	size int32
}

// Validate reports an error when l cannot be used by the emitters.
func (l ExitLayout) Validate() error {
	fs := []layoutField{{"Reason", l.Reason, 4}, {"Op", l.Op, 4}, {"Retired", l.Retired, 4}, {"Aux", l.Aux, 8}, {"Budget", l.Budget, 8}}
	for i, f := range fs {
		if f.off < 0 || f.off%f.size != 0 || f.off/f.size >= 4096 {
			return fmt.Errorf("jit: exit layout: %s offset %d must be a non-negative multiple of %d below %d", f.name, f.off, f.size, 4096*f.size)
		}
		for _, g := range fs[:i] {
			if f.off < g.off+g.size && g.off < f.off+f.size {
				return fmt.Errorf("jit: exit layout: %s [%d,+%d) overlaps %s [%d,+%d)", f.name, f.off, f.size, g.name, g.off, g.size)
			}
		}
	}
	return l.Pins.validate(fs)
}

// ExitInfo is an exit as read back from the state block by ReadExit.
type ExitInfo struct {
	Reason, Op, Retired uint32
	Aux                 uint64
}

// ReadExit reads the exit fields of the state block at state through l.
// Call it on the goroutine that made the Call, after it returned.
func ReadExit(state unsafe.Pointer, l ExitLayout) ExitInfo {
	return ExitInfo{
		Reason:  *(*uint32)(unsafe.Add(state, l.Reason)),
		Op:      *(*uint32)(unsafe.Add(state, l.Op)),
		Retired: *(*uint32)(unsafe.Add(state, l.Retired)),
		Aux:     *(*uint64)(unsafe.Add(state, l.Aux)),
	}
}

// put32 stores v into the uint32 field at off (via ScratchReg unless v is 0).
func put32(a *a64.Asm, off int32, v uint32) {
	src := a64.WZR
	if v != 0 {
		src = ScratchReg.W()
		a.MovImm(src, uint64(v))
	}
	a.STR(src, a64.Off(StateReg, int64(off)))
}

// wbTail names the code that ends an exit after its fields are stored: the
// block's shared write-back tail (shared: the exit ends in B l, and
// emitSharedTail binds l once per block), or none (the zero value: the exit
// writes the pinned registers back itself and returns, as the standalone
// emitters do).
//
// Shared tail (docs/jit.md "Register pinning"): every exit of an assembled
// block stores its own exit fields and branches to one sequence
//
//	tail: (STP/STR of every pinned register)
//	      RET
//
// instead of carrying the write-back itself. The branch is a plain B (±128
// MiB, always in range inside a block; no BL: R30 still points into Call).
// The exit fields are then stored before the write-back; the pins overlap
// no exit field (Validate) and nothing runs in between, so Call's caller
// sees the same state block.
type wbTail struct {
	l      a64.Label
	shared bool
}

// SharedTailSize is the size in bytes of the shared write-back tail of a
// block assembled for l (0: a layout without pins has none, its exits
// return themselves).
func SharedTailSize(l ExitLayout) int {
	if l.Pins.N == 0 {
		return 0
	}
	return l.WriteBackSize() + 4
}

// emitSharedTail binds and emits the shared tail t of a block.
func emitSharedTail(a *a64.Asm, l ExitLayout, t wbTail) {
	if !t.shared {
		return
	}
	a.Bind(t.l)
	emitWriteBack(a, l)
	a.RET()
}

// EmitExitImm emits an exit with a constant aux: it stores aux, writes the
// pinned registers back, stores reason, op and retired into the state block
// and returns to Call. Length varies
// with the constants (MovImm); use EmitStub where a fixed layout is needed.
func EmitExitImm(a *a64.Asm, l ExitLayout, reason, op, retired uint32, aux uint64) error {
	if err := l.Validate(); err != nil {
		return err
	}
	src := a64.XZR
	if aux != 0 {
		src = ScratchReg
		a.MovImm(src, aux)
	}
	a.STR(src, a64.Off(StateReg, int64(l.Aux)))
	emitExitTail(a, l, reason, op, retired, wbTail{})
	return nil
}

// EmitExitReg emits an exit whose aux is the 64-bit register aux (a branch
// target, a slow-path address, ...). aux may be any X register, also
// ScratchReg: it is stored first. The pinned registers are written back as
// by EmitExitImm.
func EmitExitReg(a *a64.Asm, l ExitLayout, reason, op, retired uint32, aux a64.Reg) error {
	return emitExitReg(a, l, reason, op, retired, aux, wbTail{})
}

// emitExitReg is EmitExitReg ending in t: inside a block (t.shared) the exit
// stores aux and the fields and branches to the block's shared tail.
func emitExitReg(a *a64.Asm, l ExitLayout, reason, op, retired uint32, aux a64.Reg, t wbTail) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if aux.Is32() {
		return fmt.Errorf("jit: exit aux register %v must be a 64-bit register", aux)
	}
	a.STR(aux, a64.Off(StateReg, int64(l.Aux)))
	emitExitTail(a, l, reason, op, retired, t)
	return nil
}

func emitExitTail(a *a64.Asm, l ExitLayout, reason, op, retired uint32, t wbTail) {
	if !t.shared {
		emitWriteBack(a, l)
	}
	put32(a, l.Op, op)
	put32(a, l.Retired, retired)
	put32(a, l.Reason, reason)
	if t.shared {
		a.B(t.l)
	} else {
		a.RET()
	}
}

// MaxBlockInsns is the largest instruction count a block head can charge
// (one SUB immediate).
const MaxBlockInsns = 4095

// Head is a block head emitted by EmitHead.
type Head struct {
	Entry  int // byte offset of the Call entry: MOV StateReg, X0, then the pin load
	Chain  int // byte offset of the chained entry (budget check): the Link target
	chain  a64.Label
	budget a64.Label
}

// EmitHead emits a block head that charges insns guest instructions:
//
//	entry: MOV  X19, X0
//	       (LDP/LDR of every pinned register, ExitLayout.Pins)
//	chain: LDR  X16, [X19, #Budget]
//	       SUB  X16, X16, #insns
//	       TBNZ X16, #63, budgetExit
//	       STR  X16, [X19, #Budget]
//	       (body)
//
// Budget rule (exact instruction accounting, plan-jit.md §3 rule 4):
//
//   - Budget is the number of guest instructions the code may still retire.
//     At every block boundary (every chained entry, every exit to Go) it is
//     exact: Budget on entry to Call minus Budget after the exit is the
//     number of guest instructions executed, however many linked blocks ran.
//   - A head charges the whole block (insns) up front. A block runs only when
//     Budget >= insns; otherwise it exits with ExitReasonBudget before
//     executing anything: Budget unchanged (the decremented value is never
//     stored), Op = Retired = 0 and Aux = the block's chained entry address
//     (which identifies the block also inside a linked chain). That holds
//     also when the path that would have been taken is shorter than Budget:
//     the Go side then retires the remaining Budget (< insns <=
//     MaxBlockInsns) instructions by other means, so it always makes
//     progress and must not re-enter the same block with the same Budget.
//   - Every way out of a block that retired fewer than insns instructions
//     gives the difference back before it leaves: stubs do it themselves
//     (EmitStub's refund, before the patch site, so also when linked); an
//     exit emitted with EmitExitImm/EmitExitReg must be preceded by
//     EmitRefund(insns - retired). Budget never goes negative that way
//     (Budget - insns >= 0 was checked, the refund only adds).
//   - Retired in an exit is the count retired by the exiting block alone (it
//     places the exit inside that block); the total is the Budget difference.
//
// The budget exit itself is emitted by EmitBudgetExit, which must be called
// once later in the same Asm, within 32 KiB of the head (TBNZ range; Finish
// reports a64.ErrRange otherwise).
func EmitHead(a *a64.Asm, l ExitLayout, insns uint32) (Head, error) {
	if err := l.Validate(); err != nil {
		return Head{}, err
	}
	if insns < 1 || insns > MaxBlockInsns {
		return Head{}, fmt.Errorf("jit: block instruction count %d out of range [1, %d]", insns, MaxBlockInsns)
	}
	h := Head{Entry: a.Offset(), chain: a.NewLabel(), budget: a.NewLabel()}
	a.MOV(StateReg, a64.X0)
	emitPinLoad(a, l)
	h.Chain = a.Offset()
	a.Bind(h.chain)
	a.LDR(ScratchReg, a64.Off(StateReg, int64(l.Budget)))
	a.SUBImm(ScratchReg, ScratchReg, uint64(insns))
	a.TBNZ(ScratchReg, 63, h.budget)
	a.STR(ScratchReg, a64.Off(StateReg, int64(l.Budget)))
	return h, nil
}

// EmitBudgetExit emits the out-of-line budget exit of h:
//
//	budgetExit: ADR X16, chain
//	            (EmitExitReg ExitReasonBudget, op 0, retired 0, aux X16:
//	            also the write-back of the pinned registers)
func EmitBudgetExit(a *a64.Asm, l ExitLayout, h Head) error {
	return emitBudgetExit(a, l, h, wbTail{})
}

// emitBudgetExit is EmitBudgetExit ending in t (see emitExitReg).
func emitBudgetExit(a *a64.Asm, l ExitLayout, h Head, t wbTail) error {
	a.Bind(h.budget)
	a.ADR(ScratchReg, h.chain)
	return emitExitReg(a, l, ExitReasonBudget, 0, 0, ScratchReg, t)
}

// StubRefundSize is the size in bytes of a non-empty refund sequence.
const StubRefundSize = 12

// EmitRefund gives insns guest instructions (at most MaxBlockInsns) back to
// the budget; it emits nothing for 0. A block exit that retired fewer
// instructions than its head charged runs it first (see EmitHead):
//
//	LDR X16, [X19, #Budget]
//	ADD X16, X16, #insns
//	STR X16, [X19, #Budget]
//
// It clobbers ScratchReg only (NZCV is preserved), so an exit aux held in
// ScratchReg must be computed after it.
func EmitRefund(a *a64.Asm, l ExitLayout, insns uint32) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if insns > MaxBlockInsns {
		return fmt.Errorf("jit: refund of %d instructions exceeds %d", insns, MaxBlockInsns)
	}
	if insns == 0 {
		return nil
	}
	a.LDR(ScratchReg, a64.Off(StateReg, int64(l.Budget)))
	a.ADDImm(ScratchReg, ScratchReg, uint64(insns))
	a.STR(ScratchReg, a64.Off(StateReg, int64(l.Budget)))
	return nil
}
