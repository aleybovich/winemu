package jit

import (
	"fmt"
	"sync/atomic"
	"unsafe"

	"winemu/internal/jit/a64"
)

// Patchable exit stubs (plan-jit.md §3 rules 2 and 9).
//
// Layout, StubSize = 40 bytes, 10 words, emitted by EmitStub, plus
// w = ExitLayout.WriteBackSize() bytes of write-back of the pinned registers
// (StubSizeOf):
//
//	+0    NOP                      patch site; linked: B target
//	+4    ADR  X16, stub+0
//	+8    (STP/STR of every pinned register, w bytes)
//	+8+w  STR  X16, [X19, #Aux]
//	+12+w MOVZ W16, #ExitReasonStub
//	+16+w STR  W16, [X19, #Reason]
//	+20+w MOVZ W16, #op
//	+24+w STR  W16, [X19, #Op]
//	+28+w MOVZ W16, #retired
//	+32+w STR  W16, [X19, #Retired]
//	+36+w RET
//
// The write-back follows the ADR so that the two-word signature (patch site,
// ADR X16 of itself) is that of a stub without pins; a linked stub branches
// away at +0, before it: the pinned registers stay live into the target.
//
// A stub of an exit that retires fewer instructions than the block head
// charged is preceded by a refund (EmitRefund, StubRefundSize bytes), which
// runs whether the stub is linked or not; the stub's address (patch site,
// Aux) is the word after it. See the budget rule at EmitHead.
//
// Unlinked, the stub exits with ExitReasonStub and Aux = its own address,
// which the Go side maps to the stub's record (successor guest RIP, ...).
// Linked, the first word is B to the target's chained entry (Head.Chain),
// so StateReg is already set and the target's budget check bounds the chain.
//
// Concurrency: Link and Unlink change only the first word, with one aligned
// 32-bit store (atomic.StoreUint32), between NOP and B or B and B. The Arm
// ARM ("Concurrent modification and execution of instructions", B2.2.5 in
// DDI 0487 ka; B2.6.5 in older issues) allows concurrent modification without
// synchronisation when both the old and the new instruction are among B, BL,
// NOP, BRK, SVC, HVC, SMC and ISB: another PE then executes either the old or
// the new instruction. Any other pair (e.g. patching the ADR) could execute
// as anything, which is why the patch site is a NOP and not the first exit
// instruction. The rest of the stub never changes. Another PE may keep
// executing the old instruction until it executes a context synchronisation
// event; Unlink therefore does not guarantee that no thread still enters the
// old target (freeing that code needs a separate quiescence argument).
//
// Inside an assembled block with pinned registers (AssembleBlock, the
// translator) the stub carries no write-back and no RET: it is StubSize
// bytes for every layout, its last word is B to the block's shared
// write-back tail (wbTail, exit.go), and the first two words are the same:
//
//	+0    NOP                      patch site; linked: B target
//	+4    ADR  X16, stub+0
//	+8    STR  X16, [X19, #Aux]
//	+12   MOVZ W16, #ExitReasonStub ... (the three fields as above)
//	+36   B    tail                (STP/STR of every pinned register; RET)
//
// The stub must be reached with the flags and every guest register that is
// not pinned already in the state block; the pinned registers it writes back
// itself (unlinked) or carries into the target (linked).

// StubSize is the size in bytes of a stub emitted by EmitStub for a layout
// without pins.
const StubSize = 40

// StubSizeOf is the size in bytes of a stub emitted by EmitStub for l.
func StubSizeOf(l ExitLayout) int { return StubSize + l.WriteBackSize() }

// MaxStubField is the largest op or retired value a stub can carry (MOVZ).
const MaxStubField = 0xffff

var stubNOP, stubADR = func() (uint32, uint32) {
	var a a64.Asm
	l := a.NewLabel()
	a.Bind(l)
	a.NOP()
	a.ADR(ScratchReg, l)
	w, err := a.Finish()
	if err != nil {
		panic(err)
	}
	return w[0], w[1]
}()

const (
	bMask = 0xfc000000
	bOp   = 0x14000000
)

// EmitStub emits an unlinked stub that exits with op and retired (at most
// MaxStubField each), preceded by a refund of refund instructions to the
// budget when refund != 0 (the block's charge minus retired; see EmitHead).
// Code enters the stub at the offset a had on the call (the refund, if any);
// the result is the byte offset of the patch site, the stub's address for
// Link/Unlink and its exit's Aux, StubSizeOf(l) bytes before the end.
func EmitStub(a *a64.Asm, l ExitLayout, op, retired, refund uint32) (int, error) {
	return emitStub(a, l, op, retired, refund, wbTail{})
}

// emitStub is EmitStub ending in t: with a shared tail the stub is StubSize
// bytes, without write-back, and ends in B t.l instead of RET.
func emitStub(a *a64.Asm, l ExitLayout, op, retired, refund uint32, t wbTail) (int, error) {
	if op > MaxStubField || retired > MaxStubField {
		return 0, fmt.Errorf("jit: stub op %d / retired %d exceeds %d", op, retired, MaxStubField)
	}
	if err := EmitRefund(a, l, refund); err != nil {
		return 0, err
	}
	off := a.Offset()
	self := a.NewLabel()
	a.Bind(self)
	a.NOP()
	a.ADR(ScratchReg, self)
	want := StubSize
	if !t.shared {
		emitWriteBack(a, l)
		want = StubSizeOf(l)
	}
	a.STR(ScratchReg, a64.Off(StateReg, int64(l.Aux)))
	w := ScratchReg.W()
	for _, f := range [...]struct {
		v   uint32
		off int32
	}{{ExitReasonStub, l.Reason}, {op, l.Op}, {retired, l.Retired}} {
		a.MOVZ(w, uint16(f.v), 0)
		a.STR(w, a64.Off(StateReg, int64(f.off)))
	}
	if t.shared {
		a.B(t.l)
	} else {
		a.RET()
	}
	if err := a.Err(); err != nil {
		return 0, err
	}
	if n := a.Offset() - off; n != want {
		return 0, fmt.Errorf("jit: stub is %d bytes, want %d", n, want)
	}
	return off, nil
}

// Link patches the stub at stub (an address returned for a stub of this
// arena) into a direct branch to target, which must be the chained entry
// (Head.Chain, Block.Chain) of a block in this arena: a 4-byte aligned
// allocated address holding a head's budget load. A Call entry, a stub or
// any other code is rejected (a Call entry would reload StateReg from a dead
// X0). It fails, and leaves the stub unchanged, also when target is out of B
// range (±128 MiB) or when stub is not a stub of this arena. Safe while
// other threads execute the stub (see the comment at the top of this file).
func (a *Arena) Link(stub, target uintptr) error {
	if w0, w1, ok := a.words2(target); !ok || w0&^imm12Field != headLDR || w1&^imm12Field != headSUB {
		return fmt.Errorf("jit: link %#x: target %#x is not a chained block entry in the arena", stub, target)
	}
	w, err := a64.EncodeB(int64(target) - int64(stub))
	if err != nil {
		return fmt.Errorf("jit: link %#x to %#x: %w", stub, target, err)
	}
	return a.patchStub(stub, w)
}

// headLDR and headSUB are the first two words of a chained entry, LDR X16,
// [X19, #Budget] and SUB X16, X16, #insns, without their immediate fields
// (imm12, bits 10..21). The pair tells a head from a stub's refund, which
// starts with the same load but continues with ADD.
var headLDR, headSUB = func() (uint32, uint32) {
	var a a64.Asm
	a.LDR(ScratchReg, a64.Off(StateReg, 0))
	a.SUBImm(ScratchReg, ScratchReg, 1)
	w, err := a.Finish()
	if err != nil {
		panic(err)
	}
	return w[0], w[1] &^ imm12Field
}()

const imm12Field = 0xfff << 10

// words2 reads the two instructions at addr; ok is false when addr is not
// an aligned address with 8 bytes of allocated space.
func (a *Arena) words2(addr uintptr) (w0, w1 uint32, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if addr%4 != 0 || !a.allocatedLocked(addr, 8) {
		return 0, 0, false
	}
	o := addr - a.base
	return load32(a.mem[o:]), load32(a.mem[o+4:]), true
}

// Unlink restores the stub at stub to its unlinked state (a normal exit).
func (a *Arena) Unlink(stub uintptr) error { return a.patchStub(stub, stubNOP) }

// StubTarget reports the branch target of a linked stub, and linked = false
// for an unlinked one.
func (a *Arena) StubTarget(stub uintptr) (target uintptr, linked bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if stub%4 != 0 || !a.allocatedLocked(stub, 8) {
		return 0, false, fmt.Errorf("jit: %#x is not a stub address in the arena", stub)
	}
	o := stub - a.base
	w0, w1 := load32(a.mem[o:]), load32(a.mem[o+4:])
	if !isStub(w0, w1) {
		return 0, false, fmt.Errorf("jit: no exit stub at %#x", stub)
	}
	if w0 == stubNOP {
		return 0, false, nil
	}
	disp := int64(int32(w0<<6)>>6) * 4
	return uintptr(int64(stub) + disp), true, nil
}

func (a *Arena) patchStub(stub uintptr, w uint32) error {
	if stub%4 != 0 {
		return fmt.Errorf("jit: stub address %#x not aligned", stub)
	}
	var bad error
	err := a.Write(stub, 8, func(b []byte) {
		if !isStub(load32(b), load32(b[4:])) {
			bad = fmt.Errorf("jit: no exit stub at %#x", stub)
			return
		}
		// One aligned 32-bit store: never torn for a concurrent fetch.
		atomic.StoreUint32((*uint32)(unsafe.Pointer(&b[0])), w)
	})
	if err != nil {
		return fmt.Errorf("jit: patch stub: %w", err)
	}
	return bad
}

func isStub(w0, w1 uint32) bool {
	return w1 == stubADR && (w0 == stubNOP || w0&bMask == bOp)
}

func load32(b []byte) uint32 { return atomic.LoadUint32((*uint32)(unsafe.Pointer(&b[0]))) }
