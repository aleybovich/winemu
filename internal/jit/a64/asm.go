package a64

import (
	"errors"
	"fmt"
)

// Asm appends arm64 instructions to a buffer.
//
// Error contract: an instruction method that gets an invalid operand
// combination (register of the wrong kind or size, immediate that cannot be
// encoded, offset out of range, foreign label, ...) emits nothing and records
// the error. The first error is sticky: every later call is a no-op and
// Finish returns it. Methods never panic on bad operands. Branch
// displacements are resolved by Finish, which also reports unbound labels
// and out-of-range displacements. Callers that want to avoid an error for
// data-dependent operands can test them first (AddSubImmOK, LogicalImm).
//
// An Asm is not safe for concurrent use. Labels are plain indices: a Label
// from another Asm is only detected when its index is out of range.
//
// Reset makes an Asm reusable for another piece of code without giving up
// the memory of its buffer, labels and fixups.
type Asm struct {
	buf    []uint32
	err    error
	labels []label
	fixups []fixup
}

// Label is a branch target created by NewLabel and bound once by Bind.
type Label int

type label struct {
	pos   int // instruction index, valid when bound
	bound bool
}

type fixKind uint8

const (
	fixImm26 fixKind = iota // B, BL
	fixImm19                // B.cond, CBZ, CBNZ
	fixImm14                // TBZ, TBNZ
	fixAdr                  // ADR (byte displacement, 21 bits)
)

type fixup struct {
	at    int
	label Label
	kind  fixKind
}

// Err returns the first recorded error, if any.
func (a *Asm) Err() error { return a.err }

// Reset empties a (instructions, labels, fixups and the sticky error) and
// keeps its allocated capacity. The slice returned by an earlier Finish
// aliases the buffer and is overwritten by what is emitted next: copy it
// first if it is still needed. Labels from before the Reset are invalid.
func (a *Asm) Reset() {
	a.buf, a.labels, a.fixups, a.err = a.buf[:0], a.labels[:0], a.fixups[:0], nil
}

// Len returns the number of instructions emitted so far.
func (a *Asm) Len() int { return len(a.buf) }

func (a *Asm) fail(op, format string, args ...any) {
	if a.err == nil {
		a.err = fmt.Errorf("a64: %s: %s", op, fmt.Sprintf(format, args...))
	}
}

func (a *Asm) emit(w uint32) {
	if a.err == nil {
		a.buf = append(a.buf, w)
	}
}

// Offset returns the byte offset of the next instruction from the start of
// the buffer (4 * Len).
func (a *Asm) Offset() int { return 4 * len(a.buf) }

// LabelOffset returns the byte offset l is bound to, and false when l is
// unknown or not bound yet.
func (a *Asm) LabelOffset(l Label) (int, bool) {
	if l < 0 || int(l) >= len(a.labels) || !a.labels[l].bound {
		return 0, false
	}
	return 4 * a.labels[l].pos, true
}

// Word emits a raw instruction word (for example one made by EncodeB).
func (a *Asm) Word(w uint32) { a.emit(w) }

// NewLabel returns a new unbound label.
func (a *Asm) NewLabel() Label {
	a.labels = append(a.labels, label{})
	return Label(len(a.labels) - 1)
}

// Bind binds l to the position of the next instruction. A label can be bound
// only once.
func (a *Asm) Bind(l Label) { a.bindAt(l, len(a.buf)) }

func (a *Asm) bindAt(l Label, pos int) {
	if a.err != nil {
		return
	}
	if l < 0 || int(l) >= len(a.labels) {
		a.fail("Bind", "unknown label %d", l)
		return
	}
	if a.labels[l].bound {
		a.fail("Bind", "label %d bound twice", l)
		return
	}
	a.labels[l] = label{pos: pos, bound: true}
}

// emitBranch emits w and records a fixup for its displacement field.
func (a *Asm) emitBranch(op string, w uint32, l Label, k fixKind) {
	if a.err != nil {
		return
	}
	if l < 0 || int(l) >= len(a.labels) {
		a.fail(op, "unknown label %d", l)
		return
	}
	a.fixups = append(a.fixups, fixup{at: len(a.buf), label: l, kind: k})
	a.emit(w)
}

// ErrUnbound is wrapped by the Finish error for a label that is referenced
// but never bound.
var ErrUnbound = errors.New("unbound label")

// ErrRange is wrapped by the Finish error for a displacement out of range.
var ErrRange = errors.New("displacement out of range")

// Finish resolves all label references and returns the instruction words.
// It returns the first recorded error, an error wrapping ErrUnbound for a
// referenced label that was never bound, or one wrapping ErrRange for a
// displacement that does not fit its field. The returned slice aliases the
// buffer.
func (a *Asm) Finish() ([]uint32, error) {
	if a.err != nil {
		return nil, a.err
	}
	for _, f := range a.fixups {
		lb := a.labels[f.label]
		if !lb.bound {
			return nil, fmt.Errorf("a64: label %d: %w", f.label, ErrUnbound)
		}
		d := int64(lb.pos - f.at) // in instructions
		w := a.buf[f.at]
		switch f.kind {
		case fixImm26:
			if d < -(1<<25) || d >= 1<<25 {
				return nil, a.rangeErr(f, d*4, "±128 MiB")
			}
			w = w&^0x03ffffff | uint32(d)&0x03ffffff
		case fixImm19:
			if d < -(1<<18) || d >= 1<<18 {
				return nil, a.rangeErr(f, d*4, "±1 MiB")
			}
			w = w&^(0x7ffff<<5) | (uint32(d)&0x7ffff)<<5
		case fixImm14:
			if d < -(1<<13) || d >= 1<<13 {
				return nil, a.rangeErr(f, d*4, "±32 KiB")
			}
			w = w&^(0x3fff<<5) | (uint32(d)&0x3fff)<<5
		case fixAdr:
			b := d * 4
			if b < -(1<<20) || b >= 1<<20 {
				return nil, a.rangeErr(f, b, "±1 MiB")
			}
			w = w&^(3<<29|0x7ffff<<5) | (uint32(b)&3)<<29 | (uint32(b>>2)&0x7ffff)<<5
		}
		a.buf[f.at] = w
	}
	return a.buf, nil
}

func (a *Asm) rangeErr(f fixup, bytes int64, lim string) error {
	return fmt.Errorf("a64: instruction %d to label %d: %d bytes exceeds %s: %w", f.at, f.label, bytes, lim, ErrRange)
}

// Operand checks. Each reports through a.fail and returns false on error.

// gp: a general register where number 31 is the zero register.
func (a *Asm) gp(op string, rs ...Reg) bool {
	for _, r := range rs {
		if !r.valid() || r.isSP() {
			a.fail(op, "%v: want a general register or zero register, not SP", r)
			return false
		}
	}
	return true
}

// gpsp: a general register where number 31 is SP (the zero register is not
// encodable).
func (a *Asm) gpsp(op string, rs ...Reg) bool {
	for _, r := range rs {
		if !r.valid() || r.isZR() {
			a.fail(op, "%v: want a general register or SP, not the zero register", r)
			return false
		}
	}
	return true
}

// same: all registers have the size of the first.
func (a *Asm) same(op string, rs ...Reg) bool {
	for _, r := range rs[1:] {
		if r.Is32() != rs[0].Is32() {
			a.fail(op, "register size mismatch: %v and %v", rs[0], r)
			return false
		}
	}
	return true
}

func (a *Asm) is64(op string, rs ...Reg) bool {
	for _, r := range rs {
		if r.Is32() {
			a.fail(op, "%v: want a 64-bit register", r)
			return false
		}
	}
	return true
}

func (a *Asm) is32(op string, rs ...Reg) bool {
	for _, r := range rs {
		if !r.Is32() {
			a.fail(op, "%v: want a 32-bit register", r)
			return false
		}
	}
	return true
}

func (a *Asm) cond(op string, c Cond) bool {
	if c > NV {
		a.fail(op, "invalid condition %v", c)
		return false
	}
	return true
}

// sf returns the size bit (bit 31) for r.
func sf(r Reg) uint32 {
	if r.Is32() {
		return 0
	}
	return 1 << 31
}

func zr(like Reg) Reg {
	if like.Is32() {
		return WZR
	}
	return XZR
}
