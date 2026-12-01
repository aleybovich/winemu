package win

import (
	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// Thread stacks (docs/engine.md "Thread stacks"). A stack is one reservation,
// committed as a whole when it is made except for its lowest part:
//
//	DeallocationStack              the allocation base (TEB+0x1478)
//	+0       one page that is never committed
//	+0x1000  the guard area: the stack guarantee (SetThreadStackGuarantee)
//	         plus a page, at least stackGuardMin; not committed while armed
//	StackLimit                     the lowest committed page (TEB+0x10)
//	...                            committed, read/write
//	StackBase                      the end of the reservation (TEB+0x08)
//
// An access to the guard area faults as every uncommitted page does. Windows
// keeps a PAGE_GUARD page below the committed part and grows that part on
// touch; committing the whole stack at once gives the same addresses a guest
// can use, keeps StackLimit constant (what __chkstk compares with: it probes
// only below it, into the guard area) and leaves all but the lowest 64 KiB
// of a stack in fully committed chunks. What the guest sees of the growth is
// its end, and that is kept: the fault in the guard area commits the area
// (the guard is disarmed, StackLimit = DeallocationStack + 0x1000) and is
// raised as STATUS_STACK_OVERFLOW, whose handlers run on the area;
// _resetstkoflw arms it again. With the guard disarmed the stack ends at the
// page that is never committed: there is no room to dispatch a fault there,
// and the process ends with STATUS_STACK_OVERFLOW (checkDispatch).
const (
	stackHardPage = 0x1000
	stackGuardMin = 0x2000 // the two guard pages of x64 Windows

	stackSizeIsReservation = 0x10000 // STACK_SIZE_PARAM_IS_A_RESERVATION
)

// stackGuard is the size of the guard area for a stack guarantee.
func stackGuard(guarantee uint64) uint64 { return max(stackGuardMin, guarantee+0x1000) }

// stackReserve is the reservation of a stack for a CreateThread or
// CreateFiberEx size: size bytes when it is a reservation (at least one
// allocation unit), else the image's default (SizeOfStackReserve), or the
// next MiB that holds a larger commit size and the guard area.
func (e *Emu) stackReserve(size uint64, reservation bool) uint64 {
	def := max(e.stackDefault, 1<<20)
	switch {
	case size == 0:
		return def
	case reservation:
		return (size + 0xFFFF) &^ 0xFFFF
	case size+stackHardPage+stackGuardMin > def:
		return (size + stackHardPage + stackGuardMin + 0xFFFFF) &^ 0xFFFFF
	}
	return def
}

// allocStack reserves a stack of reserve bytes (a multiple of 64 KiB) with
// an armed guard area for guarantee; limit is its lowest committed page.
func (e *Emu) allocStack(reserve, guarantee uint64, name string) (r *mem.Region, limit uint64, err error) {
	low := stackHardPage + stackGuard(guarantee)
	reserve = max(reserve, (low+0x1000+0xFFFF)&^0xFFFF)
	r, err = e.Mem.Alloc(reserve, mem.PageReadWrite, mem.MemPrivate, name)
	if err != nil {
		return nil, 0, err
	}
	e.Mem.SetCommitted(r, r.Base, low, false)
	return r, r.Base + low, nil
}

// stackRegion returns the reservation of t's current stack (a fiber's while
// one runs) when t.StackLimit lies in it above the page that is never
// committed, and that page's end.
func (e *Emu) stackRegion(t *Thread) (r *mem.Region, hard uint64) {
	alloc := e.Mem.R64(t.TEB + tebDeallocStack)
	r = e.Mem.FindRegion(alloc)
	if r == nil || r.Base != alloc || t.StackLimit < alloc+stackHardPage || t.StackLimit > r.Base+r.Size {
		return nil, 0
	}
	return r, alloc + stackHardPage
}

// setStackLimit moves the lowest committed page of t's current stack to
// limit, committing or decommitting the pages between.
func (e *Emu) setStackLimit(t *Thread, r *mem.Region, limit uint64) {
	if limit < t.StackLimit {
		e.Mem.SetCommitted(r, limit, t.StackLimit-limit, true)
	} else {
		e.Mem.SetCommitted(r, t.StackLimit, limit-t.StackLimit, false)
	}
	t.StackLimit = limit
	e.Mem.W64(t.TEB+0x10, limit)
}

// stackOverflow makes g the STATUS_STACK_OVERFLOW Windows raises when the
// guard area of the current thread's stack is reached while it is armed: by
// the access that faulted there (g is its access violation), or by the
// dispatch of g itself, whose records and first handler need the stack down
// to need. The area is committed for the handlers; the guard stays disarmed
// until _resetstkoflw.
func (e *Emu) stackOverflow(g *guestException, need uint64) {
	t := e.Cur
	r, hard := e.stackRegion(t)
	if r == nil || t.StackLimit == hard {
		return
	}
	rsp := g.ctx.R[cpu.RSP]
	fault := g.code == cpu.ExcAccessViolation && g.recPtr == 0 && len(g.params) >= 2 &&
		g.params[1] >= hard && g.params[1] < t.StackLimit
	if !fault && (rsp < hard || rsp > t.StackBase || need >= t.StackLimit) {
		return
	}
	e.setStackLimit(t, r, hard)
	if !fault {
		g.params, g.addr = nil, g.ctx.Rip
	}
	g.code, g.flags, g.recPtr, g.msg = excStackOverflow, 0, 0, ""
}

// resetStackOverflow is _resetstkoflw: it arms the guard of the current
// stack again, which the stack pointer must be above.
func (e *Emu) resetStackOverflow() bool {
	t := e.Cur
	r, hard := e.stackRegion(t)
	if r == nil {
		return false
	}
	limit := hard + stackGuard(t.stackGuarantee)
	if t.StackLimit >= limit {
		return true // armed
	}
	if t.CPU.R[cpu.RSP] < limit+0x1000 || limit >= r.Base+r.Size {
		return false
	}
	e.setStackLimit(t, r, limit)
	return true
}

// setStackGuarantee is SetThreadStackGuarantee: the guarantee only grows,
// and with it the guard area of the current stack when it is armed.
func (e *Emu) setStackGuarantee(p uint64) uint64 {
	if p == 0 {
		return 1 // as before: nothing to set, nothing to report
	}
	t := e.Cur
	prev := t.stackGuarantee
	want := (uint64(e.Mem.R32(p)) + 0xFFF) &^ 0xFFF
	if want > prev {
		r, hard := e.stackRegion(t)
		if r == nil {
			return e.fail(errInvalidParameter)
		}
		if limit := hard + stackGuard(want); t.StackLimit != hard && limit > t.StackLimit {
			if t.CPU.R[cpu.RSP] < limit+0x1000 || limit >= r.Base+r.Size {
				return e.fail(errInvalidParameter)
			}
			e.setStackLimit(t, r, limit)
		}
		t.stackGuarantee = want
	}
	e.Mem.W32(p, uint32(prev))
	return 1
}
