package win

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

const ctxBase = 0x100000 // CONTEXT_AMD64

// spinThread is a suspended thread that is in "jmp $".
func spinThread(h *testEmu) (*Thread, uint64) {
	p := h.call(dK32, "VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
	h.write(p, []byte{0xEB, 0xFE})
	th := h.call(dK32, "CreateThread", 0, 0, p, 0, 0, 0)
	h.call(dK32, "Sleep", 20)
	h.call(dK32, "SuspendThread", th)
	t := h.E.threadOf(th)
	if t.CPU.RIP != p {
		h.t.Fatalf("at %#x", t.CPU.RIP)
	}
	return t, th
}

// The ContextFlags name the parts GetThreadContext fills and SetThreadContext
// sets.
func TestThreadContextParts(t *testing.T) {
	const eflags = 0x244 // what the CPU has: 2 always
	fields := []struct {
		off, size uint64
		part      uint32
	}{
		{0, 0x30, 0}, {ctxMxcsr, 4, ctxFloatingPoint}, {0x38, 2, ctxControl}, {0x3A, 8, ctxSegments}, {0x42, 2, ctxControl},
		{ctxEFlags, 4, ctxControl}, {0x48, 0x30, 0x10}, {ctxRegs, 0x20, ctxInteger}, {ctxRegs + 0x20, 8, ctxControl},
		{ctxRegs + 0x28, 0x58, ctxInteger}, {ctxRip, 8, ctxControl}, {ctxFlt, 0x200, ctxFloatingPoint}, {0x300, 0x1D0, 0},
	}
	for _, get := range []struct {
		dll, get, set string
		ok            uint64
	}{{dK32, "GetThreadContext", "SetThreadContext", 1}, {dNt, "NtGetContextThread", "NtSetContextThread", 0}} {
		for _, flags := range []uint32{0, ctxBase | 1, ctxBase | 2, ctxBase | 4, ctxBase | 8, ctxBase | 0x10, ctxBase | 3, ctxBase | 0xB, ctxBase | 0x1F, 0x1F, 0x20000000 | ctxBase | 9} {
			t.Run(fmt.Sprintf("%s %#x", get.get, flags), func(t *testing.T) {
				h := newTestEmu(t)
				h.E.proc.markStarted() // ResumeThread must not start the process a second time
				th, hnd := spinThread(h)
				c := th.CPU
				for i := range c.R {
					if i != cpu.RSP {
						c.R[i] = 0x1111111111111111 * uint64(i+1)
					}
				}
				for i := range c.X {
					c.X[i].SetQ(0, uint64(0x1000+i))
				}
				c.MXCSR, c.FPU.CW = 0x1F80, 0x27F
				before := *c
				has := func(part uint32) bool { return flags&ctxBase != 0 && flags&part != 0 }

				ctx := h.alloc(ctxSize)
				fill := bytes.Repeat([]byte{0xA5}, ctxSize)
				h.write(ctx, fill)
				h.w32(ctx+ctxFlagsOff, flags)
				if r := h.call(get.dll, get.get, hnd, ctx); r != get.ok {
					t.Fatalf("get: %#x", r)
				}
				if h.r32(ctx+ctxFlagsOff) != flags {
					t.Fatalf("flags %#x", h.r32(ctx+ctxFlagsOff))
				}
				for _, f := range fields {
					b := h.read(ctx+f.off, int(f.size))
					if kept := bytes.Equal(b, fill[:f.size]); kept == has(f.part) {
						t.Errorf("field %#x: kept %v", f.off, kept)
					}
				}
				if has(ctxControl) && (h.r64(ctx+ctxRip) != c.RIP || h.r64(ctx+ctxRegs+8*cpu.RSP) != c.R[cpu.RSP] || h.r32(ctx+ctxEFlags) != uint32(c.Flags)) {
					t.Error("control part")
				}
				if has(ctxInteger) && (h.r64(ctx+ctxRegs) != c.R[0] || h.r64(ctx+ctxRegs+120) != c.R[15]) {
					t.Error("integer part")
				}
				if has(ctxFloatingPoint) && (h.r64(ctx+ctxXmm+0xF0) != 0x100F || h.r32(ctx+ctxMxcsr) != 0x1F80 || h.r32(ctx+ctxFlt+0x18) != 0x1F80) {
					t.Error("floating-point part")
				}

				for i := range 16 {
					h.w64(ctx+ctxRegs+uint64(8*i), uint64(0x5000+i))
					h.w64(ctx+ctxXmm+uint64(16*i), uint64(0x6000+i))
				}
				rip := h.call(dK32, "VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
				h.write(rip, []byte{0xEB, 0xFE})
				h.w64(ctx+ctxRegs+8*cpu.RSP, th.StackBase-0x800)
				h.w64(ctx+ctxRip, rip)
				h.w32(ctx+ctxEFlags, eflags)
				h.w32(ctx+ctxMxcsr, 0x3F80)
				h.w16(ctx+ctxFlt, 0x37F)
				if r := h.call(get.dll, get.set, hnd, ctx); r != get.ok {
					t.Fatalf("set: %#x", r)
				}
				want := before
				if has(ctxControl) {
					want.RIP, want.Flags, want.R[cpu.RSP] = rip, eflags|2, th.StackBase-0x800
				}
				if has(ctxInteger) {
					for i := range 16 {
						if i != cpu.RSP {
							want.R[i] = uint64(0x5000 + i)
						}
					}
				}
				if has(ctxFloatingPoint) {
					want.MXCSR, want.FPU.CW = 0x3F80, 0x37F
					for i := range 16 {
						want.X[i].SetQ(0, uint64(0x6000+i))
					}
				}
				if c.R != want.R || c.RIP != want.RIP || c.Flags&^0x200 != want.Flags&^0x200 {
					t.Errorf("registers\n%x %#x %#x, want\n%x %#x %#x", c.R, c.RIP, c.Flags, want.R, want.RIP, want.Flags)
				}
				if c.MXCSR != want.MXCSR || c.FPU.CW != want.FPU.CW {
					t.Errorf("MXCSR %#x, CW %#x", c.MXCSR, c.FPU.CW)
				}
				for i := range 16 {
					if c.X[i].Q(0) != want.X[i].Q(0) {
						t.Errorf("xmm%d %#x", i, c.X[i].Q(0))
					}
				}
				h.call(dK32, "ResumeThread", hnd)
				h.call(dK32, "Sleep", 5)
				if c.RIP != want.RIP {
					t.Errorf("runs at %#x", c.RIP)
				}
			})
		}
	}
}

// A waiting thread that is sent somewhere else is out of its wait.
func TestSetThreadContextInWait(t *testing.T) {
	h := newTestEmu(t)
	h.E.proc.markStarted() // ResumeThread must not start the process a second time
	ev := h.call(dK32, "CreateEventW", 0, 0, 0, 0)
	th, _ := h.guestThread("WaitForSingleObject", ev, infinite)
	done := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	never := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	// waits 20 ms for what does not come, then sets the event
	res := h.alloc(8)
	code := callThen(h, procAddr(h, dK32, "WaitForSingleObject"), res, procAddr(h, dK32, "SetEvent"), done, never, 20)
	ctx := h.alloc(ctxSize)
	h.call(dK32, "SuspendThread", th)
	h.w32(ctx+ctxFlagsOff, ctxBase|ctxControl)
	h.call(dK32, "GetThreadContext", th, ctx)
	h.w64(ctx+ctxRip, code)
	rsp := (h.r64(ctx+ctxRegs+8*cpu.RSP)-0x200)&^15 - 8
	h.w64(rsp, procAddr(h, dK32, "ExitThread"))
	h.w64(ctx+ctxRegs+8*cpu.RSP, rsp)
	h.call(dK32, "SetThreadContext", th, ctx)
	h.call(dK32, "ResumeThread", th)
	if r := h.call(dK32, "WaitForSingleObject", done, 5000); r != 0 || h.r64(res) != 258 {
		t.Fatalf("wait %#x, its wait %#x", r, h.r64(res))
	}
}

// foreignStack is a function that raises an exception (code 0xE0000001, or
// reads from 0x10) with its stack at rsp, and then goes back to its own stack
// and returns.
func foreignStack(m *modTest, rsp uint64, raise bool) uint64 {
	imm := func(op string, v uint64) []byte { return binary.LittleEndian.AppendUint64([]byte(op), v) }
	code := slices.Concat([]byte{0x53, 0x48, 0x89, 0xE3}, imm("\x48\xBC", rsp)) // push rbx; mov rbx, rsp; mov rsp, ...
	if raise {
		code = slices.Concat(code, []byte{0xB9, 1, 0, 0, 0xE0, 0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9},
			imm("\x48\xB8", m.export(dK32, "RaiseException")), []byte{0xFF, 0xD0})
	} else {
		code = append(code, 0x8B, 4, 0x25, 0x10, 0, 0, 0) // mov eax, [0x10]
	}
	return m.code(append(code, 0x48, 0x89, 0xDC, 0x5B, 0xC3)) // mov rsp, rbx; pop rbx; ret
}

// The stack below an exception is used sparingly: a program whose stacks are
// small (Go's goroutines) leaves 4096 bytes for it and its handler.
func TestExceptionStackUse(t *testing.T) {
	const size, at, room = 0x10000, 0x8000, 0xA00
	for _, raise := range []bool{false, true} {
		m := newModTest(t)
		e := m.h.E
		stk := m.call("VirtualAlloc", 0, size, 0x3000, 4)
		m.h.write(stk, bytes.Repeat([]byte{0xA5}, size))
		var rsp uint64
		m.call("AddVectoredExceptionHandler", 1, e.stub("test", "veh", func(e *Emu) uint64 {
			rsp = e.Cur.CPU.R[cpu.RSP]
			ctx := e.Mem.R64(e.Arg(0) + 8)
			if !raise {
				e.Mem.W64(ctx+ctxRip, e.Mem.R64(ctx+ctxRip)+7)
			}
			return 0xFFFFFFFF
		}))
		th := m.call("CreateThread", 0, 0, foreignStack(m, stk+at, raise), 0, 0, 0)
		if r := m.call("WaitForSingleObject", th, 5000); r != 0 {
			t.Fatalf("wait %#x", r)
		}
		if rsp < stk+at-room || rsp >= stk+at {
			t.Errorf("raise %v: the handler's stack is at -%#x", raise, stk+at-rsp)
		}
		b := m.h.read(stk, at)
		for i, v := range b[:at-room] {
			if v != 0xA5 {
				t.Errorf("raise %v: memory at -%#x changed", raise, at-i)
				break
			}
		}
	}
}

// Vectored continue handlers are called too if no handler took the exception,
// unless that went through to the filter at the base of the thread, which ends
// the process. What they return changes nothing. (Go's runtime prints what
// went wrong in the last one.)
func TestContinueHandlersUnhandled(t *testing.T) {
	for _, c := range []struct {
		name    string
		foreign bool
		raise   bool
		ret     uint32
		want    string
		code    uint32
	}{
		{"own stack", false, true, 0, "v filter", 0xE0000001},
		{"other stack", true, true, 0, "v c1 c2", 0xE0000001},
		{"other stack, fault", true, false, 0, "v c1 c2", 0xC0000005},
		{"other stack, continue", true, true, 0xFFFFFFFF, "v c1", 0xE0000001},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			var log []string
			handler := func(name string, ret uint32) uint64 {
				return m.h.E.stub("test", name, func(e *Emu) uint64 { log = append(log, name); return uint64(ret) })
			}
			code := m.run(func() {
				m.api(dK32, "AddVectoredExceptionHandler", 1, handler("v", 0))
				m.api(dK32, "AddVectoredContinueHandler", 0, handler("c1", c.ret))
				m.api(dK32, "AddVectoredContinueHandler", 0, handler("c2", 0))
				m.api(dK32, "SetUnhandledExceptionFilter", handler("filter", 0))
				if c.foreign {
					stk := m.api(dK32, "VirtualAlloc", 0, 0x10000, 0x3000, 4)
					m.h.E.CallGuest(foreignStack(m, stk+0x8000, c.raise))
				} else {
					m.api(dK32, "RaiseException", 0xE0000001, 0, 0, 0)
				}
			})
			if got := strings.Join(log, " "); got != c.want || code != c.code {
				t.Errorf("%q, code %#x, want %q, %#x", got, code, c.want, c.code)
			}
			if !strings.Contains(readErr(m.h), "unhandled exception") {
				t.Error("no message")
			}
		})
	}
}
