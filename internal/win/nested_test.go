package win

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// Guest code that runs inside an API call that waits, or on a thread that has
// a state of its own.

// callAndSet is a function that calls fn(args...) with room for stack arguments,
// stores the result at res and calls then(arg).
func callThen(h *testEmu, fn, res, then, arg uint64, args ...uint64) uint64 {
	imm := func(op string, v uint64) []byte { return binary.LittleEndian.AppendUint64([]byte(op), v) }
	code := []byte{0x48, 0x83, 0xEC, 0x58} // sub rsp, 58h
	for i, v := range args {
		if i < 4 {
			code = append(code, imm([]string{"\x48\xB9", "\x48\xBA", "\x49\xB8", "\x49\xB9"}[i], v)...)
		} else {
			code = append(append(code, imm("\x48\xB8", v)...), 0x48, 0x89, 0x44, 0x24, byte(8*i))
		}
	}
	code = append(append(code, imm("\x48\xB8", fn)...), 0xFF, 0xD0)
	code = append(append(code, imm("\x48\xB9", res)...), 0x48, 0x89, 0x01) // mov [res], rax
	code = append(code, imm("\x48\xB9", arg)...)
	code = append(append(code, imm("\x48\xB8", then)...), 0xFF, 0xD0)
	code = append(code, 0xB8, 1, 0, 0, 0, 0x48, 0x83, 0xC4, 0x58, 0xC3) // return 1
	p := h.call(dK32, "VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
	h.write(p, code)
	return p
}

// A pool callback may call what keeps a state while it waits.
func TestPoolCallbackWaits(t *testing.T) {
	const name = `\\.\pipe\nest`
	// a server that answers each message with "pong"
	serve := func(h *testEmu) (server uint64) {
		server = h.call(dK32, "CreateNamedPipeW", h.wstr(name), 3, 6, 255, 64, 64, 0, 0)
		if server == invalidHandle {
			t.Fatalf("CreateNamedPipe: %d", h.lastError())
		}
		return server
	}
	answer := func(h *testEmu, server uint64) {
		t.Helper()
		h.call(dK32, "ConnectNamedPipe", server, 0)
		buf, n := h.alloc(64), h.alloc(8)
		if h.call(dK32, "ReadFile", server, buf, 64, n, 0) != 1 || string(h.read(buf, 4)) != "ping" {
			t.Fatalf("ReadFile: %d", h.lastError())
		}
		h.call(dK32, "Sleep", 20)
		h.call(dK32, "WriteFile", server, h.astr("pong"), 4, n, 0)
	}
	for _, c := range []struct {
		name string
		call func(h *testEmu) (fn uint64, args []uint64, during func(), want uint64)
	}{
		{"system", func(h *testEmu) (uint64, []uint64, func(), uint64) {
			return procAddr(h, dUcrt, "system"), []uint64{h.astr("exit 7")}, nil, 7
		}},
		{"_pclose", func(h *testEmu) (uint64, []uint64, func(), uint64) {
			p := h.call(dUcrt, "_popen", h.astr("exit 5"), h.astr("r"))
			return procAddr(h, dUcrt, "_pclose"), []uint64{p}, nil, 5
		}},
		{"TransactNamedPipe", func(h *testEmu) (uint64, []uint64, func(), uint64) {
			s := serve(h)
			c := h.call(dK32, "CreateFileW", h.wstr(name), genericRead|genericWrite, 0, 0, 3, 0, 0)
			mode := h.alloc(8)
			h.w32(mode, 2)
			if h.call(dK32, "SetNamedPipeHandleState", c, mode, 0, 0) != 1 {
				t.Fatal("SetNamedPipeHandleState")
			}
			return procAddr(h, dK32, "TransactNamedPipe"), []uint64{c, h.astr("ping"), 4, h.alloc(64), 64, h.alloc(8), 0}, func() { answer(h, s) }, 1
		}},
		{"CallNamedPipe", func(h *testEmu) (uint64, []uint64, func(), uint64) {
			s := serve(h)
			return procAddr(h, dK32, "CallNamedPipeW"), []uint64{h.wstr(name), h.astr("ping"), 4, h.alloc(64), 64, h.alloc(8), 5000}, func() { answer(h, s) }, 1
		}},
	} {
		for _, how := range []string{"work", "wait", "timer"} {
			t.Run(c.name+" "+how, func(t *testing.T) {
				h := newTestEmu(t)
				h.E.proc.markStarted()
				fn, args, during, want := c.call(h)
				res, done := h.alloc(16), h.call(dK32, "CreateEventW", 0, 0, 0, 0)
				h.w64(res, 99)
				cb := callThen(h, fn, res, procAddr(h, dK32, "SetEvent"), done, args...)
				switch how {
				case "work":
					h.call(dK32, "QueueUserWorkItem", cb, 0, 0)
				case "wait":
					regWait(h, h.call(dK32, "CreateEventW", 0, 1, 1, 0), cb, 0, infinite, wtExecuteOnlyOnce)
				case "timer":
					h.call(dK32, "CreateTimerQueueTimer", h.alloc(8), 0, cb, 0, 0, 0, 0)
				}
				if during != nil {
					during()
				}
				if r := h.call(dK32, "WaitForSingleObject", done, 5000); r != 0 || uint32(h.r64(res)) != uint32(want) {
					t.Fatalf("wait %#x, result %d, want %d", r, h.r64(res), want)
				}
				// the pool thread returns from its callback
				h.call(dK32, "Sleep", 30)
				for _, th := range h.E.threads {
					if w, ok := th.pool.(*tpItem); ok && !th.exited {
						t.Fatalf("the work is not done: %+v", w)
					}
				}
			})
		}
	}
}

// A one-time initialisation another thread failed at is done by one that
// waited for it; its callback and the calls after it wait properly.
func TestInitOnceAfterWait(t *testing.T) {
	const ms = 60
	h := newTestEmu(t)
	e := h.E
	once, log := h.alloc(8), ""
	sleep := procAddr(h, dK32, "Sleep")
	n := 0
	var second uint64 // the other thread, which starts while the first callback runs
	res, done := h.alloc(8), h.call(dK32, "CreateEventW", 0, 0, 0, 0)
	create := procAddr(h, dK32, "CreateThread")
	cb := e.stub("test", "__once", func(e *Emu) uint64 {
		n++
		me := n
		log += fmt.Sprintf("<%d", me)
		if me == 1 {
			e.CallGuest(create, 0, 0, second, 0, 0, 0)
		}
		start := time.Now()
		e.CallGuest(sleep, ms)
		if d := time.Since(start).Milliseconds(); d < ms/2 {
			t.Errorf("Sleep(%d) in callback %d took %d ms", ms, me, d)
		}
		log += fmt.Sprintf("%d>", me)
		return b2u(me > 1) // the first one fails
	})
	second = callThen(h, procAddr(h, dK32, "InitOnceExecuteOnce"), res, procAddr(h, dK32, "SetEvent"), done, once, cb, 0, 0)
	h.guestThread("InitOnceExecuteOnce", once, cb, 0, 0)
	if r := h.call(dK32, "WaitForSingleObject", done, 5000); r != 0 || h.r64(res) != 1 || log != "<11><22>" {
		t.Fatalf("wait %#x, result %d, log %s", r, h.r64(res), log)
	}

	// the thread that waited for an initialisation does not wait any more
	h.w64(once, 0)
	pending := h.alloc(8)
	if h.call(dK32, "InitOnceBeginInitialize", once, 0, pending, 0) != 1 || h.r32(pending) != 1 {
		t.Fatal("InitOnceBeginInitialize")
	}
	stale := false
	check := e.stub("test", "__check", func(e *Emu) uint64 { stale = e.inWait(); return 0 })
	th, _ := h.guestThreadAt(callThen(h, procAddr(h, dK32, "InitOnceBeginInitialize"), h.alloc(8), check, 0, once, 0, pending, 0))
	h.call(dK32, "InitOnceComplete", once, 0, 0)
	if h.call(dK32, "WaitForSingleObject", th, 5000) != 0 || stale {
		t.Fatalf("still waits: %v", stale)
	}
}
