package win

// How threads and processes end.

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"winemu/internal/cpu"
)

// run makes f the program of the process and runs it.
func (m *modTest) run(f func()) uint32 {
	m.h.t.Helper()
	e := m.h.E
	t := e.threads[0]
	t.start = e.stub("test", "main", func(e *Emu) uint64 { f(); return 0 })
	t.CPU.RIP = e.bootThunk
	code, err := e.runProcess()
	if err != nil {
		m.h.t.Fatal(err)
	}
	return uint32(code)
}

// api calls an API that may end the thread or the process.
func (m *modTest) api(dll, fn string, args ...uint64) uint64 {
	mod, err := m.h.E.LoadDLL(dll)
	if err != nil {
		panic(err)
	}
	a, ok := m.h.E.GetExport(mod, fn, 0, false)
	if !ok {
		panic("no " + fn)
	}
	return m.h.E.CallGuest(a, args...)
}

// The TLS callbacks of the program are told of the end of the process, after
// the DLLs; an exception there is of no consequence.
func TestProgramTLSDetach(t *testing.T) {
	for _, fault := range []bool{false, true} {
		m := newModTest(t)
		m.dll("imp", testPE{exports: which(1)})
		e := m.h.E
		cb := e.stub("test", "TLS callback", func(e *Emu) uint64 {
			m.log = append(m.log, fmt.Sprintf("tls%d", e.Arg(1)))
			if fault && e.Arg(1) == dllProcessDetach {
				e.CallGuest(0x1000)
			}
			return 0
		})
		exe, err := e.loadNative(m.host("app/test.exe"), m.win("app/test.exe"), testPE{exe: true, imports: uses("imp"), tls: cb}.build())
		if err != nil {
			t.Fatal(err)
		}
		e.exe = exe
		e.processInit()
		if _, ended, code := m.h.tryCall(dK32, "ExitProcess", 2); !ended || code != 2 {
			t.Fatalf("%v %#x", ended, code)
		}
		m.wantLog("+imp tls1 -imp! tls0")
	}
}

// TerminateThread of the thread itself: no DLL_THREAD_DETACH, no FLS
// callbacks.
func TestTerminateOwnThread(t *testing.T) {
	m := newModTest(t)
	m.dll("cb", testPE{exports: which(1)})
	m.mustLoad("cb")
	m.main["cb"] = func(reason uint64) uint64 {
		m.log = append(m.log, fmt.Sprint(reason))
		return 1
	}
	fls := m.call("FlsAlloc", m.h.E.stub("test", "fls", func(*Emu) uint64 { m.log = append(m.log, "fls"); return 0 }))
	code := m.h.alloc(8)
	for _, c := range []struct {
		fn   string
		args []uint64
		want string
	}{{"TerminateThread", []uint64{pseudoThread, 7}, "2"}, {"ExitThread", []uint64{7}, "2 3 fls"}} {
		m.log = nil
		th := m.start(func() {
			m.api(dK32, "FlsSetValue", fls, 1)
			m.api(dK32, c.fn, c.args...)
		})
		m.api(dK32, "WaitForSingleObject", th, infinite)
		if m.api(dK32, "GetExitCodeThread", th, code); m.h.r32(code) != 7 {
			t.Fatalf("%s: code %d", c.fn, m.h.r32(code))
		}
		m.wantLog(c.want)
	}
}

// The exit code of the last thread that ends is that of the process, and
// unless it is terminated the DLLs are detached.
func TestLastThreadExit(t *testing.T) {
	for _, c := range []struct {
		name string
		last func(m *modTest)
		log  string
	}{
		{"ExitThread", func(m *modTest) { m.api(dK32, "ExitThread", 6) }, "+d -d!"},
		{"return", nil, "+d -d!"},
		{"_endthreadex", func(m *modTest) { m.api(dUcrt, "_endthreadex", 6) }, "+d -d!"},
		{"FreeLibraryAndExitThread", func(m *modTest) { m.api(dK32, "FreeLibraryAndExitThread", 0, 6) }, "+d -d!"},
		{"TerminateThread", func(m *modTest) { m.api(dK32, "TerminateThread", pseudoThread, 6) }, "+d"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			m.dll("d", testPE{exports: which(1)})
			code := m.run(func() {
				m.mustLoad("d")
				m.api(dK32, "CreateThread", 0, 0, m.h.E.stub("test", "last", func(e *Emu) uint64 {
					if e.sleep(5); e.inWait() {
						return 0
					}
					if c.last != nil {
						c.last(m)
					}
					return 6
				}), 0, 0, 0)
				m.api(dK32, "ExitThread", 3)
			})
			if code != 6 {
				t.Fatalf("exit code %d, want 6", code)
			}
			m.wantLog(c.log)
		})
	}
	// the main thread outlives the other one; an overlapped read goes on
	m := newModTest(t)
	if code := m.run(func() {
		th := m.start(func() {})
		m.api(dK32, "WaitForSingleObject", th, infinite)
		r, _ := m.overlappedRead()
		if r != 0 {
			t.Error("the read does not wait")
		}
		m.api(dK32, "ExitThread", 4)
	}); code != 4 {
		t.Fatalf("exit code %d, want 4", code)
	}
}

// overlappedRead starts a read of an empty pipe.
func (m *modTest) overlappedRead() (r, ov uint64) {
	p := m.api(dK32, "CreateNamedPipeW", m.h.wstr(`\\.\pipe\qa`), 3|0x40000000, 0, 1, 512, 512, 0, 0)
	m.api(dK32, "CreateFileW", m.h.wstr(`\\.\pipe\qa`), 0xC0000000, 0, 0, 3, 0, 0)
	ov = m.h.alloc(32)
	return m.api(dK32, "ReadFile", p, m.h.alloc(16), 16, 0, ov), ov
}

// The exit thread that ends itself in a detach call ends the process.
func TestExitThreadInDetach(t *testing.T) {
	for _, c := range []struct {
		fn   string
		args []uint64
	}{{"ExitThread", []uint64{9}}, {"TerminateThread", []uint64{pseudoThread, 9}}} {
		m := newModTest(t)
		m.dll("d", testPE{exports: which(1)})
		ran := false
		code := m.run(func() {
			m.mustLoad("d")
			m.startAfter(20, func() { ran = true })
			m.api(dK32, "Sleep", 1)
			m.main["d"] = func(reason uint64) uint64 {
				if reason == dllProcessDetach {
					m.api(dK32, c.fn, c.args...)
				}
				return 1
			}
			m.api(dK32, "ExitProcess", 2)
		})
		if code != 9 || ran {
			t.Fatalf("%s: code %d, other thread ran %v", c.fn, code, ran)
		}
	}
}

// callCode is a thread that calls a function.
func callCode(fn uint64, args ...uint64) []byte {
	b := []byte{0x48, 0x81, 0xEC, 0x88, 0, 0, 0} // sub rsp, 88h
	imm := func(op []byte, v uint64) { b = binary.LittleEndian.AppendUint64(append(b, op...), v) }
	for i, v := range args {
		if i < 4 {
			imm([][]byte{{0x48, 0xB9}, {0x48, 0xBA}, {0x49, 0xB8}, {0x49, 0xB9}}[i], v)
		} else {
			imm([]byte{0x48, 0xB8}, v)
			b = append(b, 0x48, 0x89, 0x44, 0x24, byte(8*i)) // mov [rsp+8*i], rax
		}
	}
	imm([]byte{0x48, 0xB8}, fn)
	return append(b, 0xFF, 0xD0, 0x48, 0x81, 0xC4, 0x88, 0, 0, 0, 0xC3) // call rax; add rsp, 88h; ret
}

func (m *modTest) code(b []byte) uint64 {
	a := m.api(dK32, "VirtualAlloc", 0, uint64(len(b)), 0x3000, 0x40)
	m.h.write(a, b)
	return a
}

// A process ends promptly, and detaches its DLLs, whatever its other threads
// wait for.
func TestExitWithWaitingThreads(t *testing.T) {
	waits := []struct {
		name string
		set  func(m *modTest) (dll, fn string, args []uint64)
	}{
		{"event", func(m *modTest) (string, string, []uint64) {
			return dK32, "WaitForSingleObject", []uint64{m.api(dK32, "CreateEventW", 0, 0, 0, 0), infinite}
		}},
		{"event, timeout", func(m *modTest) (string, string, []uint64) {
			return dK32, "WaitForSingleObject", []uint64{m.api(dK32, "CreateEventW", 0, 0, 0, 0), 60000}
		}},
		{"objects, alertable", func(m *modTest) (string, string, []uint64) {
			hs := m.h.alloc(16)
			m.h.w64(hs, m.api(dK32, "CreateEventW", 0, 0, 0, 0))
			m.h.w64(hs+8, m.api(dK32, "CreateSemaphoreW", 0, 0, 1, 0))
			return dK32, "WaitForMultipleObjectsEx", []uint64{2, hs, 0, infinite, 1}
		}},
		{"thread", func(m *modTest) (string, string, []uint64) {
			return dK32, "WaitForSingleObject", []uint64{m.h.E.threads[0].Handle, infinite}
		}},
		{"mutex", func(m *modTest) (string, string, []uint64) {
			return dK32, "WaitForSingleObject", []uint64{m.api(dK32, "CreateMutexW", 0, 1, 0), infinite}
		}},
		{"sleep", func(m *modTest) (string, string, []uint64) { return dK32, "Sleep", []uint64{60000} }},
		{"sleep forever", func(m *modTest) (string, string, []uint64) { return dK32, "SleepEx", []uint64{infinite, 1} }},
		{"critical section", func(m *modTest) (string, string, []uint64) {
			cs := m.h.alloc(40)
			m.api(dK32, "InitializeCriticalSection", cs)
			m.api(dK32, "EnterCriticalSection", cs)
			return dK32, "EnterCriticalSection", []uint64{cs}
		}},
		{"SRW lock", func(m *modTest) (string, string, []uint64) {
			l := m.h.alloc(8)
			m.api(dK32, "AcquireSRWLockExclusive", l)
			return dK32, "AcquireSRWLockShared", []uint64{l}
		}},
		{"condition variable", func(m *modTest) (string, string, []uint64) {
			return dK32, "SleepConditionVariableSRW", []uint64{m.h.alloc(8), m.h.alloc(8), infinite, 1}
		}},
		{"address", func(m *modTest) (string, string, []uint64) {
			return dK32, "WaitOnAddress", []uint64{m.h.alloc(8), m.h.alloc(8), 8, infinite}
		}},
		{"completion port", func(m *modTest) (string, string, []uint64) {
			p := m.api(dK32, "CreateIoCompletionPort", ^uint64(0), 0, 0, 0)
			return dK32, "GetQueuedCompletionStatus", []uint64{p, m.h.alloc(8), m.h.alloc(8), m.h.alloc(8), infinite}
		}},
		{"pipe read", func(m *modTest) (string, string, []uint64) {
			r, w := m.h.alloc(8), m.h.alloc(8)
			m.api(dK32, "CreatePipe", r, w, 0, 0)
			return dK32, "ReadFile", []uint64{m.h.r64(r), m.h.alloc(16), 16, m.h.alloc(8), 0}
		}},
		{"pipe connect", func(m *modTest) (string, string, []uint64) {
			p := m.api(dK32, "CreateNamedPipeW", m.h.wstr(`\\.\pipe\qa2`), 3, 0, 1, 512, 512, 0, 0)
			return dK32, "ConnectNamedPipe", []uint64{p, 0}
		}},
		{"overlapped result", func(m *modTest) (string, string, []uint64) {
			_, ov := m.overlappedRead()
			return dK32, "GetOverlappedResult", []uint64{^uint64(0), ov, m.h.alloc(8), 1}
		}},
		{"init once", func(m *modTest) (string, string, []uint64) {
			io := m.h.alloc(8)
			m.api(dK32, "InitOnceBeginInitialize", io, 0, m.h.alloc(8), 0)
			return dK32, "InitOnceBeginInitialize", []uint64{io, 0, m.h.alloc(8), 0}
		}},
		{"directory changes", func(m *modTest) (string, string, []uint64) {
			d := m.api(dK32, "CreateFileW", m.h.wstr(m.win("cwd")), 1, 7, 0, 3, 0x02000000, 0)
			return dK32, "ReadDirectoryChangesW", []uint64{d, m.h.alloc(512), 512, 0, 1, m.h.alloc(8), 0, 0}
		}},
		{"accept", func(m *modTest) (string, string, []uint64) {
			const ws = "ws2_32.dll"
			m.api(ws, "WSAStartup", 0x202, m.h.alloc(512))
			s := m.api(ws, "socket", 2, 1, 0)
			a := m.h.alloc(16)
			m.h.write(a, []byte{2, 0, 0, 0, 127, 0, 0, 1})
			if m.api(ws, "bind", s, a, 16) != 0 || m.api(ws, "listen", s, 5) != 0 {
				m.h.t.Error("listen")
			}
			return ws, "accept", []uint64{s, 0, 0}
		}},
		{"suspended", func(m *modTest) (string, string, []uint64) {
			return dK32, "SuspendThread", []uint64{pseudoThread}
		}},
		{"busy", func(m *modTest) (string, string, []uint64) { return "", "", nil }},
	}
	ends := []struct {
		name string
		f    func(m *modTest)
		log  string
	}{
		{"ExitProcess", func(m *modTest) { m.api(dK32, "ExitProcess", 5) }, "+d -d!"},
		{"exit", func(m *modTest) { m.api(dUcrt, "exit", 5) }, "+d -d!"},
		{"TerminateProcess", func(m *modTest) { m.api(dK32, "TerminateProcess", pseudoProcess, 5) }, "+d"},
	}
	for _, end := range ends {
		for _, w := range waits {
			t.Run(end.name+"/"+w.name, func(t *testing.T) {
				m := newModTest(t)
				m.dll("d", testPE{exports: which(1)})
				var th uint64
				m.main["d"] = func(reason uint64) uint64 {
					if reason == dllProcessDetach {
						code := m.h.alloc(8)
						if r := m.api(dK32, "WaitForSingleObject", th, infinite); r != 0 {
							t.Errorf("wait for the thread: %#x", r)
						}
						if m.api(dK32, "GetExitCodeThread", th, code); m.h.r32(code) != 5 {
							t.Errorf("exit code of the thread: %d", m.h.r32(code))
						}
					}
					return 1
				}
				start := time.Now()
				code := m.run(func() {
					m.mustLoad("d")
					dll, fn, args := w.set(m)
					b := []byte{0xEB, 0xFE} // jmp $
					if fn != "" {
						mod, _ := m.h.E.LoadDLL(dll)
						addr, ok := m.h.E.GetExport(mod, fn, 0, false)
						if !ok {
							t.Error("no", fn)
						}
						b = callCode(addr, args...)
					}
					th = m.api(dK32, "CreateThread", 0, 0, m.code(b), 0, 0, 0)
					m.api(dK32, "Sleep", 5)
					if r := m.api(dK32, "WaitForSingleObject", th, 0); r != waitTimeout {
						t.Errorf("the thread does not wait: %#x", r)
					}
					end.f(m)
				})
				if code != 5 {
					t.Errorf("code %#x", code)
				}
				if d := time.Since(start); d > 2*time.Second {
					t.Errorf("took %v", d)
				}
				m.wantLog(end.log)
			})
		}
	}
}

// A lock that a thread had when the process ended is never released: as on
// Windows the process is over when a detach call needs it, with the exit code
// it would have had. A mutex is abandoned.
func TestExitWithOrphanedLocks(t *testing.T) {
	for _, c := range []struct {
		name string
		own  func(m *modTest, l uint64)
		use  func(m *modTest, l uint64)
		log  string
	}{
		{"critical section", func(m *modTest, l uint64) { m.api(dK32, "EnterCriticalSection", l) }, func(m *modTest, l uint64) { m.api(dK32, "EnterCriticalSection", l) }, "-d!"},
		{"Rtl", func(m *modTest, l uint64) { m.api(dNt, "RtlEnterCriticalSection", l) }, func(m *modTest, l uint64) { m.api(dNt, "RtlEnterCriticalSection", l) }, "-d!"},
		{"try", func(m *modTest, l uint64) { m.api(dK32, "EnterCriticalSection", l) }, func(m *modTest, l uint64) {
			if m.api(dK32, "TryEnterCriticalSection", l) != 0 {
				m.log = append(m.log, "entered")
			}
		}, "-d! went on"},
		{"SRW exclusive", func(m *modTest, l uint64) { m.api(dK32, "AcquireSRWLockExclusive", l+64) }, func(m *modTest, l uint64) { m.api(dK32, "AcquireSRWLockExclusive", l+64) }, "-d!"},
		{"SRW shared", func(m *modTest, l uint64) { m.api(dK32, "AcquireSRWLockExclusive", l+64) }, func(m *modTest, l uint64) { m.api(dK32, "AcquireSRWLockShared", l+64) }, "-d!"},
		{"init once", func(m *modTest, l uint64) { m.api(dK32, "InitOnceBeginInitialize", l+64, 0, l+72, 0) }, func(m *modTest, l uint64) { m.api(dK32, "InitOnceBeginInitialize", l+64, 0, l+72, 0) }, "-d!"},
		{"_lock", func(m *modTest, l uint64) { m.api(dMsvc, "_lock", 3) }, func(m *modTest, l uint64) { m.api(dMsvc, "_lock", 3) }, "-d!"},
		{"mutex", func(m *modTest, l uint64) { m.h.w64(l+64, m.api(dK32, "CreateMutexW", 0, 1, 0)) }, func(m *modTest, l uint64) {
			if r := m.api(dK32, "WaitForSingleObject", m.h.r64(l+64), infinite); r != waitAbandoned {
				m.h.t.Errorf("mutex: %#x", r)
			}
		}, "-d! went on"},
		{"own", func(m *modTest, l uint64) {}, func(m *modTest, l uint64) {
			m.api(dK32, "EnterCriticalSection", l)
			m.api(dK32, "EnterCriticalSection", l)
			m.api(dK32, "AcquireSRWLockExclusive", l+64)
		}, "-d! went on"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			m.dll("d", testPE{exports: which(1)})
			l := m.h.alloc(128)
			code := m.run(func() {
				m.mustLoad("d")
				m.api(dK32, "InitializeCriticalSection", l)
				m.api(dK32, "CreateThread", 0, 0, m.h.E.stub("test", "owner", func(e *Emu) uint64 {
					if !e.inWait() {
						c.own(m, l)
					}
					return e.sleep(30000)
				}), 0, 0, 0)
				m.api(dK32, "Sleep", 5)
				m.log = nil
				m.main["d"] = func(reason uint64) uint64 {
					if reason == dllProcessDetach {
						c.use(m, l)
						m.log = append(m.log, "went on")
					}
					return 1
				}
				m.api(dK32, "ExitProcess", 4)
			})
			if code != 4 {
				t.Errorf("code %#x", code)
			}
			m.wantLog(c.log)
		})
	}
}

// Handlers at addresses without code: the exceptions nest until the stack is
// used up, and the process ends (at once if the frames lead nowhere).
func TestHandlerWithoutCode(t *testing.T) {
	const bad = 0x7777_0000_1000
	for _, c := range []struct {
		name string
		set  func(m *modTest)
		main func(m *modTest)
		code uint32
	}{
		{name: "vectored", set: func(m *modTest) { m.api(dK32, "AddVectoredExceptionHandler", 1, bad) }},
		{name: "vectored NULL", set: func(m *modTest) { m.api(dK32, "AddVectoredExceptionHandler", 1, 0) }},
		{name: "unhandled filter", set: func(m *modTest) { m.api(dK32, "SetUnhandledExceptionFilter", bad) }},
		{name: "continue handler", set: func(m *modTest) { m.api(dK32, "AddVectoredContinueHandler", 1, bad) }, code: cpu.ExcAccessViolation},
		{name: "vectored, raised", set: func(m *modTest) { m.api(dK32, "AddVectoredExceptionHandler", 1, bad) }, main: func(m *modTest) { m.api(dK32, "RaiseException", 0xE0000001, 0, 0, 0) }},
		{name: "two", set: func(m *modTest) {
			m.api(dK32, "AddVectoredExceptionHandler", 1, bad)
			m.api(dK32, "SetUnhandledExceptionFilter", bad)
		}},
		{name: "big stack", set: func(m *modTest) { m.api(dK32, "AddVectoredExceptionHandler", 1, bad) }, main: func(m *modTest) {
			th := m.api(dK32, "CreateThread", 0, 64<<20, bad, 0, 0x10000, 0)
			m.api(dK32, "WaitForSingleObject", th, infinite)
		}},
		{name: "language handler", set: func(m *modTest) {}, main: func(m *modTest) {
			b := m.code(make([]byte, 0x3000))
			// sub rsp, 28h; mov eax, [0x10]; its unwind data names a handler behind the image
			m.h.write(b, []byte{0x48, 0x83, 0xEC, 0x28, 0x8B, 0x04, 0x25, 0x10, 0, 0, 0, 0x90})
			m.h.write(b+0x1000, []byte{0x09, 4, 1, 0, 4, 0x42, 0, 0, 0, 0, 0, 0x70})
			m.h.w32(b+0x2004, 0x100)
			m.h.w32(b+0x2008, 0x1000)
			if m.api(dNt, "RtlAddFunctionTable", b+0x2000, 1, b) != 1 {
				t.Error("RtlAddFunctionTable")
			}
			m.h.E.CallGuest(b)
		}, code: cpu.ExcAccessViolation},
		{name: "no stack", set: func(m *modTest) {}, main: func(m *modTest) {
			m.h.E.CallGuest(m.code([]byte{0x48, 0x31, 0xE4, 0x8B, 0x04, 0x24})) // xor rsp, rsp; mov eax, [rsp]
		}, code: cpu.ExcAccessViolation},
		{name: "end of the stack", set: func(m *modTest) {}, main: func(m *modTest) {
			b := binary.LittleEndian.AppendUint64([]byte{0x48, 0xBC}, m.h.E.threads[0].StackLimit)
			m.h.E.CallGuest(m.code(append(b, 0x50, 0x8B, 4, 0x25, 0x10, 0, 0, 0))) // mov rsp, limit; push rax; mov eax, [0x10]
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			want := uint32(0xC00000FD)
			if c.code != 0 {
				want = c.code
			}
			start := time.Now()
			code := m.run(func() {
				c.set(m)
				if c.main == nil {
					m.h.E.CallGuest(m.code([]byte{0x8B, 0x04, 0x25, 0x10, 0, 0, 0})) // mov eax, [0x10]
				} else {
					c.main(m)
				}
			})
			if code != want {
				t.Errorf("code %#x, want %#x", code, want)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			msg := "access violation"
			if want == 0xC00000FD {
				msg = "stack overflow"
			}
			if s := readErr(m.h); !strings.Contains(s, msg) {
				t.Errorf("message %q", s)
			}
		})
	}
}

// readErr is stderr of a process that is over.
func readErr(h *testEmu) string {
	b, err := os.ReadFile(h.errF.Name())
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

// A program whose entry point returns (no C runtime that calls exit) ends its
// first thread, as RtlUserThreadStart does it: the process goes on while
// there are other threads and ends with the code of the last one.
func TestEntryPointReturns(t *testing.T) {
	for _, other := range []bool{false, true} {
		m := newModTest(t)
		m.dll("d", testPE{exports: which(1)})
		e := m.h.E
		main := e.threads[0]
		main.start = e.stub("test", "entry", func(e *Emu) uint64 {
			m.mustLoad("d")
			if other {
				m.api(dK32, "CreateThread", 0, 0, e.stub("test", "thread", func(e *Emu) uint64 {
					if !main.exited {
						return e.sleep(1)
					}
					e.endWaitIf()
					m.log = append(m.log, fmt.Sprintf("main ended %d", main.exitCode))
					return 7
				}), 0, 0, 0)
			}
			m.log = nil
			return 3
		})
		main.CPU.RIP = e.bootThunk
		code, err := e.runProcess()
		if err != nil {
			t.Fatal(err)
		}
		want, log := 3, "-d!"
		if other {
			want, log = 7, "main ended 3 -d!"
		}
		if int(code) != want {
			t.Errorf("other thread %v: code %d, want %d", other, code, want)
		}
		m.wantLog(log)
	}
}

// While the process ends, Toolhelp lists only the thread that ends it: the
// others are gone.
func TestToolhelpAtExit(t *testing.T) {
	m := newModTest(t)
	m.dll("d", testPE{exports: which(1)})
	m.mustLoad("d")
	e := m.h.E
	e.proc.prepared = true // for the process list
	m.call("CreateThread", 0, 0, e.stub("test", "sleeper", func(e *Emu) uint64 { return e.sleep(30000) }), 0, 0, 0)
	m.call("Sleep", 5)
	list := func() (ids []uint32) {
		s := m.call("CreateToolhelp32Snapshot", th32Thread, 0)
		te := m.h.alloc(28)
		m.h.w32(te, 28)
		for ok := m.call("Thread32First", s, te); ok != 0; ok = m.call("Thread32Next", s, te) {
			if m.h.r32(te+12) == e.proc.pid {
				ids = append(ids, m.h.r32(te+8))
			}
		}
		return ids
	}
	if ids := list(); len(ids) != 2 {
		t.Fatalf("threads before: %v", ids)
	}
	m.main["d"] = func(reason uint64) uint64 {
		if reason == dllProcessDetach {
			if ids := list(); len(ids) != 1 || ids[0] != e.threads[0].ID {
				t.Errorf("threads in the detach call: %v, want %d", ids, e.threads[0].ID)
			}
		}
		return 1
	}
	if _, ended, code := m.h.tryCall(dK32, "ExitProcess", 2); !ended || code != 2 {
		t.Fatalf("%v %d", ended, code)
	}
}

// Vectored continue handlers are called, in their order, after a vectored or
// frame handler or the unhandled-exception filter continued the execution;
// the first that returns EXCEPTION_CONTINUE_EXECUTION ends the calls. They
// see and may change the context; removed ones are not called.
func TestContinueHandlers(t *testing.T) {
	const (
		search = 0
		cont   = ^uint32(0)
	)
	m := newModTest(t)
	e := m.h.E
	ret := map[string]uint32{}
	handler := func(name string) uint64 {
		return e.stub("test", name, func(e *Emu) uint64 {
			ctx := e.Mem.R64(e.Arg(0) + 8)
			m.log = append(m.log, fmt.Sprintf("%s:%d", name, e.Mem.R64(ctx+ctxRegs+8*cpu.RBX)))
			if name != "v2" {
				e.Mem.W64(ctx+ctxRegs+8*cpu.RBX, e.Mem.R64(ctx+ctxRegs+8*cpu.RBX)+1)
			}
			return uint64(ret[name])
		})
	}
	// push rbx ; sub rsp, 20h ; mov rbx, 10 ; RaiseException(0xE0000001, 0, 0, 0) ; mov rax, rbx ; ...
	raise := m.export("kernel32.dll", "RaiseException")
	code := []byte{0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0xC7, 0xC3, 10, 0, 0, 0, 0xB9, 1, 0, 0, 0xE0, 0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9, 0x48, 0xB8}
	code = binary.LittleEndian.AppendUint64(code, raise)
	fn := m.code(append(code, 0xFF, 0xD0, 0x48, 0x89, 0xD8, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3))
	run := func(wantRBX uint64, log string) {
		t.Helper()
		m.log = nil
		if got := e.CallGuest(fn); got != wantRBX {
			t.Errorf("rbx after = %d, want %d", got, wantRBX)
		}
		m.wantLog(log)
	}
	ret["v1"] = cont
	v1 := m.call("AddVectoredExceptionHandler", 1, handler("v1"))
	run(11, "v1:10")
	c1 := m.call("AddVectoredContinueHandler", 0, handler("c1"))
	c2 := m.call("AddVectoredContinueHandler", 0, handler("c2"))
	c0 := m.call("AddVectoredContinueHandler", 1, handler("c0"))
	if c1 == 0 || c2 == 0 || c0 == 0 {
		t.Fatal("AddVectoredContinueHandler")
	}
	run(14, "v1:10 c0:11 c1:12 c2:13")
	ret["c1"] = cont
	run(13, "v1:10 c0:11 c1:12")
	// not called between the exception handlers
	ret["v1"], ret["v2"] = search, cont
	m.call("AddVectoredExceptionHandler", 0, handler("v2"))
	run(13, "v1:10 v2:11 c0:11 c1:12")
	if m.call("RemoveVectoredExceptionHandler", c0) != 0 || m.call("RemoveVectoredContinueHandler", v1) != 0 {
		t.Error("removed from the other list")
	}
	if m.call("RemoveVectoredContinueHandler", c1) != 1 || m.call("RemoveVectoredContinueHandler", c1) != 0 {
		t.Error("RemoveVectoredContinueHandler")
	}
	run(13, "v1:10 v2:11 c0:11 c2:12")
	// the unhandled-exception filter
	ret["v2"], ret["filter"] = search, cont
	m.call("SetUnhandledExceptionFilter", handler("filter"))
	run(14, "v1:10 v2:11 filter:11 c0:12 c2:13")
	// a handler that removes another one
	rem := m.export("kernel32.dll", "RemoveVectoredContinueHandler")
	m.call("RemoveVectoredContinueHandler", c0)
	m.call("AddVectoredContinueHandler", 1, e.stub("test", "remover", func(e *Emu) uint64 {
		m.log = append(m.log, fmt.Sprint("remove ", e.CallGuest(rem, c2)))
		return search
	}))
	run(12, "v1:10 v2:11 filter:11 remove 1")
}
