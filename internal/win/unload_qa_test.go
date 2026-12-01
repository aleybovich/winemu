package win

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/pe"
)

// start creates a guest thread running a Go function.
func (m *modTest) start(f func()) uint64 {
	m.h.t.Helper()
	return m.call("CreateThread", 0, 0, m.h.E.stub("test", fmt.Sprint("thread ", len(m.h.E.threads)), func(e *Emu) uint64 { f(); return 0 }), 0, 0, 0)
}

// startAfter creates one that sleeps first (without Go frames of its own).
func (m *modTest) startAfter(ms uint32, f func()) uint64 {
	m.h.t.Helper()
	return m.call("CreateThread", 0, 0, m.h.E.stub("test", fmt.Sprint("sleeper ", len(m.h.E.threads)), func(e *Emu) uint64 {
		if e.sleep(ms); !e.inWait() {
			f()
		}
		return 0
	}), 0, 0, 0)
}

func (m *modTest) export(dll, name string) uint64 {
	mod, _ := m.h.E.LoadDLL(dll)
	a, _ := m.h.E.GetExport(mod, name, 0, false)
	return a
}

// A thread in a callback of the emulator (InitOnceExecuteOnce, qsort, ...)
// loads a DLL while another one is in a DllMain: that one cannot leave the
// loader before the callback returns, so it must not be waited for.
func TestLoadInCallbackDuringDllMain(t *testing.T) {
	m := newModTest(t)
	m.dll("slow", testPE{exports: which(1)})
	m.dll("other", testPE{exports: which(2)})
	m.main["slow"] = func(reason uint64) uint64 {
		m.call("Sleep", 30)
		return 1
	}
	load, name := m.export(dK32, "LoadLibraryW"), m.h.wstr("other")
	var got uint64
	th := m.start(func() { got = m.h.E.CallGuest(load, name) })
	m.mustLoad("slow")
	m.call("WaitForSingleObject", th, infinite)
	if got == 0 {
		t.Fatal("LoadLibrary failed")
	}
	m.wantLoaded("other slow")
}

// A thread starts and ends while a DllMain runs: its notifications come when
// that one is done, and may load DLLs themselves.
func TestThreadNotificationsWait(t *testing.T) {
	m := newModTest(t)
	m.dll("cb", testPE{exports: which(1)})
	m.dll("slow", testPE{exports: which(2)})
	m.dll("plug", testPE{exports: which(3)})
	m.mustLoad("cb")
	m.main["cb"] = func(reason uint64) uint64 {
		if reason == dllThreadAttach || reason == dllThreadDetach {
			m.log = append(m.log, "thread")
			m.mustLoad("plug")
		}
		return 1
	}
	var th uint64
	m.main["slow"] = func(reason uint64) uint64 {
		if reason == dllProcessAttach {
			th = m.start(func() {})
			m.call("Sleep", 30)
			m.log = append(m.log, "ready")
		}
		return 1
	}
	m.mustLoad("slow")
	if m.call("WaitForSingleObject", th, 5000) != 0 {
		t.Fatal("the thread does not end")
	}
	m.wantLog("+cb +slow ready thread +plug thread")
}

// A thread that ends while a DllMain runs waits; its exit code is kept.
func TestThreadExitWaits(t *testing.T) {
	m := newModTest(t)
	m.dll("cb", testPE{exports: which(1)})
	m.dll("slow", testPE{exports: which(2)})
	m.mustLoad("cb")
	m.main["cb"] = func(reason uint64) uint64 {
		if reason == dllThreadDetach {
			m.log = append(m.log, "thread")
		}
		return 1
	}
	m.main["slow"] = func(reason uint64) uint64 {
		if reason != dllProcessAttach {
			return 1
		}
		m.call("Sleep", 30)
		m.log = append(m.log, "ready")
		return 1
	}
	th := m.startAfter(10, func() { m.h.E.exitThread(77) })
	m.call("Sleep", 1)
	m.mustLoad("slow")
	m.call("WaitForSingleObject", th, infinite)
	m.wantLog("+cb +slow ready thread")
	code := m.h.alloc(8)
	if m.call("GetExitCodeThread", th, code); m.h.r32(code) != 77 {
		t.Fatalf("exit code %d", m.h.r32(code))
	}
}

// The loader lock goes with a thread that is terminated in a DllMain.
func TestLoaderLockTerminated(t *testing.T) {
	m := newModTest(t)
	m.dll("stuck", testPE{exports: which(1)})
	m.dll("other", testPE{exports: which(2)})
	var th uint64
	m.main["stuck"] = func(uint64) uint64 {
		th = m.h.E.Cur.Handle
		m.call("Sleep", infinite)
		return 1
	}
	load, name := m.export(dK32, "LoadLibraryW"), m.h.wstr("stuck")
	m.startAfter(30, func() { m.call("TerminateThread", th, 1) })
	m.call("Sleep", 1)
	m.call("WaitForSingleObject", m.call("CreateThread", 0, 0, load, name, 0, 0), infinite)
	m.mustLoad("other")
	m.wantLog("+stuck +other")
}

// Overlapped I/O in a DllMain completes although its helper is a thread.
func TestOverlappedInDllMain(t *testing.T) {
	m := newModTest(t)
	m.dll("io", testPE{exports: which(1)})
	m.main["io"] = func(reason uint64) uint64 {
		if reason != dllProcessAttach {
			t.Errorf("reason %d", reason)
			return 1
		}
		ev := m.call("CreateEventW", 0, 1, 0, 0)
		ov := m.h.alloc(32)
		m.h.w64(ov+24, ev)
		const pipe = `\\.\pipe\dllmain-io`
		s := m.call("CreateNamedPipeW", m.h.wstr(pipe), 3|0x40000000, 0, 1, 4096, 4096, 0, 0)
		m.call("ConnectNamedPipe", s, ov)
		m.call("CreateFileW", m.h.wstr(pipe), 0xC0000000, 0, 0, 3, 0, 0)
		if r := m.call("WaitForSingleObject", ev, 2000); r != 0 {
			t.Errorf("wait = %#x", r)
		}
		return 1
	}
	m.mustLoad("io")
}

// So does what else the emulator does on threads of its own: a timer made and
// deleted in a DllMain. The thread of one that does call back is announced.
func TestTimerInDllMain(t *testing.T) {
	m := newModTest(t)
	m.dll("tm", testPE{exports: which(1)})
	cb := m.h.E.stub("test", "timer", func(e *Emu) uint64 { m.log = append(m.log, "timer"); return 0 })
	timer := m.h.alloc(8)
	m.main["tm"] = func(reason uint64) uint64 {
		switch reason {
		case dllProcessAttach:
			m.call("CreateTimerQueueTimer", timer, 0, cb, 0, 60000, 0, 0)
			m.call("Sleep", 5)
			if r := m.call("DeleteTimerQueueTimer", 0, m.h.r64(timer), 0xFFFFFFFFFFFFFFFF); r != 1 {
				t.Errorf("delete: error %d", m.h.lastError())
			}
			ev := m.call("CreateEventW", 0, 1, 0, 0)
			m.call("RegisterWaitForSingleObject", timer, ev, cb, 0, infinite, 0)
			if r := m.call("UnregisterWaitEx", m.h.r64(timer), 0xFFFFFFFFFFFFFFFF); r != 1 {
				t.Errorf("unregister: error %d", m.h.lastError())
			}
			m.call("CreateTimerQueueTimer", timer, 0, cb, 0, 1, 0, 0)
			m.call("Sleep", 20)
			m.log = append(m.log, "ready")
		case dllThreadAttach:
			m.log = append(m.log, "thread")
		}
		return 1
	}
	m.mustLoad("tm")
	m.call("Sleep", 30)
	m.wantLog("+tm ready thread timer")
}

// A forwarder target that fails takes only itself away: what leads to it
// stays a dependency, and other new targets are still initialised.
func TestForwarderFailure(t *testing.T) {
	m := newModTest(t)
	m.dll("real", testPE{exports: which(1)})
	m.dll("real2", testPE{exports: which(2)})
	m.dll("mid", testPE{exports: map[string]uint32{"Other": 3}, forward: map[string]string{"Which": "real.Which"}})
	m.dll("front", testPE{exports: map[string]uint32{"Own": 4}, imports: map[string][]string{"mid.dll": {"Other"}},
		forward: map[string]string{"Which": "mid.Which", "Which2": "real2.Which"}})
	front := m.mustLoad("front")
	m.wantLog("+mid +front")
	m.dll("imp", testPE{exports: which(5), imports: map[string][]string{"front.dll": {"Which", "Which2"}}})
	m.main["real"] = fails
	if m.loadLib("imp") != 0 {
		t.Fatal("loaded")
	}
	m.wantLog("+real -real")
	m.wantLoaded("front mid real2")
	m.call("GetProcAddress", front, m.h.astr("Which2"))
	m.wantLog("+real2")
	m.free(front)
	m.wantLog("-real2 -front -mid")
}

// loadExe loads a program that imports the DLLs, and starts it up.
func (m *modTest) loadExe(dlls ...string) {
	m.h.t.Helper()
	exe, err := m.h.E.loadNative(m.host("app/test.exe"), m.win("app/test.exe"), testPE{exe: true, imports: uses(dlls...)}.build())
	if err != nil {
		m.h.t.Fatal(err)
	}
	m.h.E.exe = exe
	m.h.E.processInit()
}

// Every orderly end of the process detaches the DLLs once, with lpReserved;
// TerminateProcess does not.
func TestProcessExitDetaches(t *testing.T) {
	for _, c := range []struct {
		name, dll, fn string
		args          []uint64
		code          uint32
		log           string
	}{
		{"ExitProcess", dK32, "ExitProcess", []uint64{3}, 3, "-dyn! -imp!"},
		{"RtlExitUserProcess", dNt, "RtlExitUserProcess", []uint64{4}, 4, "-dyn! -imp!"},
		{"exit", dUcrt, "exit", []uint64{5}, 5, "-dyn! -imp!"},
		{"_exit", dUcrt, "_exit", []uint64{6}, 6, "-dyn! -imp!"},
		{"quick_exit", dUcrt, "quick_exit", []uint64{7}, 7, "-dyn! -imp!"},
		{"ExitThread", dK32, "ExitThread", []uint64{8}, 8, "-dyn! -imp!"},
		{"return", "", "", nil, 9, "-dyn! -imp!"},
		{"TerminateProcess", dK32, "TerminateProcess", []uint64{pseudoProcess, 10}, 10, ""},
		{"abort", dUcrt, "abort", nil, 3, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			m.dll("imp", testPE{exports: which(1)})
			m.dll("dyn", testPE{exports: which(2), imports: uses("imp")})
			m.loadExe("imp")
			m.mustLoad("dyn")
			m.log = nil
			var code uint32
			var ended bool
			if c.name == "return" {
				func() {
					defer func() {
						r, ok := recover().(processExit)
						code, ended = r.code, ok
					}()
					m.h.E.Cur.CPU.R[cpu.RAX] = uint64(c.code)
					m.h.E.CallGuest(m.h.E.exitThunk)
				}()
			} else {
				_, ended, code = m.h.tryCall(c.dll, c.fn, c.args...)
			}
			if !ended || code != c.code {
				t.Fatalf("ended %v with %d, want %d", ended, code, c.code)
			}
			m.wantLog(c.log)
		})
	}
}

// ExitProcess in a detach call ends the process at once.
func TestExitProcessInDetach(t *testing.T) {
	m := newModTest(t)
	m.dll("a", testPE{exports: which(1)})
	m.dll("b", testPE{exports: which(2)})
	m.mustLoad("a")
	m.mustLoad("b")
	exit := m.export(dK32, "ExitProcess")
	m.main["b"] = func(uint64) uint64 { return m.h.E.CallGuest(exit, 9) }
	if _, ended, code := m.h.tryCall(dK32, "ExitProcess", 2); !ended || code != 9 {
		t.Fatalf("%v %d", ended, code)
	}
	m.wantLog("+a +b -b!")
}

// When the process ends its other threads stand still: they do not run into
// what is gone, and a detach call that waits for one is not kept waiting.
// They go on when the detach call waits for something else without a timeout.
func TestProcessExitThreads(t *testing.T) {
	m := newModTest(t)
	m.dll("d", testPE{exports: which(1)})
	m.mustLoad("d")
	ev, n, wanted := m.call("CreateEventW", 0, 0, 0, 0), 0, false
	// a thread that counts, and sets an event some time
	th := m.call("CreateThread", 0, 0, m.h.E.stub("test", "busy", func(e *Emu) uint64 {
		if n++; wanted {
			e.signal(ev)
		}
		e.yield()
		e.Cur.CPU.RIP = e.Cur.CPU.IP0 // again
		e.skipRet = true
		return 0
	}), 0, 0, 0)
	m.call("Sleep", 5)
	before, after := 0, 0
	m.main["d"] = func(reason uint64) uint64 {
		if reason == dllProcessDetach {
			before = n
			if r := m.call("WaitForSingleObject", th, infinite); r != 0 {
				t.Errorf("wait = %#x", r)
			}
			m.call("Sleep", 20)
			after = n
			wanted = true
			m.call("WaitForSingleObject", ev, infinite)
			m.log = append(m.log, "set")
		}
		return 1
	}
	if _, ended, code := m.h.tryCall(dK32, "ExitProcess", 2); !ended || code != 2 {
		t.Fatalf("%v %d", ended, code)
	}
	if before == 0 || before != after {
		t.Fatalf("the thread ran: %d, %d", before, after)
	}
	m.wantLog("+d -d! set")
}

// lpReserved of the attach call: not NULL for the program's imports.
func TestAttachReserved(t *testing.T) {
	m := newModTest(t)
	got := map[string]bool{}
	for _, n := range []string{"sub", "imp", "dyn", "late"} {
		p := testPE{exports: which(1)}
		if n == "imp" {
			p.imports = uses("sub")
		}
		if n == "dyn" {
			p.imports = uses("late", "sub")
		}
		m.dll(n, p)
		m.main[n] = func(reason uint64) uint64 {
			if reason == dllProcessAttach {
				got[n] = m.reserved != 0
				if n == "sub" { // a load during the start
					m.mustLoad("dyn")
				}
			}
			return 1
		}
	}
	m.loadExe("imp")
	if !got["sub"] || !got["imp"] || got["dyn"] || got["late"] || len(got) != 4 {
		t.Fatalf("static: %v", got)
	}
}

// An exception that leaves DllMain: the load fails with its code, as if
// DllMain had failed; the caller's handlers do not see it.
func TestDllMainException(t *testing.T) {
	m := newModTest(t)
	m.dll("dep", testPE{exports: which(1)})
	crash := testPE{exports: which(2), imports: uses("dep")}
	write := func(code ...byte) {
		p := crash
		p.code = code
		m.mkdir("cwd")
		if err := os.WriteFile(m.host("cwd/crash.dll"), p.build(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// push rbx; xor ebx,ebx; mov [rbx],ebx / xor eax,eax; jmp rax / ud2
	av := []byte{0x53, 0x31, 0xDB, 0x89, 0x1B}
	ac := m.export(dK32, "RaiseException")
	raise := append(binary.LittleEndian.AppendUint64([]byte{0x48, 0x83, 0xEC, 0x28, 0xB9, 0x63, 0x73, 0x6D, 0xE0,
		0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9, 0x48, 0xB8}, ac), 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3)
	for _, c := range []struct {
		code []byte
		err  uint32
	}{{av, 998}, {[]byte{0x31, 0xC0, 0xFF, 0xE0}, 998}, {raise, 0xE06D7363}} {
		write(c.code...)
		for range 2 {
			c2 := m.h.E.Cur.CPU
			c2.R[cpu.RBX], c2.R[cpu.R15] = 0x1234, 0x5678
			sp := c2.R[cpu.RSP]
			if m.loadLib("crash") != 0 || m.h.lastError() != c.err {
				t.Fatalf("% x: error %d, want %d", c.code, m.h.lastError(), c.err)
			}
			if c2.R[cpu.RBX] != 0x1234 || c2.R[cpu.R15] != 0x5678 || c2.R[cpu.RSP] != sp || len(m.h.E.Cur.callFrames) != 0 {
				t.Fatal("registers of the caller")
			}
			m.wantLog("+dep -dep")
			m.wantLoaded("")
		}
	}
	// in the other calls it is ignored
	m.dll("later", testPE{exports: which(1)})
	b := m.mustLoad("later")
	m.main["later"] = func(uint64) uint64 { return m.h.E.CallGuest(0x1000) }
	th := m.start(func() {})
	m.call("WaitForSingleObject", th, infinite)
	m.free(b)
	m.wantLog("+later -later")
	m.wantLoaded("")
}

// DLL_THREAD_ATTACH in the order of initialisation, DETACH in the reverse.
func TestThreadNotificationOrder(t *testing.T) {
	m := newModTest(t)
	m.dll("a", testPE{exports: which(1), imports: uses("b", "c")})
	m.dll("b", testPE{exports: which(2), imports: uses("c")})
	m.dll("c", testPE{exports: which(3)})
	for _, n := range []string{"a", "b", "c"} {
		m.main[n] = func(reason uint64) uint64 {
			switch reason {
			case dllThreadAttach:
				m.log = append(m.log, "t+"+n)
			case dllThreadDetach:
				m.log = append(m.log, "t-"+n)
			}
			return 1
		}
	}
	m.mustLoad("a")
	m.call("WaitForSingleObject", m.start(func() {}), infinite)
	m.wantLog("+c +b +a t+c t+b t+a t-a t-b t-c")
}

// A data file is mapped as it is in the file, whatever its machine; an image
// resource has the layout of the image. Resources are found in both.
func TestDataFileLayout(t *testing.T) {
	for _, c := range []struct {
		name string
		p    testPE
	}{{"x64", testPE{}}, {"x86", testPE{machine: pe.MachineI386}}, {"managed", testPE{machine: pe.MachineI386, managed: true}},
		{"arm64", testPE{machine: pe.MachineARM64}}} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			p := c.p
			p.res = []uint16{7, 9}
			file := append(p.build(), make([]byte, 0x2345)...)
			file = append(file, "overlay"...)
			m.mkdir("cwd")
			if err := os.WriteFile(m.host("cwd/res.dll"), file, 0o644); err != nil {
				t.Fatal(err)
			}
			var names []uint64
			cb := m.h.E.stub("test", "EnumResNameProc", func(e *Emu) uint64 { names = append(names, e.Arg(2)); return 1 })
			for _, flags := range []uint64{loadLibraryAsDatafile, loadLibraryAsDatafileExcl, loadLibraryAsImageRes, loadLibraryAsDatafile | loadLibraryAsImageRes} {
				h := m.call("LoadLibraryExW", m.h.wstr("res.dll"), 0, flags)
				want := uint64(1)
				if flags&loadLibraryAsImageRes != 0 {
					want = 2
				}
				if h&3 != want {
					t.Fatalf("%#x: handle %#x, error %d", flags, h, m.h.lastError())
				}
				base := h &^ 3
				if want == 1 {
					if string(m.h.E.Mem.ReadBytes(base, len(file))) != string(file) {
						t.Fatal("not the file")
					}
				} else if string(m.h.E.Mem.ReadBytes(base+0x1000, 16)) != string(file[0x400:0x410]) {
					t.Fatal("not the image")
				}
				names = nil
				if m.call("EnumResourceNamesW", h, 10, cb, 0) != 1 || len(names) != 2 || names[0] != 7 || names[1] != 9 {
					t.Fatalf("resources %v, error %d", names, m.h.lastError())
				}
				m.free(h)
				if m.h.E.Mem.FindRegion(base) != nil {
					t.Fatal("still mapped")
				}
			}
			if m.loadLib("res") == 0 != (c.name != "x64") {
				t.Fatalf("ordinary load: %d", m.h.lastError())
			}
		})
	}
	m := newModTest(t)
	m.mkdir("cwd")
	for name, b := range map[string][]byte{"empty.dll": nil, "text.dll": []byte(strings.Repeat("text ", 100)), "cut.dll": testPE{}.build()[:0xA0]} {
		if err := os.WriteFile(m.host("cwd/"+name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, flags := range []uint64{loadLibraryAsDatafile, loadLibraryAsImageRes} {
			want := uint32(193)                                        // ERROR_BAD_EXE_FORMAT
			if name == "empty.dll" && flags == loadLibraryAsDatafile { // the mapping of the file fails
				want = errFileInvalid
			}
			if h := m.call("LoadLibraryExW", m.h.wstr(name), 0, flags); h != 0 || m.h.lastError() != want {
				t.Errorf("%s, %#x: %#x, error %d, want %d", name, flags, h, m.h.lastError(), want)
			}
		}
	}
	if len(m.h.E.ldr.data) != 0 {
		t.Fatal("mappings left")
	}
}

// FLS callbacks and thread-exit code of an unloaded DLL: an FLS callback that
// is still registered faults in the guest, TLS callbacks and DllMain of the
// DLL are not called any more.
func TestUnloadThreadLeftovers(t *testing.T) {
	m := newModTest(t)
	m.dll("left", testPE{exports: which(1)})
	b := m.mustLoad("left")
	fn := m.call("GetProcAddress", b, m.h.astr("Which"))
	fls := m.call("FlsAlloc", fn)
	code := m.h.alloc(8)
	worker := func() uint64 {
		return m.start(func() { m.call("FlsSetValue", fls, 1) })
	}
	m.call("WaitForSingleObject", worker(), infinite) // the callback runs
	m.free(b)
	th := worker()
	_, ended, exit := m.h.tryCall(dK32, "WaitForSingleObject", th, infinite)
	if !ended || exit != cpu.ExcAccessViolation {
		m.call("GetExitCodeThread", th, code)
		t.Fatalf("ended %v %#x, thread %#x", ended, exit, m.h.r32(code))
	}
	m.wantLog("+left -left")
}

// A thread that used static TLS of an unloaded DLL (with TLS callbacks) ends
// quietly, whatever was loaded in its place.
func TestUnloadTLSCallbacks(t *testing.T) {
	h := newTestEmu(t)
	copyTestDLL(t, h)
	load := func() uint64 {
		b := h.call(dK32, "LoadLibraryW", h.wstr("mylib.dll"))
		if b == 0 {
			t.Fatalf("error %d", h.lastError())
		}
		return b
	}
	b := load()
	add := h.call(dK32, "GetProcAddress", b, h.astr("mylib_add"))
	ev := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	th := h.call(dK32, "CreateThread", 0, 0, h.E.stub("test", "uses TLS", func(e *Emu) uint64 {
		if !e.inWait() {
			e.CallGuest(add, 1, 2)
		}
		o := e.handles.get(ev).(*eventObj)
		if !o.signaled(e.Cur) {
			e.block(func() bool { return o.signaled(nil) }, infinite)
			return 0
		}
		e.endWaitIf()
		return 0
	}), 0, 0, 0)
	h.call(dK32, "Sleep", 5)
	h.call(dK32, "FreeLibrary", b)
	load()
	h.call(dK32, "SetEvent", ev)
	if h.call(dK32, "WaitForSingleObject", th, 5000) != 0 {
		t.Fatal("the thread does not end")
	}
	code := h.alloc(8)
	if h.call(dK32, "GetExitCodeThread", th, code); h.r32(code) != 0 {
		t.Fatalf("exit code %#x", h.r32(code))
	}
}
