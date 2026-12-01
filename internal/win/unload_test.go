package win

// Loading, initialising and unloading DLLs (loader.go, unload.go).

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

// modTest is a dllTree whose DLLs log their DllMain calls.
type modTest struct {
	*dllTree
	log []string
	// lpReserved of the DllMain call in progress
	reserved uint64
	main     map[string]func(reason uint64) uint64 // DllMain of a DLL, default "return 1"
}

func newModTest(t *testing.T) *modTest {
	return &modTest{dllTree: newDLLTree(t), main: map[string]func(uint64) uint64{}}
}

// dll writes cwd/name.dll; its DllMain is logged as "+name" (attach),
// "-name" (detach), "-name!" (detach at process exit).
func (m *modTest) dll(name string, p testPE) {
	m.h.t.Helper()
	addr := m.h.E.stub("test", "DllMain "+name, func(e *Emu) uint64 {
		reason := e.Arg(1)
		m.reserved = e.Arg(2)
		switch reason {
		case dllProcessAttach:
			m.log = append(m.log, "+"+name)
		case dllProcessDetach:
			s := "-" + name
			if e.Arg(2) != 0 {
				s += "!"
			}
			m.log = append(m.log, s)
		}
		if f := m.main[name]; f != nil {
			return f(reason)
		}
		return 1
	})
	p.code = append(binary.LittleEndian.AppendUint64([]byte{0x48, 0xB8}, addr), 0xFF, 0xE0) // mov rax, addr; jmp rax
	m.mkdir("cwd")
	if err := os.WriteFile(m.host("cwd/"+name+".dll"), p.build(), 0o644); err != nil {
		m.h.t.Fatal(err)
	}
}

// uses is the import table of a DLL that uses Which of the DLLs named.
func uses(dlls ...string) map[string][]string {
	imp := map[string][]string{}
	for _, d := range dlls {
		imp[d+".dll"] = []string{"Which"}
	}
	return imp
}

func which(v uint32) map[string]uint32 { return map[string]uint32{"Which": v} }

func (m *modTest) call(name string, args ...uint64) uint64 {
	m.h.t.Helper()
	return m.h.call(dK32, name, args...)
}

func (m *modTest) loadLib(name string) uint64 {
	m.h.t.Helper()
	m.h.setLastError(0)
	return m.call("LoadLibraryW", m.h.wstr(name))
}

func (m *modTest) mustLoad(name string) uint64 {
	m.h.t.Helper()
	b := m.loadLib(name)
	if b == 0 {
		m.h.t.Fatalf("LoadLibrary(%s): error %d", name, m.h.lastError())
	}
	return b
}

func (m *modTest) free(base uint64) {
	m.h.t.Helper()
	if m.call("FreeLibrary", base) != 1 {
		m.h.t.Fatalf("FreeLibrary(%#x): error %d", base, m.h.lastError())
	}
}

// wantLog checks and clears the log.
func (m *modTest) wantLog(want string) {
	m.h.t.Helper()
	if got := strings.Join(m.log, " "); got != want {
		m.h.t.Fatalf("DllMain calls %q, want %q", got, want)
	}
	m.log = nil
}

// wantLoaded checks which of the test's DLLs GetModuleHandle finds, and that
// the rest has left nothing behind.
func (m *modTest) wantLoaded(want string) {
	m.h.t.Helper()
	e := m.h.E
	var got []string
	ents, _ := os.ReadDir(m.host("cwd"))
	for _, f := range ents {
		if m.call("GetModuleHandleW", m.h.wstr(f.Name())) != 0 {
			got = append(got, strings.TrimSuffix(f.Name(), ".dll"))
		}
	}
	if s := strings.Join(got, " "); s != want {
		m.h.t.Fatalf("loaded %q, want %q", s, want)
	}
	natives := map[uint64]bool{}
	for _, mod := range e.modules {
		if mod.Native {
			natives[mod.Base] = true
		}
	}
	if len(natives) != len(got) {
		m.h.t.Fatalf("%d native modules, want %q", len(natives), want)
	}
	for _, off := range []uint64{0x10, 0x20, 0x30} { // the PEB loader lists
		head := m.h.r64(e.peb+0x18) + off
		n := 0
		for p := m.h.r64(head); p != head; p = m.h.r64(p) {
			if natives[m.h.r64(p-(off-0x10)+0x30)] {
				n++
			}
			if m.h.r64(m.h.r64(p)+8) != p {
				m.h.t.Fatal("broken loader list")
			}
		}
		if n != len(natives) {
			m.h.t.Fatalf("loader list %#x has %d native modules, want %d", off, n, len(natives))
		}
	}
}

func fails(uint64) uint64 { return 0 }

// A DllMain that returns FALSE: the load fails, the DLL gets a detach call
// and is gone, and the next load starts from scratch.
func TestDllMainFails(t *testing.T) {
	m := newModTest(t)
	m.dll("bad", testPE{exports: which(1)})
	m.main["bad"] = fails
	for range 2 {
		if m.loadLib("bad") != 0 || m.h.lastError() != 1114 {
			t.Fatalf("load of a failing DLL: error %d", m.h.lastError())
		}
		m.wantLog("+bad -bad")
		m.wantLoaded("")
	}
	delete(m.main, "bad")
	m.want("bad.dll", 0, 1)
	m.wantLog("+bad")
	m.wantLoaded("bad")
}

// A dependency that fails: its dependents are not called, what had been
// initialised is detached, what had been loaded before stays.
func TestDllMainFailsInDependency(t *testing.T) {
	m := newModTest(t)
	m.dll("old", testPE{exports: which(1)})
	m.dll("a1", testPE{exports: which(2), imports: uses("old")})
	m.dll("b2", testPE{exports: which(3), imports: uses("a1")})
	m.dll("top", testPE{exports: which(4), imports: uses("a1", "b2")})
	m.mustLoad("old")
	m.main["b2"] = fails
	for range 2 {
		if m.loadLib("top") != 0 || m.h.lastError() != 1114 {
			t.Fatalf("error %d", m.h.lastError())
		}
		m.wantLoaded("old")
	}
	m.wantLog("+old +a1 +b2 -b2 -a1 +a1 +b2 -b2 -a1")
	delete(m.main, "b2")
	m.free(m.mustLoad("top"))
	m.wantLog("+a1 +b2 +top -top -b2 -a1")
	m.wantLoaded("old")
}

// Circular imports and LoadLibrary of oneself or of a dependent in DllMain.
func TestDllMainRecursion(t *testing.T) {
	m := newModTest(t)
	m.dll("c1", testPE{exports: which(1), imports: uses("c2")})
	m.dll("c2", testPE{exports: which(2), imports: uses("c1")})
	m.main["c2"] = func(reason uint64) uint64 {
		if reason == dllProcessAttach {
			if b := m.loadLib("c1"); b == 0 {
				t.Errorf("LoadLibrary(c1) in DllMain of c2: %d", m.h.lastError())
			} else {
				m.free(b)
			}
		}
		return 1
	}
	b := m.mustLoad("c1")
	m.wantLog("+c2 +c1")
	m.free(b)
	m.wantLog("-c1 -c2")
	m.wantLoaded("")
	m.main["c1"] = fails
	if m.loadLib("c2") != 0 || m.h.lastError() != 1114 {
		t.Fatalf("error %d", m.h.lastError())
	}
	m.wantLog("+c1 -c1")
	m.wantLoaded("")
}

// A DllMain that loads another DLL and then fails: that one was loaded by a
// load of its own.
func TestDllMainLoadsAndFails(t *testing.T) {
	m := newModTest(t)
	m.dll("in", testPE{exports: which(1)})
	m.dll("out", testPE{exports: which(2)})
	m.main["out"] = func(reason uint64) uint64 {
		if reason == dllProcessAttach {
			m.mustLoad("in")
		}
		return 0
	}
	if m.loadLib("out") != 0 {
		t.Fatal("loaded")
	}
	m.wantLog("+out +in -out")
	m.wantLoaded("in")
}

// A DLL of the program's import table that fails ends the process.
func TestStartupDllMainFails(t *testing.T) {
	m := newModTest(t)
	m.dll("bad", testPE{exports: which(1)})
	m.main["bad"] = fails
	b := testPE{exe: true, imports: uses("bad")}.build()
	exe, err := m.h.E.loadNative(m.host("app/test.exe"), m.win("app/test.exe"), b)
	if err != nil {
		t.Fatal(err)
	}
	m.h.E.exe = exe
	defer func() {
		if r, _ := recover().(processExit); r.code != 0xC0000142 {
			t.Fatalf("exit %#x", r.code)
		}
		m.wantLog("+bad -bad")
	}()
	m.h.E.processInit()
	t.Fatal("the process started")
}

// Loads that do not resolve: a missing dependency does not matter, nothing
// is loaded and nothing runs.
func TestLoadWithoutResolving(t *testing.T) {
	for _, flags := range []uint64{dontResolveDllReferences, loadLibraryAsDatafile, loadLibraryAsDatafileExcl,
		loadLibraryAsImageRes, loadLibraryAsDatafile | loadLibraryAsImageRes} {
		t.Run(fmt.Sprintf("%#x", flags), func(t *testing.T) {
			m := newModTest(t)
			m.dll("plug", testPE{exports: which(1), imports: uses("miss")})
			name := m.h.wstr("plug.dll")
			h := m.call("LoadLibraryExW", name, 0, flags)
			if h == 0 {
				t.Fatalf("error %d", m.h.lastError())
			}
			image := flags == dontResolveDllReferences
			if (h&0xFFFF == 0) != image {
				t.Fatalf("handle %#x", h)
			}
			if got := m.call("GetModuleHandleW", name); (got == h) != image || (got != 0) != image {
				t.Fatalf("GetModuleHandle = %#x, loaded %#x", got, h)
			}
			if got := m.call("GetProcAddress", h, m.h.astr("Which")); (got != 0) != image {
				t.Fatalf("GetProcAddress = %#x, error %d", got, m.h.lastError())
			}
			buf := m.h.alloc(1024)
			n := m.call("GetModuleFileNameW", h, buf, 500)
			if (n != 0) != image || n == 0 && m.h.lastError() != errModNotFound || n != 0 && m.h.readWStr(buf) != m.win("cwd/plug.dll") {
				t.Fatalf("GetModuleFileName = %d, error %d", n, m.h.lastError())
			}
			// an ordinary load needs the imports
			if m.loadLib("plug") != 0 || m.h.lastError() != errModNotFound {
				t.Fatalf("ordinary load: error %d", m.h.lastError())
			}
			if m.call("GetModuleHandleW", name) != 0 != image {
				t.Fatal("the failed load changed the module list")
			}
			m.wantLog("")
			m.dll("miss", testPE{exports: which(2)})
			b := m.mustLoad("plug")
			if (b == h) != image {
				t.Fatalf("base %#x, handle %#x", b, h)
			}
			m.wantLog("+miss +plug")
			m.free(b)
			if image { // the other reference
				m.wantLog("")
			}
			m.free(h)
			m.wantLog("-plug -miss")
			m.wantLoaded("")
			if m.h.E.Mem.FindRegion(h) != nil {
				t.Fatal("still mapped")
			}
			m.h.setLastError(0)
			if m.call("FreeLibrary", h) != 0 || m.h.lastError() == 0 {
				t.Fatal("second FreeLibrary")
			}
			// a module of an import: resolved too
			if h = m.call("LoadLibraryExW", name, 0, flags); h == 0 {
				t.Fatal("reload")
			}
			m.dll("user", testPE{exports: which(3), imports: uses("plug")})
			m.mustLoad("user")
			m.wantLog("+miss +plug +user")
		})
	}
}

// Modules that were resolved in a load that failed relied on what did not
// load: one that stays (it was loaded without its imports) is not resolved.
func TestFailedLoadInCycle(t *testing.T) {
	m := newModTest(t)
	m.dll("a", testPE{exports: which(1), imports: uses("b")})
	m.dll("b", testPE{exports: which(2), imports: map[string][]string{"a.dll": {"Which"}, "c.dll": {"Missing"}}})
	m.dll("c", testPE{exports: which(3)})
	a := m.call("LoadLibraryExW", m.h.wstr("a.dll"), 0, dontResolveDllReferences)
	for range 2 {
		if m.loadLib("b") != 0 || m.h.lastError() != errProcNotFound {
			t.Fatalf("b: error %d", m.h.lastError())
		}
		m.wantLoaded("a")
		if m.loadLib("a") != 0 || m.h.lastError() != errProcNotFound {
			t.Fatalf("a: error %d", m.h.lastError())
		}
		m.wantLoaded("a")
	}
	m.wantLog("")
	// b can be loaded now
	m.dll("c", testPE{exports: map[string]uint32{"Missing": 4}})
	if m.mustLoad("a") != a {
		t.Fatal("another module")
	}
	m.wantLog("+c +b +a")
	m.free(a)
	m.wantLoaded("a b c")
	m.free(a)
	m.wantLoaded("")
	if len(m.h.E.ldr.resolving) != 0 {
		t.Fatal("left over")
	}
}

// Reference counts of LoadLibrary, imports and GetModuleHandleEx.
func TestFreeLibraryCounts(t *testing.T) {
	m := newModTest(t)
	m.dll("dep", testPE{exports: which(1)})
	m.dll("one", testPE{exports: which(2), imports: uses("dep")})
	m.dll("two", testPE{exports: which(3), imports: uses("dep", "one")})
	one := m.mustLoad("one")
	if m.mustLoad("ONE.dll") != one {
		t.Fatal("two modules")
	}
	m.wantLog("+dep +one")
	m.free(one)
	m.wantLog("")
	two := m.mustLoad("two")
	m.free(one) // still used by two
	m.wantLog("+two")
	m.wantLoaded("dep one two")
	dep := m.mustLoad("dep")
	m.free(two)
	m.wantLog("-two -one")
	m.wantLoaded("dep")
	m.free(dep)
	m.wantLog("-dep")
	m.wantLoaded("")
	for _, c := range []struct {
		h    uint64
		code uint32
	}{{dep, errModNotFound}, {0, errInvalidHandle}, {one + 0x1000, errModNotFound}, {0x12345000, errModNotFound},
		{0x12345001, 193}, {one | 2, 193}} {
		m.h.setLastError(0)
		if m.call("FreeLibrary", c.h) != 0 || m.h.lastError() != c.code {
			t.Fatalf("FreeLibrary(%#x): error %d, want %d", c.h, m.h.lastError(), c.code)
		}
	}
	// LdrUnloadDll
	dep = m.mustLoad("dep")
	if r := m.h.call(dNt, "LdrUnloadDll", dep); r != 0 {
		t.Fatalf("LdrUnloadDll = %#x", r)
	}
	m.wantLog("+dep -dep")
	if r := uint32(m.h.call(dNt, "LdrUnloadDll", dep)); r != 0xC0000135 {
		t.Fatalf("LdrUnloadDll = %#x", r)
	}

	const pin, unchanged, fromAddr = 1, 2, 4
	out := m.h.alloc(8)
	get := func(flags, arg uint64) {
		t.Helper()
		if m.call("GetModuleHandleExW", flags, arg, out) != 1 || m.h.r64(out) != dep {
			t.Fatalf("GetModuleHandleEx(%d) = %#x, error %d", flags, m.h.r64(out), m.h.lastError())
		}
	}
	dep = m.mustLoad("dep")
	get(0, m.h.wstr("dep"))
	get(unchanged, m.h.wstr("dep"))
	get(fromAddr, dep+0x1004)
	get(fromAddr|unchanged, dep+0x1004)
	m.free(dep)
	m.free(dep)
	m.wantLog("+dep")
	m.free(dep)
	m.wantLog("-dep")
	for _, c := range []struct {
		flags, arg, out uint64
		code            uint32
	}{{0, m.h.wstr("dep"), out, errModNotFound}, {fromAddr, dep, out, errModNotFound}, {pin | unchanged, m.h.wstr("kernel32"), out, errInvalidParameter},
		{8, m.h.wstr("kernel32"), out, errInvalidParameter}, {0, m.h.wstr("kernel32"), 0, errInvalidParameter}} {
		m.h.setLastError(0)
		m.h.w64(out, 1)
		if m.call("GetModuleHandleExW", c.flags, c.arg, c.out) != 0 || m.h.lastError() != c.code || c.out != 0 && m.h.r64(out) != 0 {
			t.Fatalf("GetModuleHandleEx(%d): error %d, want %d", c.flags, m.h.lastError(), c.code)
		}
	}
	dep = m.mustLoad("dep")
	get(pin, m.h.wstr("dep"))
	for range 3 {
		m.free(dep)
	}
	m.wantLog("+dep")
	// builtin modules cannot be unloaded
	k32 := m.mustLoad("kernel32")
	for range 3 {
		m.free(k32)
	}
	if m.mustLoad("kernel32") != k32 {
		t.Fatal("kernel32")
	}
}

// The program and its imports stay loaded.
func TestFreeLibraryStaticImports(t *testing.T) {
	m := newModTest(t)
	m.dll("sub", testPE{exports: which(1)})
	m.dll("imp", testPE{exports: which(2), imports: uses("sub")})
	exe, err := m.h.E.loadNative(m.host("app/test.exe"), m.win("app/test.exe"), testPE{exe: true, imports: uses("imp")}.build())
	if err != nil {
		t.Fatal(err)
	}
	m.h.E.exe = exe
	m.h.E.processInit()
	m.wantLog("+sub +imp")
	imp := m.call("GetModuleHandleW", m.h.wstr("imp"))
	for range 2 {
		m.free(imp)
		m.free(exe.Base)
		m.free(m.call("GetModuleHandleW", m.h.wstr("sub")))
	}
	m.wantLog("")
	m.want("imp.dll", 0, 2)
	// at exit every DLL is detached once, dependents first
	m.dll("dyn", testPE{exports: which(3), imports: uses("sub")})
	dyn := m.mustLoad("dyn")
	m.dll("gone", testPE{exports: which(4)})
	m.free(m.mustLoad("gone"))
	m.main["dyn"] = func(uint64) uint64 { m.free(imp); m.free(dyn); return 1 } // no effect any more
	m.wantLog("+dyn +gone -gone")
	if _, exited, code := m.h.tryCall(dUcrt, "exit", 3); !exited || code != 3 {
		t.Fatalf("exit: %v %d", exited, code)
	}
	m.wantLog("-dyn! -imp! -sub!")
}

// FreeLibrary and LoadLibrary in DllMain(DLL_PROCESS_DETACH).
func TestFreeLibraryInDllMain(t *testing.T) {
	m := newModTest(t)
	m.dll("side", testPE{exports: which(1)})
	m.dll("main", testPE{exports: which(2)})
	var side uint64
	m.main["main"] = func(reason uint64) uint64 {
		if reason == dllProcessAttach {
			side = m.mustLoad("side")
		} else {
			m.free(side)
			if m.call("GetModuleHandleW", m.h.wstr("side")) == 0 {
				t.Error("side went while main was unloading")
			}
		}
		return 1
	}
	m.free(m.mustLoad("main"))
	m.wantLog("+main +side -main -side")
	m.wantLoaded("")
	// a DLL that loads itself again stays
	m.dll("self", testPE{exports: which(3)})
	m.main["self"] = func(reason uint64) uint64 {
		if reason == dllProcessDetach {
			m.mustLoad("self")
		}
		return 1
	}
	b := m.mustLoad("self")
	m.free(b)
	m.wantLog("+self -self +self")
	delete(m.main, "self")
	m.free(b)
	m.wantLog("-self")
	m.wantLoaded("")
}

// Code that has run is gone with its DLL: another DLL at the same base runs
// its own, in this thread and in others; calls of the old one fault.
func TestUnloadedCode(t *testing.T) {
	m := newModTest(t)
	caller := m.call("VirtualAlloc", 0, 0x1000, 0x3000, 0x40)
	for i := range 5 {
		name := fmt.Sprintf("v%d", i)
		m.dll(name, testPE{exports: which(uint32(100 + i))})
		b := m.mustLoad(name)
		if b != 0x180000000 {
			t.Fatalf("base %#x", b)
		}
		fn := m.call("GetProcAddress", b, m.h.astr("Which"))
		if i == 0 { // a hot caller outside the DLLs, the same for all of them
			// push rbx; sub rsp,20h; mov ebx,20000; l: mov rax,fn; call rax; dec ebx; jnz l; add rsp,20h; pop rbx; ret
			c := binary.LittleEndian.AppendUint64([]byte{0x53, 0x48, 0x83, 0xEC, 0x20, 0xBB, 0x20, 0x4E, 0, 0, 0x48, 0xB8}, fn)
			m.h.write(caller, append(c, 0xFF, 0xD0, 0xFF, 0xCB, 0x75, 0xF0, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3))
		}
		if r := m.h.E.CallGuest(caller); r != uint64(100+i) {
			t.Fatalf("%s: Which = %d", name, r)
		}
		th := m.call("CreateThread", 0, 0, fn, 0, 0, 0)
		code := m.h.alloc(8)
		m.call("WaitForSingleObject", th, infinite)
		if m.call("GetExitCodeThread", th, code); m.h.r32(code) != uint32(100+i) {
			t.Fatalf("%s in a thread: %d", name, m.h.r32(code))
		}
		m.free(b)
		if i == 4 {
			if c, ok := faultOf(m.h, caller); !ok || c != cpu.ExcAccessViolation {
				t.Fatalf("call of unloaded code: %#x %v", c, ok)
			}
		}
	}
}

// faultOf calls fn and returns the status the process ends with.
func faultOf(h *testEmu, fn uint64, args ...uint64) (code uint32, ended bool) {
	cur := h.E.Cur
	defer func() {
		h.E.Cur = cur
		if r := recover(); r != nil {
			x, ok := r.(processExit)
			if !ok {
				panic(r)
			}
			code, ended = x.code, true
		}
	}()
	h.E.CallGuest(fn, args...)
	return 0, false
}

// A DLL that frees itself and returns: the return faults in the guest;
// FreeLibraryAndExitThread is the way to do it.
func TestFreeOwnLibrary(t *testing.T) {
	m := newModTest(t)
	api := func(name string) uint64 {
		k32, _ := m.h.E.LoadDLL(dK32)
		a, _ := m.h.E.GetExport(k32, name, 0, false)
		return a
	}
	write := func(base uint64, fn string) uint64 { // ...(base, 7) called from the DLL
		p := base + 0x1800 // behind the test DLL's data
		c := binary.LittleEndian.AppendUint64([]byte{0x48, 0x83, 0xEC, 0x28, 0x48, 0xB9}, base)
		c = append(c, 0xBA, 7, 0, 0, 0, 0x48, 0xB8)
		c = binary.LittleEndian.AppendUint64(c, api(fn))
		m.h.write(p, append(c, 0xFF, 0xD0, 0xB8, 9, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3))
		return p
	}
	m.dll("own", testPE{exports: which(1)})
	b := m.mustLoad("own")
	m.mustLoad("own")
	th := m.call("CreateThread", 0, 0, write(b, "FreeLibraryAndExitThread"), 0, 0, 0)
	m.call("WaitForSingleObject", th, infinite)
	code := m.h.alloc(8)
	if m.call("GetExitCodeThread", th, code); m.h.r32(code) != 7 {
		t.Fatalf("exit code %d", m.h.r32(code))
	}
	m.wantLog("+own")
	th = m.call("CreateThread", 0, 0, write(b, "FreeLibraryAndExitThread"), 0, 0, 0)
	m.call("WaitForSingleObject", th, infinite)
	m.wantLog("-own")
	m.wantLoaded("")
	b = m.mustLoad("own")
	if c, ended := faultOf(m.h, write(b, "FreeLibrary")); !ended || c != cpu.ExcAccessViolation {
		t.Fatalf("return to an unloaded DLL: %#x %v", c, ended)
	}
	m.wantLog("+own -own")
}

func TestFreeLibraryWhenCallbackReturns(t *testing.T) {
	m := newModTest(t)
	m.dll("cb", testPE{exports: which(1)})
	b := m.mustLoad("cb")
	work := m.h.E.stub("test", "callback", func(e *Emu) uint64 {
		if t := registry[dK32].funcs["FreeLibraryWhenCallbackReturns"]; t != nil {
			c := e.Cur.CPU
			c.R[cpu.RDX] = b // (instance, module)
			t.fn(e)
		}
		m.log = append(m.log, "callback")
		return 0
	})
	w := m.call("CreateThreadpoolWork", work, 0, 0)
	m.call("SubmitThreadpoolWork", w)
	m.call("WaitForThreadpoolWorkCallbacks", w, 0)
	m.call("Sleep", 20)
	m.wantLog("+cb callback -cb")
	m.wantLoaded("")
}

// Forwarded exports: the DLL they lead to is loaded, initialised and kept
// with the one that forwards.
func TestForwarderLoads(t *testing.T) {
	m := newModTest(t)
	m.dll("real", testPE{exports: which(5)})
	m.dll("mid", testPE{forward: map[string]string{"Which": "real.Which"}})
	m.dll("front", testPE{exports: map[string]uint32{"Other": 1}, forward: map[string]string{"Which": "mid.Which"}})
	front := m.mustLoad("front")
	m.wantLog("+front")
	if _, w := m.load("front", 0); w != 5 {
		t.Fatalf("Which = %d", w)
	}
	m.wantLog("+real +mid")
	m.free(front)
	m.wantLog("")
	m.free(front)
	m.wantLog("-mid -real -front") // the last initialised first
	m.wantLoaded("")
	// the forwarder of a DLL loaded before, used by an import
	front = m.mustLoad("front")
	m.dll("imp", testPE{exports: which(1), imports: uses("front")})
	m.wantLog("+front")
	imp := m.mustLoad("imp")
	m.wantLog("+real +mid +imp")
	m.free(front)
	m.free(imp)
	m.wantLog("-imp -mid -real -front")
	m.wantLoaded("")
	// the target fails to start
	front = m.mustLoad("front")
	m.main["real"] = fails
	if m.call("GetProcAddress", front, m.h.astr("Which")) != 0 {
		t.Fatal("GetProcAddress of a DLL that failed")
	}
	m.wantLog("+front +real -real")
	m.wantLoaded("front")
	if m.loadLib("imp") != 0 || m.h.lastError() != 1114 {
		t.Fatalf("error %d", m.h.lastError())
	}
	m.wantLog("+real -real")
	m.wantLoaded("front")
}

// Two modules of one name: when the first goes, the name is the other's.
func TestUnloadSharedName(t *testing.T) {
	m := newModTest(t)
	m.put("a/x.node", 1, nil)
	m.put("b/x.node", 2, nil)
	a, b := m.mustLoad(m.win("a/x.node")), m.mustLoad(m.win("b/x.node"))
	m.free(a)
	if got := m.call("GetModuleHandleW", m.h.wstr("x.node")); got != b {
		t.Fatalf("x.node = %#x, want %#x", got, b)
	}
}

// Static TLS: the slot of an unloaded DLL is used again, with fresh data in
// every thread. mylib prints when it is detached.
func TestUnloadTLS(t *testing.T) {
	h := newTestEmu(t)
	copyTestDLL(t, h)
	for range 4 {
		b := h.call(dK32, "LoadLibraryW", h.wstr("mylib.dll"))
		if b == 0 {
			t.Fatalf("error %d", h.lastError())
		}
		add := h.call(dK32, "GetProcAddress", b, h.astr("mylib_add"))
		if r := h.E.CallGuest(add, 2, 3); r != 1005 {
			t.Fatalf("mylib_add = %d", r)
		}
		if n := h.E.CallGuest(h.call(dK32, "GetProcAddress", b, h.astr("mylib_tcount"))); n != 1 {
			t.Fatalf("tcount = %d", n)
		}
		th := h.call(dK32, "CreateThread", 0, 0, add, 0, 0, 0)
		h.call(dK32, "WaitForSingleObject", th, infinite)
		if h.call(dK32, "FreeLibrary", b) != 1 {
			t.Fatal("FreeLibrary")
		}
		// a thread without the DLL
		th = h.call(dK32, "CreateThread", 0, 0, h.E.stub("test", "nothing", retZero), 0, 0, 0)
		h.call(dK32, "WaitForSingleObject", th, infinite)
	}
	if n := len(h.E.tlsModules); n > 1 {
		t.Fatalf("%d TLS slots", n)
	}
	if got := strings.Count(h.stdout(), "mylib detach\n"); got != 4 {
		t.Fatalf("%d detach messages", got)
	}
}

// What an unloaded DLL leaves behind faults in the guest when it is used:
// atexit functions; its dynamic function tables are not looked at.
func TestUnloadLeftovers(t *testing.T) {
	m := newModTest(t)
	m.dll("left", testPE{exports: which(1)})
	b := m.mustLoad("left")
	fn := m.call("GetProcAddress", b, m.h.astr("Which"))
	m.h.call(dUcrt, "_crt_atexit", fn)
	m.call("RtlAddFunctionTable", b+0x1800, 4, b)
	m.call("RtlAddGrowableFunctionTable", m.h.alloc(8), b+0x1840, 4, 8, b, b+0x2000)
	m.free(b)
	base := m.h.alloc(8)
	if r := m.call("RtlLookupFunctionEntry", fn, base, 0); r != 0 {
		t.Fatalf("RtlLookupFunctionEntry = %#x", r)
	}
	if _, exited, code := m.h.tryCall(dUcrt, "exit", 0); !exited || code != cpu.ExcAccessViolation {
		t.Fatalf("exit: %v %#x", exited, code)
	}
}

// The loader lock: a load of a DLL that another thread is initialising waits
// for the outcome.
func TestLoaderLock(t *testing.T) {
	m := newModTest(t)
	m.dll("slow", testPE{exports: which(1)})
	result := uint64(0)
	m.main["slow"] = func(reason uint64) uint64 {
		if reason == dllProcessAttach && result == 0 {
			result = 1
			m.call("Sleep", 30) // the other thread runs
			return 0
		}
		return 1
	}
	k32, _ := m.h.E.LoadDLL(dK32)
	load, _ := m.h.E.GetExport(k32, "LoadLibraryW", 0, false)
	th := m.call("CreateThread", 0, 0, load, m.h.wstr("slow"), 0, 0)
	if m.loadLib("slow") != 0 || m.h.lastError() != 1114 {
		t.Fatalf("first load: error %d", m.h.lastError())
	}
	m.call("WaitForSingleObject", th, infinite)
	m.wantLog("+slow -slow +slow")
	m.wantLoaded("slow")
}
