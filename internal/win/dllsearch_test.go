package win

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"winemu/internal/pe"
)

// dllDirs is a set of test directories with their Windows paths.
type dllTree struct {
	h    *testEmu
	root string
}

func newDLLTree(t *testing.T) *dllTree {
	h := newTestEmu(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &dllTree{h, root}
	// an empty working directory and application directory
	d.mkdir("cwd")
	h.E.fs.cwd = d.win("cwd")
	d.mkdir("app")
	h.E.exeHost = d.host("app/test.exe")
	return d
}

func (d *dllTree) host(p string) string { return filepath.Join(d.root, p) }
func (d *dllTree) win(p string) string  { return d.h.E.fs.toWin(d.host(p)) }
func (d *dllTree) mkdir(p string) {
	if err := os.MkdirAll(d.host(p), 0o755); err != nil {
		d.h.t.Fatal(err)
	}
}

// put writes a DLL exporting Which (returns v) at p.
func (d *dllTree) put(p string, v uint32, imports map[string][]string) {
	d.h.t.Helper()
	d.mkdir(filepath.Dir(p))
	b := testPE{exports: map[string]uint32{"Which": v}, imports: imports}.build()
	if err := os.WriteFile(d.host(p), b, 0o644); err != nil {
		d.h.t.Fatal(err)
	}
}

// load is LoadLibraryExW; it returns the module and what its Which returns.
func (d *dllTree) load(name string, flags uint64) (mod, which uint64) {
	d.h.t.Helper()
	d.h.setLastError(0)
	mod = d.h.call(dK32, "LoadLibraryExW", d.h.wstr(name), 0, flags)
	if mod == 0 {
		return 0, 0
	}
	fn := d.h.call(dK32, "GetProcAddress", mod, d.h.astr("Which"))
	if fn == 0 {
		d.h.t.Fatalf("%s: no Which", name)
	}
	return mod, d.h.E.CallGuest(fn)
}

func (d *dllTree) want(name string, flags, which uint64) {
	d.h.t.Helper()
	if _, w := d.load(name, flags); w != which {
		d.h.t.Fatalf("LoadLibraryEx(%s, %#x) found %d (error %d), want %d", name, flags, w, d.h.lastError(), which)
	}
}

func (d *dllTree) wantErr(name string, flags uint64, code uint32) {
	d.h.t.Helper()
	if m, w := d.load(name, flags); m != 0 || d.h.lastError() != code {
		d.h.t.Fatalf("LoadLibraryEx(%s, %#x) = %#x (%d), error %d; want error %d", name, flags, m, w, d.h.lastError(), code)
	}
}

// A plugin with a sibling dependency: found with LOAD_WITH_ALTERED_SEARCH_PATH
// or LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, not with a plain LoadLibrary.
func TestDLLSiblingDependency(t *testing.T) {
	for _, flags := range []uint64{loadWithAlteredSearchPath, loadLibrarySearchDLLLoadDir | loadLibrarySearchDefault} {
		d := newDLLTree(t)
		d.put("plug/dep.dll", 7, nil)
		d.put("plug/plugin.dll", 1, map[string][]string{"dep.dll": {"Which"}})
		d.wantErr(d.win("plug/plugin.dll"), 0, errModNotFound)
		if d.h.E.modByName["plugin.dll"] != nil || len(d.h.E.moduleNames("plugin.dll")) != 0 {
			t.Fatal("the failed load left plugin.dll registered")
		}
		d.want(d.win("plug/plugin.dll"), flags, 1)
		// dep is loaded now, and found by its name
		d.want("DEP", 0, 7)
		// the load order of the call is over: other names are not searched there
		d.put("plug/other.dll", 9, nil)
		d.wantErr("other.dll", 0, errModNotFound)
	}
}

func TestDLLStandardOrder(t *testing.T) {
	d := newDLLTree(t)
	d.mkdir("path2")
	d.h.E.setEnv("PATH", `C:\windows\system32;`+d.win("path1")+`;"`+d.win("path2")+`"`)
	sys := d.h.E.fs.toHost(`C:\windows\system32`)
	win := d.h.E.fs.toHost(`C:\windows`)
	all := []string{"a1", "a2", "a3", "a4", "a5", "a6"}
	put := func(n string, v uint32, from int) {
		b := testPE{exports: map[string]uint32{"Which": v}}.build()
		dirs := []string{d.host("app"), sys, win, d.host("cwd"), d.host("path1"), d.host("path2")}
		if err := os.WriteFile(filepath.Join(dirs[from], n+".dll"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d.mkdir("path1")
	for i, n := range all { // n exists in directories i and later
		for j := i; j < len(all); j++ {
			put(n, uint32(j+1), j)
		}
	}
	for i, n := range all {
		d.want(strings.ToUpper(n), 0, uint64(i+1))
	}
	d.wantErr("nothere.dll", 0, errModNotFound)
}

func TestSetDllDirectory(t *testing.T) {
	d := newDLLTree(t)
	for _, n := range []string{"m1", "m2", "m3", "m4"} {
		d.put("cwd/"+n+".dll", 1, nil)
		d.put("extra/"+n+".dll", 2, nil)
	}
	d.want("m1.dll", 0, 1)
	if d.h.call(dK32, "SetDllDirectoryW", d.h.wstr(d.win("extra"))) != 1 {
		t.Fatal("SetDllDirectory")
	}
	buf := d.h.alloc(1024)
	if n := d.h.call(dK32, "GetDllDirectoryW", 512, buf); d.h.readWStr(buf) != d.win("extra") || int(n) != len(d.win("extra")) {
		t.Fatalf("GetDllDirectory = %d %q", n, d.h.readWStr(buf))
	}
	d.want("m2.dll", 0, 2)
	d.h.call(dK32, "SetDllDirectoryA", d.h.astr("")) // neither
	d.wantErr("m3.dll", 0, errModNotFound)
	d.h.call(dK32, "SetDllDirectoryW", 0)
	d.want("m3.dll", 0, 1)
	if r := d.h.call(dK32, "SetDllDirectoryW", d.h.wstr(`C:\a;C:\b`)); r != 0 || d.h.lastError() != errInvalidParameter {
		t.Fatalf("directory with ; = %d, %d", r, d.h.lastError())
	}
}

func TestDLLSearchFlags(t *testing.T) {
	d := newDLLTree(t)
	for _, n := range []string{"f1", "f2", "f3", "f4", "f5", "f6"} {
		d.put("app/"+n+".dll", 1, nil)
		d.put("user/"+n+".dll", 2, nil)
		d.put("cwd/"+n+".dll", 3, nil)
	}
	for _, n := range []string{"g1", "g2"} {
		d.put("user/"+n+".dll", 2, nil)
		d.put("cwd/"+n+".dll", 3, nil)
	}
	if c := d.h.call(dK32, "AddDllDirectory", d.h.wstr("user")); c != 0 || d.h.lastError() != errInvalidParameter {
		t.Fatalf("relative AddDllDirectory = %#x, %d", c, d.h.lastError())
	}
	if c := d.h.call(dK32, "AddDllDirectory", d.h.wstr(d.win("nodir"))); c != 0 || d.h.lastError() != errFileNotFound {
		t.Fatalf("missing AddDllDirectory = %#x, %d", c, d.h.lastError())
	}
	c := d.h.call(dK32, "AddDllDirectory", d.h.wstr(d.win("user")))
	if c == 0 {
		t.Fatal("AddDllDirectory")
	}
	d.want("f1.dll", loadLibrarySearchUserDirs, 2)
	d.want("f2.dll", loadLibrarySearchDefault, 1)
	d.want("f3.dll", loadLibrarySearchAppDir|loadLibrarySearchUserDirs, 1)
	d.wantErr("f4.dll", loadLibrarySearchSystem32, errModNotFound)
	d.wantErr("f4.dll", loadLibrarySearchDLLLoadDir, errInvalidParameter) // needs a full path
	d.wantErr(d.win("app/f4.dll"), loadLibrarySearchDefault|loadWithAlteredSearchPath, errInvalidParameter)
	// KnownDLLs are always found
	if m := d.h.call(dK32, "LoadLibraryExW", d.h.wstr("shell32.dll"), 0, loadLibrarySearchUserDirs); m == 0 {
		t.Fatal("shell32 with USER_DIRS")
	}
	for _, f := range []uint64{0, loadLibrarySearchDLLLoadDir, 0x4000} {
		if r := d.h.call(dK32, "SetDefaultDllDirectories", f); r != 0 || d.h.lastError() != errInvalidParameter {
			t.Fatalf("SetDefaultDllDirectories(%#x) = %d, %d", f, r, d.h.lastError())
		}
	}
	d.h.call(dK32, "SetDefaultDllDirectories", loadLibrarySearchUserDirs)
	d.want("g1.dll", 0, 2)
	if d.h.call(dK32, "RemoveDllDirectory", c) != 1 {
		t.Fatal("RemoveDllDirectory")
	}
	if d.h.call(dK32, "RemoveDllDirectory", c) != 0 || d.h.lastError() != errInvalidParameter {
		t.Fatal("second RemoveDllDirectory")
	}
	d.wantErr("g2.dll", 0, errModNotFound)
}

// Modules of the same name in two directories are two modules; a path is
// not searched for elsewhere; a trailing dot means no extension.
func TestDLLPaths(t *testing.T) {
	d := newDLLTree(t)
	d.put("a/x.node", 1, nil)
	d.put("b/x.node", 2, nil)
	d.put("cwd/sub/rel.dll", 3, nil)
	d.put("cwd/noext", 4, nil)
	d.put("cwd/only.dll", 5, nil)
	d.want(d.win("a/x.node"), 0, 1)
	d.want(d.win("b/x.node"), 0, 2)
	d.want("x.node", 0, 1)
	ma, _ := d.load(d.win("a/x.node"), 0)
	mb, _ := d.load(d.win("b/x.node"), 0)
	if ma == mb {
		t.Fatal("one module for two files")
	}
	if m := d.h.call(dK32, "GetModuleHandleW", d.h.wstr(d.win("b/X.NODE"))); m != mb {
		t.Fatalf("GetModuleHandle(b) = %#x, want %#x", m, mb)
	}
	if m := d.h.call(dK32, "GetModuleHandleW", d.h.wstr(d.win("c/x.node"))); m != 0 || d.h.lastError() != errModNotFound {
		t.Fatalf("GetModuleHandle(c) = %#x", m)
	}
	d.want(`sub\rel`, 0, 3)
	d.want("noext.", 0, 4)
	d.wantErr("noext", 0, errModNotFound)
	d.wantErr(d.win("a/only.dll"), 0, errModNotFound)
	// the emulated DLLs are in system32, whatever the spelling
	for _, n := range []string{`C:\Windows\System32\KERNEL32.DLL`, `c:/windows/system32/winmm.dll`, "kernel32"} {
		if m := d.h.call(dK32, "LoadLibraryW", d.h.wstr(n)); m == 0 {
			t.Fatalf("LoadLibrary(%s) failed: %d", n, d.h.lastError())
		}
	}
}

func TestLoadLibraryErrors(t *testing.T) {
	d := newDLLTree(t)
	write := func(n string, b []byte) {
		if err := os.WriteFile(d.host("cwd/"+n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("x86.dll", testPE{machine: pe.MachineI386}.build())
	write("arm.dll", testPE{machine: pe.MachineARM64}.build())
	write("junk.dll", []byte("hello"))
	for _, n := range []string{"x86.dll", "arm.dll", "junk.dll"} {
		d.wantErr(n, 0, 193)
	}
	d.put("cwd/dep2.dll", 1, nil)
	d.put("cwd/badimp.dll", 1, map[string][]string{"dep2.dll": {"NoSuch"}})
	d.wantErr("badimp.dll", 0, errProcNotFound)
	// a later load of the dependency is a fresh one
	d.want("dep2.dll", 0, 1)
	d.put("cwd/badimp.dll", 6, nil)
	d.want("badimp.dll", 0, 6)
}

// moduleNames lists the loaded modules with that name.
func (e *Emu) moduleNames(name string) (out []*Module) {
	for _, m := range e.modules {
		if lower(m.Name) == name {
			out = append(out, m)
		}
	}
	return
}

func TestParseExeErrors(t *testing.T) {
	for name, c := range map[string]struct {
		pe   testPE
		want string
	}{
		"x86":     {testPE{exe: true, machine: pe.MachineI386}, "32-bit (x86)"},
		"arm64":   {testPE{exe: true, machine: pe.MachineARM64}, "ARM64"},
		"il-only": {testPE{exe: true, machine: pe.MachineI386, managed: true}, ".NET"},
		"managed": {testPE{exe: true, managed: true}, ".NET"},
		"dll":     {testPE{}, "DLL"},
		"itanium": {testPE{exe: true, machine: 0x200}, "0x200"},
	} {
		p := filepath.Join(t.TempDir(), name+".exe")
		if err := os.WriteFile(p, c.pe.build(), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := parseExe(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
		}
	}
	p := filepath.Join(t.TempDir(), "ok.exe")
	if err := os.WriteFile(p, testPE{exe: true}.build(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseExe(p); err != nil {
		t.Error(err)
	}
}

func TestMissingImports(t *testing.T) {
	dir := t.TempDir()
	write := func(n string, p testPE) {
		if err := os.WriteFile(filepath.Join(dir, n), p.build(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("main.exe", testPE{exe: true,
		imports: map[string][]string{"KERNEL32.dll": {"ExitProcess", "NoSuchFn"}, "near.dll": {"Which", "Gone"}, "api-ms-win-core-file-l1-1-0.dll": {"ReadFile"}},
		delay:   map[string][]string{"far.dll": {"F"}, "kernel32.dll": {"Sleep", "LateFn"}}})
	write("near.dll", testPE{exports: map[string]uint32{"Which": 1}, imports: map[string][]string{"ntdll.dll": {"NtNoSuch"}}})
	prefix := filepath.Join(dir, "prefix")
	got, err := MissingImports(filepath.Join(dir, "main.exe"), prefix)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, m := range got {
		lines = append(lines, m.String())
	}
	want := []string{
		"far.dll not found (delay-load) [main.exe]",
		"kernel32.dll!LateFn (delay-load) [main.exe]",
		"kernel32.dll!NoSuchFn [main.exe]",
		"near.dll!Gone [main.exe]",
		"ntdll.dll!NtNoSuch [near.dll]",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if _, err := os.Stat(prefix); err == nil {
		t.Fatal("-imports created the prefix")
	}
}

// IsProcessorFeaturePresent and KUSER_SHARED_DATA agree with the emulated
// CPUID.
func TestProcessorFeatures(t *testing.T) {
	h := newTestEmu(t)
	// cpuid(leaf ecx): mov eax,ecx; xor ecx,ecx; push rbx; cpuid; pack EBX/ECX/EDX at [r8]
	code := h.alloc(64)
	h.write(code, []byte{0x49, 0x89, 0xD0, // mov r8, rdx
		0x89, 0xC8, 0x31, 0xC9, 0x53, 0x0F, 0xA2, // mov eax,ecx; xor ecx,ecx; push rbx; cpuid
		0x41, 0x89, 0x18, 0x41, 0x89, 0x48, 0x04, 0x41, 0x89, 0x50, 0x08, 0x5B, 0xC3})
	cpuid := func(leaf uint64) (b, c, d uint32) {
		out := h.alloc(16)
		h.E.CallGuest(code, leaf, out)
		return h.r32(out), h.r32(out + 4), h.r32(out + 8)
	}
	_, c1, d1 := cpuid(1)
	b7, _, _ := cpuid(7)
	_, _, dx := cpuid(0x80000001)
	if d1 == 0 {
		t.Fatal("cpuid helper")
	}
	bit := func(v uint32, n int) bool { return v>>n&1 != 0 }
	want := map[uint32]bool{
		0: false, 1: false, 2: bit(d1, 8), 3: bit(d1, 23), 6: bit(d1, 25), 7: bit(dx, 31), 8: bit(d1, 4),
		9: true, 10: bit(d1, 26), 12: bit(dx, 20), 13: bit(c1, 0), 14: bit(c1, 13), 17: bit(c1, 27),
		20: false, 21: false, 22: bit(b7, 0), 23: true, 28: bit(c1, 30), 32: bit(dx, 27), 36: bit(c1, 9),
		37: bit(c1, 19), 38: bit(c1, 20), 39: bit(c1, 28), 40: bit(b7, 5), 41: bit(b7, 16), 42: bit(b7, 9), 1000: false,
	}
	for f, w := range want {
		if got := h.call(dK32, "IsProcessorFeaturePresent", uint64(f)); got != b2u(w) {
			t.Errorf("feature %d = %d, want %v", f, got, w)
		}
		if f < 64 {
			if got := h.E.Mem.R8(kuserBase + 0x274 + uint64(f)); uint64(got) != b2u(w) {
				t.Errorf("KUSER feature %d = %d, want %v", f, got, w)
			}
		}
	}
}
