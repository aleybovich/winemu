package win

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"winemu/internal/pe"
)

func utf16le(s string) (b []byte) {
	for _, c := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, c)
	}
	return b
}

// strBlock is a block of 16 strings.
func strBlock(m map[int]string) (b []byte) {
	for i := range 16 {
		s := utf16le(m[i])
		b = append(le.AppendUint16(b, uint16(len(s)/2)), s...)
	}
	return b
}

// msgTable is a message table of one block.
func msgTable(lo int, unicode bool, texts ...string) (b []byte) {
	for _, v := range []int{1, lo, lo + len(texts) - 1, 16} {
		b = le.AppendUint32(b, uint32(v))
	}
	for _, t := range texts {
		s := append([]byte(t), 0)
		if unicode {
			s = utf16le(t + "\x00")
		}
		for len(s)%4 != 0 {
			s = append(s, 0)
		}
		b = le.AppendUint16(b, uint16(4+len(s)))
		b = append(le.AppendUint16(b, uint16(b2u(unicode))), s...)
	}
	return b
}

// verBlock is a block of version information.
func verBlock(key string, text string, bin []byte, children ...[]byte) []byte {
	b := make([]byte, 6)
	b = append(b, utf16le(key+"\x00")...)
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	pad()
	if text != "" {
		v := utf16le(text + "\x00")
		le.PutUint16(b[2:], uint16(len(v)/2))
		le.PutUint16(b[4:], 1)
		b = append(b, v...)
	} else {
		le.PutUint16(b[2:], uint16(len(bin)))
		b = append(b, bin...)
	}
	for _, c := range children {
		pad()
		b = append(b, c...)
	}
	le.PutUint16(b, uint16(len(b)))
	return b
}

func testVersion() []byte {
	fixed := make([]byte, 52)
	le.PutUint32(fixed, 0xFEEF04BD)
	return verBlock("VS_VERSION_INFO", "", fixed,
		verBlock("StringFileInfo", "", nil, verBlock("040904B0", "", nil,
			verBlock("CompanyName", "Größe €", nil), verBlock("FileVersion", "1.2.3", nil))),
		verBlock("VarFileInfo", "", nil, verBlock("Translation", "", []byte{9, 4, 0xB0, 4})))
}

func resTestPE(p testPE) testPE {
	p.rsrc = []testRes{
		{"MyType", 1, 0, []byte("lower")}, // not uppercase: FindResource never finds it
		{"TYPE", "NAME", 0, []byte("named")},
		{"TYPE", 7, 0, []byte("seven")},
		{6, 1, 0x409, strBlock(map[int]string{1: "first", 15: "Größe €"})},
		{6, 4096, 0x409, strBlock(map[int]string{14: "last"})},
		{10, 1, 0x407, []byte("de")},
		{10, 1, 0x409, []byte("en-us")},
		{10, 2, 0x407, []byte("de")},
		{10, 2, 0x809, []byte("en-gb")},
		{10, 3, 0x007, []byte("de")},
		{10, 3, 0x009, []byte("en")},
		{10, 4, 0x000, []byte("neutral")},
		{10, 4, 0x409, []byte("en-us")},
		{11, 1, 0x407, msgTable(100, true, "deutsch %1\r\n")},
		{11, 1, 0x409, msgTable(100, true, "hello %1.\r\n", "zwei €")},
		{16, 1, 0x409, testVersion()},
	}
	return p
}

// resHandles loads the file in every way and calls f.
func resHandles(t *testing.T, f func(t *testing.T, m *modTest, h uint64)) {
	for _, c := range []struct {
		name  string
		p     testPE
		flags uint64
	}{
		{"module", testPE{}, 0},
		{"no resolve", testPE{}, dontResolveDllReferences},
		{"data file", testPE{}, loadLibraryAsDatafile},
		{"image resource", testPE{}, loadLibraryAsImageRes},
		{"x86 data file", testPE{machine: pe.MachineI386}, loadLibraryAsDatafile},
		{"x86 image resource", testPE{machine: pe.MachineI386}, loadLibraryAsImageRes},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newModTest(t)
			m.mkdir("cwd")
			if err := os.WriteFile(m.host("cwd/res.dll"), resTestPE(c.p).build(), 0o644); err != nil {
				t.Fatal(err)
			}
			h := m.call("LoadLibraryExW", m.h.wstr("res.dll"), 0, c.flags)
			if h == 0 {
				t.Fatalf("error %d", m.h.lastError())
			}
			f(t, m, h)
		})
	}
}

func TestFindResource(t *testing.T) {
	resHandles(t, func(t *testing.T, m *modTest, mod uint64) {
		a, w := m.h.astr, m.h.wstr
		const none = 0xFFFF // FindResource
		for i, c := range []struct {
			typ, name any
			lang      uint64
			want      string
			code      uint32
		}{
			{"type", "name", none, "named", 0}, {"TyPe", "#7", none, "seven", 0}, {"TYPE", "#07x", none, "seven", 0},
			{"#10", "#1", none, "en-us", 0}, {10, 1, none, "en-us", 0},
			{"MyType", 1, none, "", 1813}, {"MYTYPE", 1, none, "", 1813}, {"NOPE", 1, none, "", 1813}, {5, 1, none, "", 1813},
			{0, 1, none, "", 1813}, {"TYPE", "#8", none, "", 1814}, {"TYPE", "NOPE", none, "", 1814}, {10, 99, none, "", 1814},
			{"#70000", 1, none, "", 87}, {10, "#70000", none, "", 87}, {10, "#-1", none, "", 87}, {"#x", 1, none, "", 1813},
			{10, 1, 0x407, "de", 0}, {10, 1, 0x40C, "", 1815}, {10, 1, 0, "en-us", 0}, {10, 1, 0x400, "en-us", 0},
			{10, 2, none, "de", 0},                               // none fits: the first
			{10, 2, 0x809, "en-gb", 0}, {10, 2, 0x409, "", 1815}, // a language asked for is kept to
			{10, 3, none, "en", 0}, {10, 3, 0x407, "de", 0}, {10, 3, 0x1009, "en", 0},
			{10, 4, none, "neutral", 0}, {10, 4, 0x409, "en-us", 0}, {10, 4, 0x407, "neutral", 0},
		} {
			for _, wide := range []bool{false, true} {
				fn, str := "FindResource", a
				if wide {
					str = w
				}
				arg := func(v any) uint64 {
					if s, ok := v.(string); ok {
						return str(s)
					}
					return uint64(v.(int))
				}
				args := []uint64{mod, arg(c.name), arg(c.typ)}
				if c.lang != none {
					fn, args = "FindResourceEx", []uint64{mod, arg(c.typ), arg(c.name), c.lang}
				}
				fn += map[bool]string{false: "A", true: "W"}[wide]
				m.h.setLastError(0)
				r := m.call(fn, args...)
				if (r == 0) != (c.code != 0) || m.h.lastError() != c.code {
					t.Fatalf("%d %s(%v, %v, %#x) = %#x, error %d, want %d", i, fn, c.typ, c.name, c.lang, r, m.h.lastError(), c.code)
				}
				if r == 0 {
					continue
				}
				p := m.call("LockResource", m.call("LoadResource", mod, r))
				if n := m.call("SizeofResource", mod, r); string(m.h.read(p, int(n))) != c.want {
					t.Fatalf("%d %s: %q", i, fn, m.h.read(p, int(n)))
				}
				if m.call("FreeResource", p) != 0 {
					t.Fatal("FreeResource")
				}
			}
		}
		if m.call("LoadResource", mod, 0) != 0 || m.call("SizeofResource", mod, 0) != 0 || m.call("LockResource", 0) != 0 {
			t.Fatal("NULL resource")
		}
	})
}

// No resources at all, a broken directory, the program's own resources.
func TestFindResourceModules(t *testing.T) {
	m := newModTest(t)
	m.dll("plain", testPE{})
	if r := m.call("FindResourceW", m.mustLoad("plain"), 1, 10); r != 0 || m.h.lastError() != 1812 {
		t.Fatalf("%#x %d", r, m.h.lastError())
	}
	if r := m.call("FindResourceW", m.call("GetModuleHandleW", m.h.wstr("kernel32")), 1, 10); r != 0 || m.h.lastError() != 1812 {
		t.Fatalf("%#x %d", r, m.h.lastError())
	}
	p := resTestPE(testPE{exe: true})
	exe, err := m.h.E.loadNative(m.host("app/test.exe"), m.win("app/test.exe"), p.build())
	if err != nil {
		t.Fatal(err)
	}
	m.h.E.exe = exe
	r := m.call("FindResourceW", 0, 7, m.h.wstr("TYPE"))
	if r == 0 || m.h.readAStr(m.call("LoadResource", 0, r))[:5] != "seven" {
		t.Fatalf("the program's: %#x %d", r, m.h.lastError())
	}
	rs, _ := m.h.E.resourceSection(0)
	for i := range 6 { // subdirectories far away
		m.h.w32(rs+16+8*uint64(i)+4, 0xFFFFFFF0)
	}
	if r := m.call("FindResourceW", 0, 1, 10); r != 0 || m.h.lastError() != errNoAccess {
		t.Fatalf("broken directory: %#x %d", r, m.h.lastError())
	}
}

func TestLoadString(t *testing.T) {
	resHandles(t, func(t *testing.T, m *modTest, mod uint64) {
		buf := m.h.alloc(64)
		load := func(fn string, id, n uint64) int32 {
			m.h.write(buf, []byte(strings.Repeat("\xCC", 64)))
			m.h.setLastError(99)
			return int32(m.h.call(dUser, fn, mod, id, buf, n))
		}
		for _, c := range []struct {
			id, n    uint64
			a, w     string
			ra, rw   int32
			code     uint32
			untouchA bool
		}{
			{id: 1, n: 30, a: "first", w: "first", ra: 5, rw: 5, code: 99},
			{id: 0x80000001, n: 30, a: "first", w: "first", ra: 5, rw: 5, code: 99}, // the high word is ignored
			{id: 15, n: 30, a: "Größe €", w: "Größe €", ra: 11, rw: 7, code: 99},
			{id: 15, n: 11, a: "Größe ", w: "Größe €", ra: 8, rw: 7, code: 99}, // a character is not cut
			{id: 1, n: 5, a: "firs", w: "firs", ra: 4, rw: 4, code: 99},
			{id: 1, n: 1, code: 99},
			{id: 65534, n: 30, a: "last", w: "last", ra: 4, rw: 4, code: 99},
			{id: 2, n: 30, code: 99},
			{id: 0xBEEF, n: 30, code: 1814},
		} {
			if r := load("LoadStringA", c.id, c.n); r != c.ra || m.h.readAStr(buf) != c.a || m.h.lastError() != c.code {
				t.Fatalf("A %d/%d: %d %q, error %d", c.id, c.n, r, m.h.readAStr(buf), m.h.lastError())
			}
			if r := load("LoadStringW", c.id, c.n); r != c.rw || m.h.readWStr(buf) != c.w || m.h.lastError() != c.code {
				t.Fatalf("W %d/%d: %d %q, error %d", c.id, c.n, r, m.h.readWStr(buf), m.h.lastError())
			}
		}
		if r := load("LoadStringA", 1, 0); r != -1 {
			t.Fatalf("A without a buffer size: %d", r)
		}
		if r := load("LoadStringW", 15, 0); r != 7 || m.h.readWStrN(m.h.r64(buf), 7) != "Größe €" {
			t.Fatalf("W pointer: %d", r)
		}
		if r := load("LoadStringW", 0xBEEF, 0); r != 0 || m.h.r64(buf) != 0xCCCCCCCCCCCCCCCC || m.h.lastError() != 1814 {
			t.Fatalf("W pointer of a missing string: %d", r)
		}
		if m.h.call(dUser, "LoadStringW", mod, 1, 0, 9) != 0 {
			t.Fatal("NULL buffer")
		}
	})
}

func TestFormatMessageModule(t *testing.T) {
	resHandles(t, func(t *testing.T, m *modTest, mod uint64) {
		buf := m.h.alloc(512)
		args := m.h.alloc(8)
		m.h.w64(args, m.h.wstr("you"))
		for _, c := range []struct {
			flags, id, lang uint64
			want            string
			code            uint32
		}{
			{fmHModule | fmArray, 100, 0, "hello you.\r\n", 0},
			{fmHModule | fmArray, 100, 0x407, "deutsch you\r\n", 0},
			{fmHModule | fmIgnore, 101, 0, "zwei €", 0},
			{fmHModule | fmIgnore, 102, 0, "", errMrMidNotFound},
			{fmHModule | fmIgnore, 99, 0, "", errMrMidNotFound},
			{fmHModule | fmIgnore, 100, 0x40C, "", 1815},
			{fmHModule | fmSystem | fmIgnore, 2, 0, fileNotFoundText + "\r\n", 0},
			{fmHModule | fmSystem | fmIgnore, 101, 0, "zwei €", 0},
		} {
			r := m.call("FormatMessageW", c.flags, mod, c.id, c.lang, buf, 200, args)
			if (r == 0) != (c.code != 0) || r == 0 && m.h.lastError() != c.code || r != 0 && m.h.readWStr(buf) != c.want {
				t.Fatalf("%+v: %d %q, error %d", c, r, m.h.readWStr(buf), m.h.lastError())
			}
		}
	})
	m := newModTest(t)
	p := testPE{rsrc: []testRes{{11, 1, 0x409, msgTable(5, false, "ansi")}}}
	m.dll("ansi", p)
	m.dll("plain", testPE{})
	m.dll("other", testPE{rsrc: []testRes{{10, 1, 0, nil}}})
	buf := m.h.alloc(512)
	if m.call("FormatMessageA", fmHModule|fmIgnore, m.mustLoad("ansi"), 5, 0, buf, 100, 0) != 4 || m.h.readAStr(buf) != "ansi" {
		t.Fatalf("%q %d", m.h.readAStr(buf), m.h.lastError())
	}
	secExpectFail(t, m.h, "no resources", m.call("FormatMessageA", fmHModule|fmIgnore, m.mustLoad("plain"), 5, 0, buf, 100, 0), 1812)
	secExpectFail(t, m.h, "no table", m.call("FormatMessageA", fmHModule|fmIgnore, m.mustLoad("other"), 5, 0, buf, 100, 0), 1813)
	if m.call("FormatMessageA", fmHModule|fmIgnore, m.call("GetModuleHandleW", m.h.wstr("kernel32")), 2, 0, buf, 100, 0) == 0 {
		t.Fatal("kernel32 has the system's messages")
	}
}

func TestFileVersionInfo(t *testing.T) {
	const ver = "version.dll"
	m := newModTest(t)
	m.mkdir("cwd")
	for name, p := range map[string]testPE{"v64": resTestPE(testPE{}), "v32": resTestPE(testPE{machine: pe.MachineI386}), "none": {}} {
		if err := os.WriteFile(m.host("cwd/"+name+".dll"), p.build(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(m.host("cwd/text.dll"), []byte("text"), 0o644)
	out, n := m.h.alloc(8), m.h.alloc(8)
	for _, loaded := range []bool{false, true} {
		if loaded {
			m.mustLoad("v64.dll")
		}
		for _, name := range []string{"v64.dll", "v32.dll"} {
			for _, w := range []string{"A", "W"} {
				str, get := m.h.astr, m.h.readAStr
				if w == "W" {
					str, get = m.h.wstr, m.h.readWStr
				}
				size := m.h.call(ver, "GetFileVersionInfoSize"+w, str(name), out)
				if size < uint64(len(testVersion())) {
					t.Fatalf("%s%s: size %d, error %d", name, w, size, m.h.lastError())
				}
				if s2 := m.h.call(ver, "GetFileVersionInfoSizeEx"+w, 1, str(name), out); s2 != size {
					t.Fatalf("SizeEx %d", s2)
				}
				for _, fn := range []string{"GetFileVersionInfo", "GetFileVersionInfoEx"} {
					buf := m.h.alloc(int(size))
					args := []uint64{str(name), 0, size, buf}
					if fn == "GetFileVersionInfoEx" {
						args = append([]uint64{1}, args...)
					}
					if m.h.call(ver, fn+w, args...) != 1 {
						t.Fatalf("%s%s: error %d", fn, w, m.h.lastError())
					}
					query := func(path string) bool {
						return m.h.call(ver, "VerQueryValue"+w, buf, str(path), out, n) == 1
					}
					if !query(`\`) || m.h.r32(n) != 52 || m.h.r32(m.h.r64(out)) != 0xFEEF04BD {
						t.Fatal("fixed information")
					}
					if !query(`\VarFileInfo\Translation`) || m.h.r32(n) != 4 || m.h.r32(m.h.r64(out)) != 0x04B00409 {
						t.Fatal("translation")
					}
					if !query(`\StringFileInfo\040904b0\FileVersion`) || m.h.r32(n) != 6 {
						t.Fatal("string length", m.h.r32(n))
					}
					v := m.h.r64(out)
					if !query(`StringFileInfo\040904B0\companyname`) || get(m.h.r64(out)) != "Größe €" || get(v) != "1.2.3" {
						t.Fatalf("strings %q %q", get(m.h.r64(out)), get(v))
					}
					if query(`\StringFileInfo\040904B0\Nope`) || m.h.lastError() != 1813 || m.h.r32(n) != 0 {
						t.Fatal("missing string")
					}
				}
			}
		}
	}
	for _, c := range []struct {
		name string
		code uint32
	}{{"none.dll", 1812}, {"text.dll", 1812}, {"missing.dll", 2}, {"kernel32.dll", 1812}, {"", 161}} {
		for _, fn := range []string{"GetFileVersionInfoSizeW", "GetFileVersionInfoW"} {
			args := []uint64{m.h.wstr(c.name), 0, 100, out}
			if r := m.h.call(ver, fn, args...); r != 0 || m.h.lastError() != c.code {
				t.Fatalf("%s(%s) = %d, error %d, want %d", fn, c.name, r, m.h.lastError(), c.code)
			}
		}
	}
	if m.h.call(ver, "GetFileVersionInfoSizeW", 0, 0) != 0 || m.h.lastError() != 87 {
		t.Fatal("NULL name")
	}
	if len(m.h.E.ldr.data) != 0 {
		t.Fatal("mappings left")
	}
	// the truncated block and VerQueryValueA on the resource itself
	mod := m.mustLoad("v64.dll")
	p := m.call("LoadResource", mod, m.call("FindResourceW", mod, 1, 16))
	if m.h.call(ver, "VerQueryValueA", p, m.h.astr(`\StringFileInfo\040904B0\CompanyName`), out, n) != 1 || m.h.readAStr(m.h.r64(out)) != "Größe €" || m.h.r32(n) != 12 {
		t.Fatal("VerQueryValueA")
	}
	if got := fmt.Sprint(m.h.call(ver, "VerQueryValueA", 0, 0, out, n)); got != "0" {
		t.Fatal(got)
	}
}

// A data-file load of a loaded module is that module, with a reference (as
// LdrGetDllHandleEx has it in Wine and ReactOS).
func TestDataFileOfLoadedModule(t *testing.T) {
	m := newModTest(t)
	m.dll("res", resTestPE(testPE{}))
	b := m.mustLoad("res")
	for _, flags := range []uint64{loadLibraryAsDatafile, loadLibraryAsImageRes} {
		if h := m.call("LoadLibraryExW", m.h.wstr("res.dll"), 0, flags); h != b {
			t.Fatalf("handle %#x, want %#x", h, b)
		}
		m.free(b)
		m.wantLoaded("res")
	}
	m.free(b)
	m.wantLoaded("")
}

func TestIsBadPtr(t *testing.T) {
	h := newTestEmu(t)
	// three pages: the first and the third are committed
	r := h.call(dK32, "VirtualAlloc", 0, 0x30000, 0x2000, 4)
	h.call(dK32, "VirtualAlloc", r, 0x1000, 0x1000, 4)
	h.call(dK32, "VirtualAlloc", r+0x2000, 0x1000, 0x1000, 4)
	end := r + 0x1000
	h.w32(end-4, 0x41414141)
	h.w32(end-8, 0x00410041)
	for _, c := range []struct {
		fn   string
		p, n uint64
		bad  bool
	}{
		{"IsBadReadPtr", r, 0x1000, false}, {"IsBadReadPtr", r, 0x1001, true}, {"IsBadReadPtr", r + 0xFFF, 2, true},
		{"IsBadReadPtr", r, 0x3000, true}, {"IsBadReadPtr", r + 0x1000, 1, true}, {"IsBadReadPtr", r + 0x1000, 0, false},
		{"IsBadReadPtr", 0, 1, true}, {"IsBadReadPtr", 0, 0, false}, {"IsBadReadPtr", r, ^uint64(0), true},
		{"IsBadWritePtr", r, 0x1000, false}, {"IsBadWritePtr", r, 0x1001, true}, {"IsBadWritePtr", 0, 0, false},
		{"IsBadHugeReadPtr", r, 0x1001, true}, {"IsBadHugeWritePtr", r, 0x1000, false},
		{"IsBadCodePtr", r + 0xFFF, 0, false}, {"IsBadCodePtr", r + 0x1000, 0, true}, {"IsBadCodePtr", 0, 0, true},
		{"IsBadStringPtrA", end - 4, 4, false}, {"IsBadStringPtrA", end - 4, 5, true}, {"IsBadStringPtrA", r, ^uint64(0), false},
		{"IsBadStringPtrA", 0, 0, false}, {"IsBadStringPtrA", 0, 1, true},
		{"IsBadStringPtrW", end - 8, 4, false}, {"IsBadStringPtrW", end - 8, 5, true}, {"IsBadStringPtrW", end - 1, 1, true},
	} {
		args := []uint64{c.p, c.n}
		if c.fn == "IsBadCodePtr" {
			args = args[:1]
		}
		if got := h.call(dK32, c.fn, args...) != 0; got != c.bad {
			t.Errorf("%s(%#x, %#x) = %v", c.fn, c.p-r, c.n, got)
		}
	}
}

// Broken resources make the APIs fail; they neither fault nor write where they
// should not. (The mappings are changed, not the file: a virus scanner may
// look at every new one.)
func TestBrokenResources(t *testing.T) {
	const ver = "version.dll"
	m := newModTest(t)
	m.mkdir("cwd")
	h := m.h
	good := resTestPE(testPE{}).build()
	if err := os.WriteFile(m.host("cwd/bad.dll"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	sec := good[0x400:]
	load := func(flags uint64) uint64 {
		mod := m.call("LoadLibraryExW", h.wstr("bad.dll"), 0, flags)
		if mod == 0 {
			t.Fatalf("error %d", h.lastError())
		}
		return mod
	}
	type mapping struct{ mod, sec uint64 }
	data, image := load(loadLibraryAsDatafile), load(loadLibraryAsImageRes)
	mod := load(dontResolveDllReferences) // this one has the version information
	maps := []mapping{{data, data&^3 + 0x400}, {image, image&^3 + 0x1000}, {mod, mod + 0x1000}}
	out, n, cb := h.alloc(8), h.alloc(8), h.E.stub("test", "enum", func(*Emu) uint64 { return 1 })
	rnd := rand.New(rand.NewSource(1))
	values := []uint32{0, 1, 4, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0x80000010, 0x99999999, 0xFFFFFFF0, 0xFFFFFFFF}
	start, end := h.scratchNext, h.scratchEnd
	var what string
	call := func(dll, fn string, args ...uint64) uint64 {
		t.Helper()
		r, ended, code := h.tryCall(dll, fn, args...)
		if ended {
			t.Fatalf("%s: %s: code %#x", what, fn, code)
		}
		return r
	}
	for i := range 2000 {
		b := append([]byte(nil), sec...)
		what = fmt.Sprint("file ", i)
		for range 1 + rnd.Intn(3) {
			at := rnd.Intn(len(sec)-4) &^ 1
			v := values[rnd.Intn(len(values))]
			if rnd.Intn(3) == 0 {
				v = rnd.Uint32()
			}
			what += fmt.Sprintf(" %#x=%#x", at, v)
			if rnd.Intn(2) == 0 {
				le.PutUint16(b[at:], uint16(v))
			} else {
				le.PutUint32(b[at:], v)
			}
		}
		for _, p := range maps {
			h.E.Mem.Write(p.sec, b)
			for _, id := range [][2]uint64{{6, 1}, {10, 1}, {11, 1}, {16, 1}} {
				if r := call(dK32, "FindResourceW", p.mod, id[1], id[0]); r != 0 {
					call(dK32, "LoadResource", p.mod, r)
				}
				call(dK32, "EnumResourceNamesW", p.mod, id[0], cb, 0)
				call(dK32, "EnumResourceLanguagesW", p.mod, id[0], id[1], cb, 0)
			}
			buf := h.alloc(64)
			call(dUser, "LoadStringW", p.mod, 15, buf, 32)
			call(dUser, "LoadStringA", p.mod, 1, buf, 64)
			call(dK32, "FormatMessageA", fmHModule|fmIgnore, p.mod, 101, 0, buf, 64, 0)
		}
		size := call(ver, "GetFileVersionInfoSizeW", h.wstr("bad.dll"), out)
		if size > 1<<17 {
			t.Fatalf("%s: size %#x", what, size)
		}
		for _, size := range []uint64{size, 100, uint64(len(testVersion()))} {
			buf := h.alloc(int(size) + 64)
			h.write(buf, make([]byte, size))
			h.write(buf+size, []byte("CANARY"))
			if call(ver, "GetFileVersionInfoW", h.wstr("bad.dll"), 0, size, buf) == 1 {
				end := buf + uint64(h.r16(buf))
				for _, w := range []string{"A", "W"} {
					str := h.astr
					if w == "W" {
						str = h.wstr
					}
					for _, q := range []string{`\`, `\VarFileInfo\Translation`, `\StringFileInfo\040904B0\CompanyName`, `\StringFileInfo\040904B0\FileVersion`} {
						if call(ver, "VerQueryValue"+w, buf, str(q), out, n) == 1 && w == "W" {
							if v := h.r64(out); v < buf || v+uint64(h.r32(n)) > end {
								t.Fatalf("%s: %s: value at %#x+%#x, block %#x-%#x", what, q, v, h.r32(n), buf, end)
							}
						}
					}
				}
			}
			if c := h.read(buf+size, 6); string(c) != "CANARY" {
				t.Fatalf("%s: size %d: wrote behind the buffer", what, size)
			}
		}
		h.scratchNext, h.scratchEnd = start, end
	}
}

// An image with headers or sections outside it is not mapped.
func TestBrokenImage(t *testing.T) {
	m := newModTest(t)
	e := m.h.E
	good := testPE{}.build()
	oh := int(le.Uint32(good[0x3C:])) + 24
	sh := oh + int(le.Uint16(good[oh-4:]))
	for _, c := range []struct {
		name string
		at   int
		v    uint32
	}{
		{"SizeOfHeaders", oh + 60, 0x7FFFFFFF}, {"SizeOfImage", oh + 56, 0x1000}, {"no SizeOfImage", oh + 56, 0},
		{"VirtualAddress", sh + 12, 0x700000}, {"VirtualAddress", sh + 12, 0xFFFFFFF0},
	} {
		b := append([]byte(nil), good...)
		le.PutUint32(b[c.at:], c.v)
		for _, mode := range []loadMode{loadFull, loadImageRes} {
			var err error
			if r := e.protect(func() { _, err = e.mapNative("bad.dll", `C:\bad.dll`, b, mode) }); r != nil {
				t.Errorf("%s: %v", c.name, r)
			}
			if d, ok := err.(*dllError); !ok || d.code != 193 {
				t.Errorf("%s: %v", c.name, err)
			}
		}
	}
}
