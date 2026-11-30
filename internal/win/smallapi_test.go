package win

import (
	"strings"
	"testing"
)

const shl = "shlwapi.dll"

func TestShlwapiPaths(t *testing.T) {
	h := newTestEmu(t)
	buf := h.alloc(1024)
	// PathCombine(dir, file)
	for _, c := range [][3]string{
		{`C:\a`, `b`, `C:\a\b`}, {`C:\a\`, `b`, `C:\a\b`}, {`C:\a`, `..\b`, `C:\b`}, {`C:\a`, `\b`, `C:\b`},
		{`C:\a`, `D:\b`, `D:\b`}, {`C:`, `x`, `C:\x`}, {`\\s\h\d`, `\f`, `\\s\h\f`}, {``, `x\.\y`, `x\y`}, {`C:\a\b`, ``, `C:\a\b`},
	} {
		if r := h.call(shl, "PathCombineW", buf, h.wstr(c[0]), h.wstr(c[1])); r != buf || h.readWStr(buf) != c[2] {
			t.Errorf("PathCombine(%s, %s) = %q, want %q", c[0], c[1], h.readWStr(buf), c[2])
		}
	}
	if h.call(shl, "PathCombineW", buf, 0, 0) != 0 {
		t.Error("PathCombine(NULL, NULL)")
	}
	if h.call(shl, "PathCombineA", buf, h.astr(`C:\`+strings.Repeat("x", 250)), h.astr("yyyyyyyyyy")) != 0 {
		t.Error("PathCombine beyond MAX_PATH")
	}
	for in, want := range map[string]string{`C:\a\.\b`: `C:\a\b`, `C:\a\..\..\b`: `C:\b`, `..\x`: `x`, ``: `\`, `a\b\..`: `a`} {
		if h.call(shl, "PathCanonicalizeW", buf, h.wstr(in)) != 1 || h.readWStr(buf) != want {
			t.Errorf("PathCanonicalize(%q) = %q, want %q", in, h.readWStr(buf), want)
		}
	}
	for in, want := range map[string]string{`C:\a\b.txt`: `C:\a`, `C:\a`: `C:\`, `C:\`: `C:\`, `\\s\h\f`: `\\s\h`, `file`: ``, `a\b`: `a`} {
		a := h.wstr(in)
		r := h.call(shl, "PathRemoveFileSpecW", a)
		if h.readWStr(a) != want || (r == 1) != (in != want) {
			t.Errorf("PathRemoveFileSpec(%q) = %q (%d), want %q", in, h.readWStr(a), r, want)
		}
	}
	off := func(fn, s string) string {
		a := h.wstr(s)
		return h.readWStr(h.call(shl, fn, a))
	}
	for _, c := range [][3]string{
		{"PathFindFileNameW", `C:\a\b.txt`, `b.txt`}, {"PathFindFileNameW", `C:\a\`, `a\`}, {"PathFindFileNameW", `x`, `x`},
		{"PathFindExtensionW", `C:\a.b\c`, ``}, {"PathFindExtensionW", `c.tar.gz`, `.gz`},
		{"PathGetArgsW", `"C:\p q\x.exe" -a b`, `-a b`}, {"PathGetArgsW", `x`, ``},
		{"PathSkipRootW", `C:\a\b`, `a\b`}, {"PathSkipRootW", `\\s\h\a`, `a`}, {"PathFindNextComponentW", `a\b`, `b`},
	} {
		if got := off(c[0], c[1]); got != c[2] {
			t.Errorf("%s(%q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
	edit := func(fn, s, want string, args ...uint64) {
		t.Helper()
		a := h.alloc(1024)
		h.E.Mem.WriteWStr(a, s)
		h.call(shl, fn, append([]uint64{a}, args...)...)
		if got := h.readWStr(a); got != want {
			t.Errorf("%s(%q) = %q, want %q", fn, s, got, want)
		}
	}
	edit("PathAddBackslashW", `C:\a`, `C:\a\`)
	edit("PathRemoveBackslashW", `C:\a\`, `C:\a`)
	edit("PathRemoveBackslashW", `C:\`, `C:\`)
	edit("PathRemoveExtensionW", `a.b\c.d`, `a.b\c`)
	edit("PathRenameExtensionW", `a.b`, `a.exe`, h.wstr(".exe"))
	edit("PathAddExtensionW", `a`, `a.exe`, 0)
	edit("PathStripPathW", `C:\x\y.z`, `y.z`)
	edit("PathStripToRootW", `C:\x\y.z`, `C:\`)
	edit("PathQuoteSpacesW", `a b`, `"a b"`)
	edit("PathUnquoteSpacesW", `"a b"`, `a b`)
	edit("PathRemoveBlanksW", `  a b `, `a b`)
	edit("PathRemoveArgsW", `x.exe  -a`, `x.exe`)
	edit("PathAppendW", `C:\a`, `C:\a\b`, h.wstr(`\b`))
	for _, c := range []struct {
		fn   string
		args []string
		want uint64
	}{
		{"PathIsRootW", []string{`C:\`}, 1}, {"PathIsRootW", []string{`C:`}, 0}, {"PathIsRootW", []string{`\\s\h`}, 1}, {"PathIsRootW", []string{`\\s\h\x`}, 0},
		{"PathIsUNCW", []string{`\\s\h`}, 1}, {"PathIsUNCW", []string{`C:\`}, 0}, {"PathIsRelativeW", []string{`a`}, 1}, {"PathIsRelativeW", []string{`\a`}, 0},
		{"PathMatchSpecW", []string{`a.TXT`, `*.doc; *.txt`}, 1}, {"PathMatchSpecW", []string{`a.txt`, `?b*`}, 0}, {"PathMatchSpecW", []string{`abc`, `a*c`}, 1},
		{"PathIsPrefixW", []string{`C:\a`, `c:\A\b`}, 1}, {"PathIsPrefixW", []string{`C:\a`, `c:\ab`}, 0},
		{"PathIsFileSpecW", []string{`a.b`}, 1}, {"PathIsFileSpecW", []string{`a\b`}, 0}, {"PathGetDriveNumberW", []string{`C:\x`}, 2},
		{"PathFileExistsW", []string{`C:\windows`}, 1}, {"PathFileExistsW", []string{`C:\nope`}, 0}, {"PathIsDirectoryW", []string{`C:\windows`}, attrDirectory},
	} {
		var a []uint64
		for _, s := range c.args {
			a = append(a, h.wstr(s))
		}
		if r := h.call(shl, c.fn, a...); r != c.want {
			t.Errorf("%s(%q) = %d, want %d", c.fn, c.args, r, c.want)
		}
	}
	if h.call(shl, "PathRelativePathToW", buf, h.wstr(`C:\a\b\c`), attrDirectory, h.wstr(`C:\a\d\e`), 0) != 1 || h.readWStr(buf) != `..\..\d\e` {
		t.Errorf("PathRelativePathTo = %q", h.readWStr(buf))
	}
}

func TestShlwapiStrings(t *testing.T) {
	h := newTestEmu(t)
	a, w := h.astr("Hello World hello"), h.wstr("Hello Wörld hello")
	for _, c := range []struct {
		fn   string
		args []uint64
		base uint64
		off  int // -1: NULL
	}{
		{"StrStrW", []uint64{w, h.wstr("hello")}, w, 24}, {"StrStrIW", []uint64{w, h.wstr("HELLO")}, w, 0}, {"StrStrIA", []uint64{a, h.astr("wORLD")}, a, 6},
		{"StrStrW", []uint64{w, h.wstr("nix")}, w, -1}, {"StrStrIW", []uint64{0, h.wstr("x")}, w, -1}, {"StrRStrIW", []uint64{w, 0, h.wstr("HELLO")}, w, 24},
		{"StrChrW", []uint64{w, 'o'}, w, 8}, {"StrChrIA", []uint64{a, 'W'}, a, 6}, {"StrRChrW", []uint64{w, 0, 'o'}, w, 32}, {"StrRChrA", []uint64{a, a + 5, 'l'}, a, 3},
		{"StrStrNIW", []uint64{w, h.wstr("HELLO"), 3}, w, -1}, {"StrPBrkW", []uint64{w, h.wstr("lW")}, w, 4},
	} {
		want := uint64(0)
		if c.off >= 0 {
			want = c.base + uint64(c.off)
		}
		if r := h.call(shl, c.fn, c.args...); r != want {
			t.Errorf("%s = %#x, want %#x", c.fn, r, want)
		}
	}
	sign := func(v uint64) int {
		switch i := int32(v); {
		case i < 0:
			return -1
		case i > 0:
			return 1
		}
		return 0
	}
	if sign(h.call(shl, "StrCmpIW", h.wstr("abC"), h.wstr("ABc"))) != 0 || sign(h.call(shl, "StrCmpW", h.wstr("a"), h.wstr("b"))) != -1 ||
		sign(h.call(shl, "StrCmpNIA", h.astr("abX"), h.astr("ABy"), 2)) != 0 || sign(h.call(shl, "StrCmpNW", h.wstr("abX"), h.wstr("abA"), 3)) != 1 {
		t.Error("StrCmp*")
	}
	if h.call(shl, "StrSpnW", h.wstr("aab"), h.wstr("a")) != 2 || h.call(shl, "StrCSpnW", h.wstr("xyb"), h.wstr("b")) != 2 {
		t.Error("StrSpn")
	}
	out := h.alloc(64)
	for _, c := range []struct {
		s    string
		flag uint64
		v    uint32
		ok   uint64
	}{{" -12x", 0, 0xFFFFFFF4, 1}, {"0x1F", 1, 0x1F, 1}, {"0x1F", 0, 0, 1}, {"x", 0, 0, 0}} {
		if r := h.call(shl, "StrToIntExW", h.wstr(c.s), c.flag, out); r != c.ok || c.ok == 1 && h.r32(out) != c.v {
			t.Errorf("StrToIntEx(%q) = %d %#x", c.s, r, h.r32(out))
		}
	}
	if uint32(h.call(shl, "StrToIntA", h.astr("42"))) != 42 {
		t.Error("StrToInt")
	}
	for v, want := range map[uint64]string{0: "0 bytes", 1023: "1023 bytes", 1024: "1.00 KB", 1536: "1.50 KB", 23506: "22.9 KB", 2400016: "2.28 MB", 2400000000: "2.23 GB"} {
		if h.call(shl, "StrFormatByteSizeW", v, out, 32) != out || h.readWStr(out) != want {
			t.Errorf("StrFormatByteSize(%d) = %q, want %q", v, h.readWStr(out), want)
		}
	}
	trim := h.wstr("__a_b_")
	if h.call(shl, "StrTrimW", trim, h.wstr("_")) != 1 || h.readWStr(trim) != "a_b" {
		t.Errorf("StrTrim = %q", h.readWStr(trim))
	}
	if d := h.call(shl, "StrDupW", w); d == w || h.readWStr(d) != h.readWStr(w) {
		t.Error("StrDup")
	}
}

func TestPathCch(t *testing.T) {
	h := newTestEmu(t)
	const lib = "api-ms-win-core-path-l1-1-0.dll"
	buf := h.alloc(2048)
	if r := h.call(lib, "PathCchCombineEx", buf, 260, h.wstr(`C:\a`), h.wstr(`..\b\c.`), 1); r != 0 || h.readWStr(buf) != `C:\b\c` {
		t.Fatalf("combine = %#x %q", r, h.readWStr(buf))
	}
	if r := h.call(lib, "PathCchCombine", buf, 4, h.wstr(`C:\a`), h.wstr(`b`)); r != eInsufficientBuffer {
		t.Fatalf("small buffer = %#x", r)
	}
	if r := h.call(lib, "PathCchCombine", buf, 1000, h.wstr(`C:\`+strings.Repeat("a", 300)), h.wstr(`b`)); r != ePathTooLong {
		t.Fatalf("long path = %#x", r)
	}
	if r := h.call(lib, "PathCchCombineEx", buf, 1000, h.wstr(`C:\`+strings.Repeat("a", 300)), h.wstr(`b`), 1); r != 0 {
		t.Fatalf("long path allowed = %#x", r)
	}
	if r := h.call(lib, "PathCchCombine", buf, 260, 0, 0); r != eInvalidArg {
		t.Fatalf("NULLs = %#x", r)
	}
	if r := h.call(lib, "PathCchCanonicalizeEx", buf, 260, h.wstr(`C:\x\.\y\..\z`), 0); r != 0 || h.readWStr(buf) != `C:\x\z` {
		t.Fatalf("canonicalize = %#x %q", r, h.readWStr(buf))
	}
	p, out := h.wstr(`\\srv\share\dir`), h.alloc(8)
	if r := h.call(lib, "PathCchSkipRoot", p, out); r != 0 || h.readWStr(h.r64(out)) != "dir" {
		t.Fatalf("skip root = %#x %q", r, h.readWStr(h.r64(out)))
	}
	if r := h.call(lib, "PathCchSkipRoot", h.wstr("rel"), out); r != eInvalidArg {
		t.Fatalf("skip root of a relative path = %#x", r)
	}
	for in, want := range map[string]string{`C:\a\b`: `C:\a`, `C:\a`: `C:\`, `a`: ``} {
		a := h.wstr(in)
		if r := h.call(lib, "PathCchRemoveFileSpec", a, 260); r != 0 || h.readWStr(a) != want {
			t.Errorf("remove file spec %q = %#x %q", in, r, h.readWStr(a))
		}
	}
	if r := h.call(lib, "PathCchRemoveFileSpec", h.wstr(`C:\`), 260); r != sFalse {
		t.Errorf("remove file spec of a root = %#x", r)
	}
	h.E.Mem.WriteWStr(buf, `C:\x`)
	if r := h.call(lib, "PathCchAppend", buf, 260, h.wstr(`\y.txt`)); r != 0 || h.readWStr(buf) != `C:\x\y.txt` {
		t.Errorf("append = %#x %q", r, h.readWStr(buf))
	}
	if r := h.call(lib, "PathCchRenameExtension", buf, 260, h.wstr("md")); r != 0 || h.readWStr(buf) != `C:\x\y.md` {
		t.Errorf("rename extension = %#x %q", r, h.readWStr(buf))
	}
}

func TestWellKnownSids(t *testing.T) {
	h := newTestEmu(t)
	sid, pn, out := h.alloc(68), h.alloc(4), h.alloc(8)
	for typ, want := range map[uint64]string{1: "S-1-1-0", 22: "S-1-5-18", 26: "S-1-5-32-544", 7: "S-1-5", 68: "S-1-16-12288", 17: "S-1-5-11"} {
		h.w32(pn, 68)
		if h.call(dAdv, "CreateWellKnownSid", typ, 0, sid, pn) != 1 {
			t.Fatalf("type %d: error %d", typ, h.lastError())
		}
		h.call(dAdv, "ConvertSidToStringSidW", sid, out)
		if s := h.readWStr(h.r64(out)); s != want {
			t.Errorf("type %d = %s, want %s", typ, s, want)
		}
		if h.call(dAdv, "IsWellKnownSid", sid, typ) != 1 || h.call(dAdv, "IsWellKnownSid", sid, 13) != 0 {
			t.Errorf("IsWellKnownSid(%d)", typ)
		}
	}
	h.w32(pn, 4)
	if h.call(dAdv, "CreateWellKnownSid", 26, 0, sid, pn) != 0 || h.lastError() != errInsufficientBuf || h.r32(pn) != 16 {
		t.Fatalf("small buffer: %d, size %d", h.lastError(), h.r32(pn))
	}
	if h.call(dAdv, "CreateWellKnownSid", 41, 0, sid, pn) != 0 || h.lastError() != errInvalidParameter {
		t.Fatalf("domain type without domain: %d", h.lastError())
	}
	h.w32(pn, 68)
	dom := secSid(t, h, "S-1-5-21-1-2-3")
	if h.call(dAdv, "CreateWellKnownSid", 41, dom, sid, pn) != 1 || h.call(dAdv, "IsWellKnownSid", sid, 41) != 1 {
		t.Fatalf("domain admins: %d", h.lastError())
	}
	if h.call(dAdv, "CreateWellKnownSid", 9999, 0, sid, pn) != 0 || h.lastError() != errInvalidParameter {
		t.Fatalf("bad type: %d", h.lastError())
	}
}

func TestSDDL(t *testing.T) {
	h := newTestEmu(t)
	psd, pn, out := h.alloc(8), h.alloc(4), h.alloc(8)
	conv := func(s string) uint64 {
		if h.call(dAdv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", h.wstr(s), 1, psd, pn) != 1 {
			return 0
		}
		return h.r64(psd)
	}
	for in, want := range map[string]string{
		"O:BAG:SYD:(A;;FA;;;WD)":                              "O:BAG:SYD:(A;;FA;;;WD)",
		"D:P(A;OICI;GA;;;SY)(D;;0x3;;;BG)":                    "D:P(A;OICI;GA;;;SY)(D;;CCDC;;;BG)",
		"D:AI(A;;GRGW;;;S-1-5-21-1-2-3-4)":                    "D:AI(A;;GRGW;;;S-1-5-21-1-2-3-4)",
		"S:(ML;;NW;;;LW)":                                     "S:(ML;;NW;;;LW)",
		"D:NO_ACCESS_CONTROL":                                 "D:NO_ACCESS_CONTROL",
		"O:SYD:":                                              "O:SYD:",
		"D:(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)": "D:(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)",
	} {
		sd := conv(in)
		if sd == 0 {
			t.Errorf("%s: error %d", in, h.lastError())
			continue
		}
		if h.call(dAdv, "GetSecurityDescriptorLength", sd) != uint64(h.r32(pn)) {
			t.Errorf("%s: length %d, size %d", in, h.call(dAdv, "GetSecurityDescriptorLength", sd), h.r32(pn))
		}
		if h.call(dAdv, "ConvertSecurityDescriptorToStringSecurityDescriptorW", sd, 1, 0x1F, out, 0) != 1 || h.readWStr(h.r64(out)) != want {
			t.Errorf("%s -> %q (%d), want %q", in, h.readWStr(h.r64(out)), h.lastError(), want)
		}
	}
	for in, code := range map[string]uint32{"X:foo": errInvalidParameter, "O:ZZ": errInvalidSid, "D:(A;;QQ;;;WD)": errInvalidAcl,
		"D:(A;;GA;;;ZZ)": errInvalidSid, "D:(A;;GA;;WD)": errInvalidAcl, "D:(ML;;NW;;;LW)": errInvalidAcl, "nonsense": errInvalidParameter} {
		if conv(in) != 0 || h.lastError() != code {
			t.Errorf("%s: error %d, want %d", in, h.lastError(), code)
		}
	}
	if h.call(dAdv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", h.wstr("D:"), 2, psd, 0) != 0 || h.lastError() != errUnknownRev {
		t.Errorf("revision: %d", h.lastError())
	}
	// self-relative -> absolute -> self-relative
	sd := conv("O:BAG:SYD:(A;;FA;;;WD)")
	abs, dacl, sacl, own, grp := h.alloc(64), h.alloc(256), h.alloc(64), h.alloc(68), h.alloc(68)
	n := [5]uint64{h.alloc(4), h.alloc(4), h.alloc(4), h.alloc(4), h.alloc(4)}
	if h.call(dAdv, "MakeAbsoluteSD", sd, abs, n[0], dacl, n[1], sacl, n[2], own, n[3], grp, n[4]) != 0 || h.lastError() != errInsufficientBuf || h.r32(n[0]) != sdSize {
		t.Fatalf("probe: %d %d", h.lastError(), h.r32(n[0]))
	}
	if h.call(dAdv, "MakeAbsoluteSD", sd, abs, n[0], dacl, n[1], sacl, n[2], own, n[3], grp, n[4]) != 1 {
		t.Fatalf("MakeAbsoluteSD: %d", h.lastError())
	}
	def := h.alloc(4)
	if h.call(dAdv, "GetSecurityDescriptorOwner", abs, out, def) != 1 || h.r64(out) != own {
		t.Fatal("owner")
	}
	h.w32(pn, 0)
	if h.call(dAdv, "MakeSelfRelativeSD", abs, 0, pn) != 0 || h.lastError() != errInsufficientBuf {
		t.Fatalf("probe: %d", h.lastError())
	}
	rel := h.alloc(int(h.r32(pn)))
	if h.call(dAdv, "MakeSelfRelativeSD", abs, rel, pn) != 1 {
		t.Fatal("MakeSelfRelativeSD")
	}
	h.call(dAdv, "ConvertSecurityDescriptorToStringSecurityDescriptorW", rel, 1, 7, out, 0)
	if s := h.readWStr(h.r64(out)); s != "O:BAG:SYD:(A;;FA;;;WD)" {
		t.Fatalf("round trip = %s", s)
	}
	if h.call(dAdv, "GetFileSecurityW", h.wstr(`C:\windows`), 4, 0, 0, pn) != 0 || h.lastError() != errInsufficientBuf {
		t.Fatalf("GetFileSecurity probe: %d", h.lastError())
	}
	fsd := h.alloc(int(h.r32(pn)))
	if h.call(dAdv, "GetFileSecurityW", h.wstr(`C:\windows`), 4, fsd, uint64(h.r32(pn)), pn) != 1 || h.call(dAdv, "IsValidSecurityDescriptor", fsd) != 1 {
		t.Fatalf("GetFileSecurity: %d", h.lastError())
	}
}

func TestUuids(t *testing.T) {
	h := newTestEmu(t)
	const r = "rpcrt4.dll"
	a, b, p, st := h.alloc(16), h.alloc(16), h.alloc(8), h.alloc(4)
	h.call(r, "UuidCreate", a)
	if h.r16(a+6)>>12 != 4 || h.E.Mem.R8(a+8)>>6 != 2 {
		t.Fatalf("not a version 4 UUID: %x", h.read(a, 16))
	}
	h.call(r, "UuidToStringW", a, p)
	s := h.readWStr(h.r64(p))
	if len(s) != 36 || h.call(r, "UuidFromStringW", h.wstr(s), b) != 0 || h.call(r, "UuidEqual", a, b, st) != 1 || h.call(r, "UuidCompare", a, b, st) != 0 {
		t.Fatalf("round trip of %q", s)
	}
	if h.call(r, "RpcStringFreeW", p) != 0 || h.r64(p) != 0 {
		t.Fatal("RpcStringFree")
	}
	if c := h.call(r, "UuidFromStringA", h.astr("not-a-uuid"), b); c != 1705 {
		t.Fatalf("bad string = %d", c)
	}
	if c := h.call(r, "UuidCreateSequential", a); c != 1824 || h.r16(a+6)>>12 != 1 {
		t.Fatalf("sequential = %d %x", c, h.read(a, 16))
	}
	h.call(r, "UuidCreateNil", b)
	if h.call(r, "UuidIsNil", b, st) != 1 || h.call(r, "UuidIsNil", a, st) != 0 {
		t.Fatal("UuidIsNil")
	}
	if c := h.call("ole32.dll", "CLSIDFromString", h.wstr("{00000000-0000-0000-C000-000000000046}"), b); c != 0 || h.E.Mem.R8(b+8) != 0xC0 || h.E.Mem.R8(b+15) != 0x46 {
		t.Fatalf("CLSIDFromString = %#x %x", c, h.read(b, 16))
	}
	if c := h.call("ole32.dll", "CLSIDFromString", h.wstr("Some.ProgID"), b); c != coEClassString {
		t.Fatalf("CLSIDFromString(ProgID) = %#x", c)
	}
}

func TestOleaut(t *testing.T) {
	h := newTestEmu(t)
	const o = "oleaut32.dll"
	m, err := h.E.LoadDLL(o)
	if err != nil {
		t.Fatal(err)
	}
	for ord, name := range map[uint32]string{2: "SysAllocString", 6: "SysFreeString", 7: "SysStringLen", 9: "VariantClear", 16: "SafeArrayDestroy", 411: "SafeArrayCreateVector"} {
		a, ok1 := h.E.GetExport(m, "", ord, true)
		b, ok2 := h.E.GetExport(m, name, 0, false)
		if !ok1 || !ok2 || a != b {
			t.Errorf("ordinal %d is not %s", ord, name)
		}
	}
	bs := h.call(o, "SysAllocStringByteLen", h.astr("abc"), 3)
	if h.call(o, "SysStringByteLen", bs) != 3 || h.readAStr(bs) != "abc" {
		t.Fatal("SysAllocStringByteLen")
	}
	p := h.alloc(8)
	h.w64(p, bs)
	if h.call(o, "SysReAllocString", p, h.wstr("hello")) != 1 || h.readWStr(h.r64(p)) != "hello" || h.call(o, "SysStringLen", h.r64(p)) != 5 {
		t.Fatal("SysReAllocString")
	}
	// VARIANT with a BSTR
	v, v2 := h.alloc(24), h.alloc(24)
	h.w16(v, vtBSTR)
	h.w64(v+8, h.r64(p))
	if h.call(o, "VariantCopy", v2, v) != 0 || h.r64(v2+8) == h.r64(v+8) || h.readWStr(h.r64(v2+8)) != "hello" {
		t.Fatal("VariantCopy")
	}
	before := len(h.E.heap.blocks)
	if h.call(o, "VariantClear", v2) != 0 || h.r16(v2) != 0 || len(h.E.heap.blocks) != before-1 {
		t.Fatal("VariantClear did not free the string")
	}
	h.w16(v2, 99)
	if r := h.call(o, "VariantClear", v2); r != dispEBadVarType {
		t.Fatalf("bad type = %#x", r)
	}
	// two-dimensional SAFEARRAY of VT_I4: bounds 2 x 3, lower bounds 0 and 1
	bnd := h.alloc(16)
	h.w32(bnd, 2)
	h.w32(bnd+8, 3)
	h.w32(bnd+12, 1)
	sa := h.call(o, "SafeArrayCreate", 3, 2, bnd)
	lo, hi := h.alloc(4), h.alloc(4)
	if sa == 0 || h.call(o, "SafeArrayGetDim", sa) != 2 || h.call(o, "SafeArrayGetLBound", sa, 2, lo) != 0 || h.call(o, "SafeArrayGetUBound", sa, 2, hi) != 0 ||
		h.r32(lo) != 1 || h.r32(hi) != 3 {
		t.Fatalf("SafeArrayCreate: bounds %d..%d", h.r32(lo), h.r32(hi))
	}
	if r := h.call(o, "SafeArrayGetLBound", sa, 3, lo); r != dispEBadIndex {
		t.Fatalf("third dimension = %#x", r)
	}
	idx, val := h.alloc(8), h.alloc(8)
	for i := range uint32(2) {
		for j := uint32(1); j <= 3; j++ {
			h.w32(idx, i)
			h.w32(idx+4, j)
			h.w32(val, 10*i+j)
			if h.call(o, "SafeArrayPutElement", sa, idx, val) != 0 {
				t.Fatal("put")
			}
		}
	}
	data := h.alloc(8)
	h.call(o, "SafeArrayAccessData", sa, data)
	if h.r32(h.r64(data)+4) != 11 { // the first dimension varies fastest
		t.Fatalf("layout: % x", h.read(h.r64(data), 24))
	}
	if r := h.call(o, "SafeArrayDestroy", sa); r != dispEArrayLocked {
		t.Fatalf("destroying a locked array = %#x", r)
	}
	h.call(o, "SafeArrayUnaccessData", sa)
	h.w32(idx, 2)
	if r := h.call(o, "SafeArrayGetElement", sa, idx, val); r != dispEBadIndex {
		t.Fatalf("bad index = %#x", r)
	}
	// VT_BSTR vector: elements are copied in, copied with the array and freed
	before = len(h.E.heap.blocks)
	sv := h.call(o, "SafeArrayCreateVector", vtBSTR, 0, 2)
	h.w32(idx, 1)
	h.call(o, "SafeArrayPutElement", sv, idx, h.r64(p))
	cp := h.alloc(8)
	if h.call(o, "SafeArrayCopy", sv, cp) != 0 || h.call(o, "SafeArrayGetElement", h.r64(cp), idx, val) != 0 || h.readWStr(h.r64(val)) != "hello" {
		t.Fatal("SafeArrayCopy")
	}
	h.call(o, "SysFreeString", h.r64(val))
	h.call(o, "SafeArrayDestroy", sv)
	h.call(o, "SafeArrayDestroy", h.r64(cp))
	if n := len(h.E.heap.blocks); n != before {
		t.Fatalf("%d blocks leaked", n-before)
	}
	if h.call(o, "GetErrorInfo", 0, p) != sFalse || h.r64(p) != 0 {
		t.Fatal("GetErrorInfo")
	}
}

func TestVolumes(t *testing.T) {
	h := newTestEmu(t)
	buf := h.alloc(600)
	if n := h.call(dK32, "QueryDosDeviceW", h.wstr("C:"), buf, 260); n == 0 || h.readWStr(buf) != `\Device\HarddiskVolume1` || uint32(n) != uint32(len(h.readWStr(buf))+2) {
		t.Fatalf("QueryDosDevice = %d %q", n, h.readWStr(buf))
	}
	if h.call(dK32, "QueryDosDeviceW", h.wstr("Q:"), buf, 260) != 0 || h.lastError() != errFileNotFound {
		t.Fatalf("no drive: %d", h.lastError())
	}
	if h.call(dK32, "QueryDosDeviceA", h.astr("C:"), buf, 5) != 0 || h.lastError() != errInsufficientBuf {
		t.Fatalf("small: %d", h.lastError())
	}
	f := h.call(dK32, "FindFirstVolumeW", buf, 260)
	first := h.readWStr(buf)
	if f == invalidHandle || !strings.HasPrefix(first, `\\?\Volume{`) {
		t.Fatalf("FindFirstVolume = %#x %q", f, first)
	}
	n := 1
	for h.call(dK32, "FindNextVolumeW", f, buf, 260) == 1 {
		n++
	}
	if n != 2 || h.lastError() != errNoMoreFiles || h.call(dK32, "FindVolumeClose", f) != 1 || h.call(dK32, "FindVolumeClose", f) != 0 {
		t.Fatalf("%d volumes, error %d", n, h.lastError())
	}
	if h.call(dK32, "GetVolumeNameForVolumeMountPointW", h.wstr(`C:\`), buf, 260) != 1 || h.readWStr(buf) != first {
		t.Fatalf("volume name = %q", h.readWStr(buf))
	}
	if h.call(dK32, "GetVolumePathNamesForVolumeNameW", h.wstr(first), buf, 260, 0) != 1 || h.readWStr(buf) != `C:\` {
		t.Fatalf("path names = %q", h.readWStr(buf))
	}
}

func TestSmallKernel(t *testing.T) {
	h := newTestEmu(t)
	out := h.alloc(64)
	if h.call(dK32, "GetNumaHighestNodeNumber", out) != 1 || h.r32(out) != 0 || h.call(dK32, "GetNumaNodeProcessorMaskEx", 1, out) != 0 {
		t.Error("NUMA")
	}
	if a := h.call(dK32, "VirtualAllocExNuma", pseudoProcess, 0, 4096, 0x3000, 4, 0); a == 0 {
		t.Error("VirtualAllocExNuma")
	}
	if h.call(dK32, "VirtualAllocExNuma", pseudoProcess, 0, 4096, 0x3000, 4, 3) != 0 || h.lastError() != errInvalidParameter {
		t.Error("VirtualAllocExNuma node 3")
	}
	h.w16(out, 0)
	if h.call(dK32, "GetProcessGroupAffinity", pseudoProcess, out, out+8) != 0 || h.lastError() != errInsufficientBuf || h.r16(out) != 1 {
		t.Error("GetProcessGroupAffinity")
	}
	if h.call(dK32, "NeedCurrentDirectoryForExePathW", h.wstr("x.exe")) != 1 {
		t.Error("NeedCurrentDirectoryForExePath")
	}
	h.E.setEnv("NoDefaultCurrentDirectoryInExePath", "1")
	if h.call(dK32, "NeedCurrentDirectoryForExePathW", h.wstr("x.exe")) != 0 || h.call(dK32, "NeedCurrentDirectoryForExePathW", h.wstr(`a\x.exe`)) != 1 {
		t.Error("NeedCurrentDirectoryForExePath with the variable set")
	}
	for s, want := range map[string]uint64{"NUL": 6, `C:\x\con.txt`: 10<<16 | 6, "COM1": 8, "COM0": 0, "nulx": 0, "lpt9:": 8, `\\.\CON`: 8<<16 | 6, "": 0} {
		if r := h.call(dNt, "RtlIsDosDeviceName_U", h.wstr(s)); r != want {
			t.Errorf("RtlIsDosDeviceName_U(%q) = %#x, want %#x", s, r, want)
		}
	}
	// growable function tables
	tbl := h.alloc(64)
	base := h.alloc(64)
	h.w32(tbl, 0)
	h.w32(tbl+4, 16)
	h.w32(tbl+12, 16)
	h.w32(tbl+16, 32)
	if r := h.call(dNt, "RtlAddGrowableFunctionTable", out, tbl, 1, 2, base, base+64); r != 0 {
		t.Fatalf("RtlAddGrowableFunctionTable = %#x", r)
	}
	if f, b := h.E.lookupFunction(base + 4); f != tbl || b != base {
		t.Error("first entry")
	}
	if f, _ := h.E.lookupFunction(base + 20); f != 0 {
		t.Error("entry not in use yet")
	}
	h.call(dNt, "RtlGrowFunctionTable", h.r64(out), 2)
	if f, _ := h.E.lookupFunction(base + 20); f != tbl+12 {
		t.Error("grown entry")
	}
	h.call(dNt, "RtlDeleteGrowableFunctionTable", h.r64(out))
	if f, _ := h.E.lookupFunction(base + 4); f != 0 {
		t.Error("deleted table")
	}
	// resource names
	res := resImage(t, h)
	h.E.modules = append(h.E.modules, &Module{Name: "res.dll", Base: res, Size: 0x3000, Native: true})
	var names []string
	cb := h.E.stub("test", "names", func(e *Emu) uint64 {
		if n := e.Arg(2); n < 0x10000 {
			names = append(names, "#"+itoa(int64(n)))
		} else {
			names = append(names, e.WStr(n))
		}
		return 1
	})
	if h.call(dK32, "EnumResourceNamesW", res, h.wstr("MYTYPE"), cb, 0) != 1 || strings.Join(names, ",") != "NAME1" {
		t.Errorf("EnumResourceNames: %v, error %d", names, h.lastError())
	}
	if h.call(dK32, "EnumResourceNamesW", res, 5, cb, 0) != 0 || h.lastError() != errResTypeNotFound {
		t.Errorf("EnumResourceNames of a missing type: %d", h.lastError())
	}
	// alternate streams
	if f := h.call(dK32, "FindFirstStreamW", h.wstr(`C:\windows`), 0, h.alloc(700), 0); f != invalidHandle || h.lastError() != errHandleEOF {
		t.Errorf("streams of a directory: %#x %d", f, h.lastError())
	}
}

// A timer queue reports running callbacks, and the event of
// DeleteTimerQueueTimer is set when they are done.
func TestTimerQueueDelete(t *testing.T) {
	h := newTestEmu(t)
	gate, ran := false, 0
	cb := h.E.stub("test", "slowtimer", func(e *Emu) uint64 {
		if !gate {
			e.block(func() bool { return gate }, 5000)
			return 0
		}
		e.endWaitIf()
		ran++
		return 0
	})
	q := h.call(dK32, "CreateTimerQueue")
	p := h.alloc(8)
	if h.call(dK32, "CreateTimerQueueTimer", p, q, cb, 0, 0, 0, 0) != 1 {
		t.Fatal("create")
	}
	h.call(dK32, "Sleep", 20)
	ev := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	if h.call(dK32, "DeleteTimerQueueTimer", q, h.r64(p), ev) != 0 || h.lastError() != errIOPending {
		t.Fatalf("delete with a running callback: %d", h.lastError())
	}
	if r := h.call(dK32, "WaitForSingleObject", ev, 10); r != waitTimeout {
		t.Fatalf("event set early: %d", r)
	}
	gate = true
	if r := h.call(dK32, "WaitForSingleObject", ev, 2000); r != 0 || ran != 1 {
		t.Fatalf("event = %d, ran %d", r, ran)
	}
	if h.call(dK32, "DeleteTimerQueueEx", q, invalidHandle) != 1 {
		t.Fatal("delete queue")
	}
}

func TestEnvironmentBlock(t *testing.T) {
	h := newTestEmu(t)
	h.E.setEnv("ONLY_HERE", "1")
	p := h.alloc(8)
	has := func(inherit uint64) bool {
		if h.call("userenv.dll", "CreateEnvironmentBlock", p, 0, inherit) != 1 {
			t.Fatal("CreateEnvironmentBlock")
		}
		found, user := false, false
		for a := h.r64(p); h.r16(a) != 0; {
			s := h.readWStr(a)
			found = found || s == "ONLY_HERE=1"
			user = user || strings.HasPrefix(s, "USERPROFILE=")
			a += uint64(2*len(s) + 2)
		}
		if !user || h.call("userenv.dll", "DestroyEnvironmentBlock", h.r64(p)) != 1 {
			t.Fatal("block")
		}
		return found
	}
	if has(0) || !has(1) {
		t.Fatal("inheritance")
	}
	if h.call("userenv.dll", "CreateEnvironmentBlock", p, 0x7777, 0) != 0 || h.lastError() != errInvalidHandle {
		t.Fatalf("bad token: %d", h.lastError())
	}
	if h.call("iphlpapi.dll", "if_nametoindex", h.astr("no-such-if")) != 0 {
		t.Fatal("if_nametoindex")
	}
}
