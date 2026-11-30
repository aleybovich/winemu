package win

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

const fileFlagBackup = 0x02000000

// ustr writes a UNICODE_STRING.
func (h *testEmu) ustr(s string) uint64 {
	u := utf16.Encode([]rune(s))
	p := h.alloc(16)
	h.w16(p, uint16(2*len(u)))
	h.w16(p+2, uint16(2*len(u)+2))
	h.w64(p+8, h.wstr(s))
	return p
}

// oattr writes OBJECT_ATTRIBUTES.
func (h *testEmu) oattr(root uint64, name string) uint64 {
	p := h.alloc(48)
	h.w32(p, 48)
	h.w64(p+8, root)
	h.w64(p+16, h.ustr(name))
	return p
}

func TestNtQueryInformationFile(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "info.bin")
	os.WriteFile(host, make([]byte, 5000), 0o644)
	os.Link(host, host+"2")
	p := h.E.fs.toWin(host)
	f := h.createFileT(p, genericRead, fileShareAll, 3, 0)
	iosb, buf := h.alloc(16), h.alloc(1024)
	q := func(fh, class, n uint64) uint32 {
		return uint32(h.call(dNt, "NtQueryInformationFile", fh, iosb, buf, n, class))
	}
	want := func(what string, got, st uint32) {
		t.Helper()
		if got != st {
			t.Fatalf("%s = %#x, want %#x", what, got, st)
		}
	}
	// FileAllInformation
	want("all", q(f, 18, 1024), 0)
	name := p[2:]
	if h.r64(buf+48) != 5000 || h.r64(buf+40) != 8192 || h.r32(buf+56) != 2 || h.E.Mem.R8(buf+61) != 0 || h.r32(buf+32)&attrDirectory != 0 {
		t.Fatalf("standard part: size %d alloc %d links %d", h.r64(buf+48), h.r64(buf+40), h.r32(buf+56))
	}
	if h.r32(buf+96) != uint32(2*len(name)) || h.readWStrN(buf+100, len(name)) != name {
		t.Fatalf("name = %q", h.readWStrN(buf+100, int(h.r32(buf+96)/2)))
	}
	if h.r64(iosb) != 0 || h.r64(iosb+8) != uint64(100+2*len(name)) {
		t.Fatalf("iosb %#x %d", h.r64(iosb), h.r64(iosb+8))
	}
	st, _ := os.Stat(host)
	ino, _, _ := fileID(st)
	if h.r64(buf+64) != ino || h.r64(buf+16) != unixToFiletime(st.ModTime()) || h.r32(buf+76)&fileReadData == 0 || h.r32(buf+88) != fileSyncIONonalert {
		t.Fatal("internal, times, access or mode part")
	}
	want("all, name cut off", q(f, 18, 104), statusBufferOverflow)
	want("all, too small", q(f, 18, 100), statusInfoLength)
	want("standard, too small", q(f, 5, 23), statusInfoLength)
	want("standard", q(f, 5, 24), 0)
	want("bad class", q(f, 999, 24), statusInvalidInfo)
	want("bad handle", q(0x7777, 5, 24), statusInvalidHandle)
	ev := h.call(dK32, "CreateEventW", 0, 0, 0, 0)
	want("not a file", q(ev, 5, 24), statusTypeMismatch)
	want("pipe class on a file", q(f, 24, 40), statusInvalidParam)
	// position
	pos := h.alloc(8)
	h.w64(pos, 77)
	want("set position", uint32(h.call(dNt, "NtSetInformationFile", f, iosb, pos, 8, 14)), 0)
	want("position", q(f, 14, 8), 0)
	if h.r64(buf) != 77 {
		t.Fatalf("position = %d", h.r64(buf))
	}
	want("stat", q(f, 68, 72), 0)
	if h.r64(buf) != ino || h.r64(buf+48) != 5000 || h.r32(buf+64) != 2 {
		t.Fatalf("FILE_STAT_INFORMATION: % x", h.read(buf, 72))
	}
	// volume
	v := func(class, n uint64) uint32 {
		return uint32(h.call(dNt, "NtQueryVolumeInformationFile", f, iosb, buf, n, class))
	}
	want("fs volume", v(1, 64), 0)
	if h.readWStrN(buf+18, int(h.r32(buf+12)/2)) != "WINEMU" {
		t.Fatal("volume label")
	}
	want("fs device", v(4, 8), 0)
	if h.r32(buf) != 7 {
		t.Fatalf("device type %d", h.r32(buf))
	}
	want("fs size", v(3, 24), 0)
	want("fs full size", v(7, 32), 0)
	if h.r64(buf) == 0 || h.r32(buf+28) != 512 {
		t.Fatal("full size")
	}
	want("fs attribute", v(5, 64), 0)
	if h.readWStrN(buf+12, 4) != "NTFS" {
		t.Fatal("file system name")
	}
	want("fs bad class", v(99, 64), statusInvalidInfo)
	// attributes by name
	want("attributes", uint32(h.call(dNt, "NtQueryFullAttributesFile", h.oattr(0, `\??\`+p), buf)), 0)
	if h.r64(buf+40) != 5000 || h.r32(buf+48) != attrArchive {
		t.Fatalf("full attributes: size %d attr %#x", h.r64(buf+40), h.r32(buf+48))
	}
	want("basic attributes", uint32(h.call(dNt, "NtQueryAttributesFile", h.oattr(0, `\??\C:\windows`), buf)), 0)
	if h.r32(buf+32) != attrDirectory {
		t.Fatalf("attr %#x", h.r32(buf+32))
	}
	want("missing file", uint32(h.call(dNt, "NtQueryAttributesFile", h.oattr(0, `\??\C:\nope`), buf)), statusNameNotFound)
	want("missing directory", uint32(h.call(dNt, "NtQueryAttributesFile", h.oattr(0, `\??\C:\nope\x`), buf)), statusPathNotFound)
	// objects
	rl := h.alloc(4)
	want("object name", uint32(h.call(dNt, "NtQueryObject", f, 1, buf, 1024, rl)), 0)
	if s := h.readWStr(h.r64(buf + 8)); s != `\Device\HarddiskVolume2`+p[2:] {
		t.Fatalf("object name = %q", s)
	}
	want("object name, too small", uint32(h.call(dNt, "NtQueryObject", f, 1, buf, 16, rl)), statusInfoLength)
	want("object type", uint32(h.call(dNt, "NtQueryObject", ev, 2, buf, 1024, rl)), 0)
	if s := h.readWStr(h.r64(buf + 8)); s != "Event" {
		t.Fatalf("type = %q", s)
	}
	// pipes
	rw := h.alloc(16)
	h.call(dK32, "CreatePipe", rw, rw+8, 0, 0)
	h.call(dK32, "WriteFile", h.r64(rw+8), buf, 10, rl, 0)
	want("pipe local info", q(h.r64(rw+8), 24, 40), 0)
	if h.r32(buf+28) != h.r32(buf+24)-10 || h.r32(buf+32) != 3 {
		t.Fatalf("write quota %d of %d, state %d", h.r32(buf+28), h.r32(buf+24), h.r32(buf+32))
	}
	want("pipe read end", q(h.r64(rw), 24, 40), 0)
	if h.r32(buf+20) != 10 {
		t.Fatalf("read data available %d", h.r32(buf+20))
	}
	want("pipe access", q(h.r64(rw), 8, 4), 0)
	if h.r32(buf)&(fileReadData|fileWriteData) != fileReadData {
		t.Fatalf("access %#x", h.r32(buf))
	}
	// overlapped handles have no synchronous mode
	o := h.createFileT(p, genericRead, fileShareAll, 3, fileFlagOverlapped)
	want("mode", q(o, 16, 4), 0)
	if h.r32(buf) != 0 {
		t.Fatalf("mode %#x", h.r32(buf))
	}
	h.call(dK32, "SetFileCompletionNotificationModes", o, 1)
	want("notification modes", q(o, 41, 4), 0)
	if h.r32(buf) != 1 {
		t.Fatalf("modes %#x", h.r32(buf))
	}
	// replace completion: the handle can be associated again
	port := h.call(dK32, "CreateIoCompletionPort", o, 0, 1, 0)
	if h.call(dK32, "CreateIoCompletionPort", o, port, 2, 0) != 0 {
		t.Fatal("associated twice")
	}
	none := h.alloc(16)
	want("replace completion", uint32(h.call(dNt, "NtSetInformationFile", o, iosb, none, 16, 61)), 0)
	if h.call(dK32, "CreateIoCompletionPort", o, port, 2, 0) != port {
		t.Fatal("association after the replacement")
	}
}

func TestNtSetInformationFile(t *testing.T) {
	h := newTestEmu(t)
	d := filepath.Join(h.dir, "d")
	os.Mkdir(d, 0o755)
	host := filepath.Join(d, "a.txt")
	os.WriteFile(host, []byte("12345"), 0o644)
	p := h.E.fs.toWin(host)
	iosb, buf := h.alloc(16), h.alloc(256)
	set := func(fh, class, n uint64) uint32 {
		return uint32(h.call(dNt, "NtSetInformationFile", fh, iosb, buf, n, class))
	}
	name := func(s string, flags uint32) uint64 {
		h.E.Mem.Fill(buf, 0, 256)
		h.w32(buf, flags)
		u := utf16.Encode([]rune(s))
		h.w32(buf+16, uint32(2*len(u)))
		h.E.Mem.WriteUnits(buf+20, u)
		return uint64(20 + 2*len(u))
	}
	f := h.createFileT(p, genericRead|genericWrite|accessDelete, fileShareAll, 3, 0)
	h.w64(buf, 3)
	if st := set(f, 20, 8); st != 0 {
		t.Fatalf("end of file: %#x", st)
	}
	if b, _ := os.ReadFile(host); string(b) != "123" {
		t.Fatalf("contents %q", b)
	}
	// rename within the directory by a bare name, hard link, replacement
	if st := set(f, 10, name("b.txt", 0)); st != 0 {
		t.Fatalf("rename: %#x", st)
	}
	if st := set(f, 11, name(`\??\`+h.E.fs.toWin(filepath.Join(d, "c.txt")), 0)); st != 0 {
		t.Fatalf("link: %#x", st)
	}
	os.WriteFile(filepath.Join(d, "e.txt"), nil, 0o644)
	if st := set(f, 10, name("e.txt", 0)); st != statusNameCollision {
		t.Fatalf("rename over a file: %#x", st)
	}
	if st := set(f, 65, name("e.txt", 1)); st != 0 {
		t.Fatalf("replacing rename: %#x", st)
	}
	ents, _ := os.ReadDir(d)
	if len(ents) != 2 || ents[0].Name() != "c.txt" || ents[1].Name() != "e.txt" {
		t.Fatalf("entries %v", ents)
	}
	// times
	h.E.Mem.Fill(buf, 0, 64)
	h.w64(buf+16, 132000000000000000)
	if st := set(f, 4, 40); st != 0 {
		t.Fatalf("basic: %#x", st)
	}
	if st, _ := os.Stat(filepath.Join(d, "e.txt")); unixToFiletime(st.ModTime()) != 132000000000000000 {
		t.Fatalf("mtime %v", st.ModTime())
	}
	// disposition
	h.w32(buf, 1)
	if st := set(f, 13, 1); st != 0 {
		t.Fatalf("disposition: %#x", st)
	}
	h.closeT(f)
	if _, err := os.Stat(filepath.Join(d, "e.txt")); err == nil {
		t.Fatal("not deleted")
	}
	g := h.createFileT(h.E.fs.toWin(filepath.Join(d, "c.txt")), genericRead, fileShareAll, 3, 0)
	h.w32(buf, 1)
	if st := set(g, 13, 1); st != statusAccessDenied {
		t.Fatalf("disposition without DELETE access: %#x", st)
	}
	dh := h.createFileT(h.E.fs.toWin(d), accessDelete, fileShareAll, 3, fileFlagBackup)
	if h.call(dK32, "SetFileInformationByHandle", dh, 4, buf, 1) != 0 || h.lastError() != errDirNotEmpty {
		t.Fatalf("directory not empty: %d", h.lastError())
	}
	if h.call(dK32, "SetFileInformationByHandle", dh, 21, buf, 2) != 0 || h.lastError() != errBadLength {
		t.Fatalf("length: %d", h.lastError())
	}
}

func TestNtDirectories(t *testing.T) {
	h := newTestEmu(t)
	d := filepath.Join(h.dir, "d")
	os.Mkdir(d, 0o755)
	for _, n := range []string{"one.txt", "two.txt", "three.dat"} {
		os.WriteFile(filepath.Join(d, n), []byte(n), 0o644)
	}
	p := h.alloc(8)
	iosb, buf := h.alloc(16), h.alloc(4096)
	oa := h.oattr(0, `\??\`+h.E.fs.toWin(d))
	if st := h.call(dNt, "NtOpenFile", p, 0x100001, oa, iosb, 7, 0x21); st != 0 { // FILE_DIRECTORY_FILE, synchronous
		t.Fatalf("NtOpenFile: %#x", st)
	}
	dh := h.r64(p)
	offs := map[uint32]uint64{1: 64, 2: 68, 3: 94, 37: 104, 38: 80, 60: 88, 63: 114, 12: 12}
	for class, at := range offs {
		var names []string
		for restart := uint64(1); ; restart = 0 {
			st := uint32(h.call(dNt, "NtQueryDirectoryFile", dh, 0, 0, 0, iosb, buf, 4096, uint64(class), 1, 0, restart))
			if st == statusNoMoreFiles {
				break
			}
			if st != 0 {
				t.Fatalf("class %d: %#x", class, st)
			}
			ln := h.r32(buf + 60)
			if class == 12 {
				ln = h.r32(buf + 8)
			}
			names = append(names, h.readWStrN(buf+at, int(ln/2)))
		}
		if got := strings.Join(names, " "); got != ". .. one.txt three.dat two.txt" {
			t.Errorf("class %d: %s", class, got)
		}
	}
	if st := uint32(h.call(dNt, "NtQueryDirectoryFile", dh, 0, 0, 0, iosb, buf, 4096, 999, 0, 0, 1)); st != statusInvalidInfo {
		t.Fatalf("bad class: %#x", st)
	}
	// a filter, several records
	oa = h.oattr(0, `\??\`+h.E.fs.toWin(d))
	h.call(dNt, "NtOpenFile", p, 0x100001, oa, iosb, 7, 0x21)
	dh2 := h.r64(p)
	if st := h.call(dNt, "NtQueryDirectoryFile", dh2, 0, 0, 0, iosb, buf, 4096, 1, 0, h.ustr("*.txt"), 0); st != 0 {
		t.Fatalf("filtered: %#x", st)
	}
	next := uint64(h.r32(buf))
	if h.readWStrN(buf+64, 7) != "one.txt" || h.readWStrN(buf+next+64, 7) != "two.txt" || h.r32(buf+next) != 0 || h.r64(buf+40) != 7 {
		t.Fatal("filtered records")
	}
	h.call(dNt, "NtOpenFile", p, 0x100001, oa, iosb, 7, 0x21)
	if st := uint32(h.call(dNt, "NtQueryDirectoryFile", h.r64(p), 0, 0, 0, iosb, buf, 4096, 1, 0, h.ustr("*.zip"), 0)); st != statusNoSuchFile {
		t.Fatalf("no match: %#x", st)
	}
	// opens relative to the directory, dispositions
	cr := func(root uint64, name string, disp, opts uint64) uint32 {
		return uint32(h.call(dNt, "NtCreateFile", p, 0x120089|fileWriteData, h.oattr(root, name), iosb, 0, 0x80, 7, disp, opts, 0, 0))
	}
	for _, c := range []struct {
		name       string
		disp, opts uint64
		st         uint32
		info       uint64
	}{
		{"one.txt", 1, 0x20, 0, 1}, {"new.txt", 2, 0x20, 0, 2}, {"new.txt", 2, 0x20, statusNameCollision, 0}, {"new.txt", 5, 0x20, 0, 3},
		{"gone.txt", 1, 0x20, statusNameNotFound, 0}, {`sub\x`, 2, 0x20, statusPathNotFound, 0}, {"one.txt", 1, 0x21, statusNotADirectory, 0},
		{"sub", 2, 0x21, 0, 2}, {"sub", 2, 0x21, statusNameCollision, 0}, {"sub", 1, 0x60, statusFileIsADir, 0},
	} {
		if st := cr(dh, c.name, c.disp, c.opts); st != c.st || st == 0 && h.r64(iosb+8) != c.info {
			t.Errorf("NtCreateFile(%s, %d, %#x) = %#x info %d, want %#x %d", c.name, c.disp, c.opts, st, h.r64(iosb+8), c.st, c.info)
		}
	}
	excl := h.createFileT(h.E.fs.toWin(filepath.Join(d, "one.txt")), genericRead, 0, 3, 0)
	if excl != invalidHandle {
		t.Fatal("one.txt is open with write access")
	}
	// reading past the end
	st := cr(dh, "two.txt", 1, 0x20)
	off := h.alloc(8)
	h.w64(off, 100)
	if st != 0 || uint32(h.call(dNt, "NtReadFile", h.r64(p), 0, 0, 0, iosb, buf, 10, off, 0)) != 0xC0000011 {
		t.Fatal("NtReadFile at the end")
	}
	h.w64(off, 4)
	if uint32(h.call(dNt, "NtReadFile", h.r64(p), 0, 0, 0, iosb, buf, 10, off, 0)) != 0 || h.r64(iosb+8) != 3 || string(h.read(buf, 3)) != "txt" {
		t.Fatal("NtReadFile at an offset")
	}
	h.w64(off, ^uint64(0)) // FILE_WRITE_TO_END_OF_FILE
	if uint32(h.call(dNt, "NtWriteFile", h.r64(p), 0, 0, 0, iosb, buf, 3, off, 0)) != 0 {
		t.Fatal("NtWriteFile")
	}
	if b, _ := os.ReadFile(filepath.Join(d, "two.txt")); string(b) != "two.txttxt" {
		t.Fatalf("contents %q", b)
	}
}

// An unnamed pipe pair made with native calls, overlapped on the server side.
func TestNtUnnamedPipe(t *testing.T) {
	h := newTestEmu(t)
	p, iosb, buf := h.alloc(8), h.alloc(16), h.alloc(64)
	if st := h.call(dNt, "NtOpenFile", p, 0x100080, h.oattr(0, `\Device\NamedPipe\`), iosb, 3, 0x20); st != 0 {
		t.Fatalf("pipe root: %#x", st)
	}
	root := h.r64(p)
	to := h.alloc(8)
	h.w64(to, uint64(^uint32(0))<<32|0xFFF85EE0)
	if st := h.call(dNt, "NtCreateNamedPipeFile", p, 0x80100100|genericWrite, h.oattr(root, ""), iosb, 3, 2, 0, 0, 0, 0, 1, 65536, 65536, to); st != 0 {
		t.Fatalf("NtCreateNamedPipeFile: %#x", st)
	}
	srv := h.r64(p)
	if st := h.call(dNt, "NtOpenFile", p, 0x120089|genericWrite, h.oattr(srv, ""), iosb, 3, 0x60); st != 0 {
		t.Fatalf("client: %#x", st)
	}
	cli := h.r64(p)
	if st := uint32(h.call(dNt, "NtOpenFile", p, 0x120089, h.oattr(srv, ""), iosb, 3, 0x60)); st != 0xC00000AE {
		t.Fatalf("second client: %#x", st)
	}
	ev := h.call(dK32, "CreateEventW", 0, 1, 0, 0)
	ios2 := h.alloc(16)
	if st := uint32(h.call(dNt, "NtReadFile", srv, ev, 0, 0, ios2, buf, 16, 0, 0)); st != statusPending {
		t.Fatalf("pending read: %#x", st)
	}
	if st := h.call(dNt, "NtWriteFile", cli, 0, 0, 0, iosb, h.astr("ping"), 4, 0, 0); st != 0 {
		t.Fatalf("write: %#x", st)
	}
	if r := h.call(dK32, "WaitForSingleObject", ev, 2000); r != 0 || h.r64(ios2) != 0 || h.r64(ios2+8) != 4 || string(h.read(buf, 4)) != "ping" {
		t.Fatalf("read completed with %#x %d", h.r64(ios2), h.r64(ios2+8))
	}
	if st := uint32(h.call(dNt, "NtReadFile", srv, ev, 0, 0, ios2, buf, 16, 0, 0)); st != statusPending {
		t.Fatalf("pending read: %#x", st)
	}
	if st := h.call(dNt, "NtCancelIoFileEx", srv, ios2, iosb); st != 0 || uint32(h.r64(ios2)) != statusCancelled {
		t.Fatalf("cancel: %#x, %#x", st, h.r64(ios2))
	}
	if st := uint32(h.call(dNt, "NtCancelIoFileEx", srv, ios2, iosb)); st != 0xC0000225 {
		t.Fatalf("nothing to cancel: %#x", st)
	}
	h.closeT(srv)
	if st := uint32(h.call(dNt, "NtReadFile", cli, 0, 0, 0, iosb, buf, 16, 0, 0)); st != statusPipeBroken {
		t.Fatalf("broken pipe: %#x", st)
	}
}

func TestSymlinks(t *testing.T) {
	h := newTestEmu(t)
	// in the prefix: C:\work
	const work = `C:\work`
	hostWork := h.E.fs.toHost(work)
	os.MkdirAll(filepath.Join(hostWork, "dir"), 0o755)
	os.WriteFile(filepath.Join(hostWork, "dir", "file.txt"), []byte("hello"), 0o644)
	mk := func(link, target string, flags uint64) {
		t.Helper()
		if h.call(dK32, "CreateSymbolicLinkW", h.wstr(work+`\`+link), h.wstr(target), flags) == 0 {
			t.Fatalf("CreateSymbolicLink(%s, %s): %d", link, target, h.lastError())
		}
	}
	mk("rel", `dir\file.txt`, 2)
	mk("abs", work+`\dir\file.txt`, 0)
	mk("dlink", "dir", 1)
	mk("root", `\work\dir`, 1)
	mk("dangling", "nothing", 0)
	mk("up", `..\..\..\..\work\dir`, 1) // stops at the root of the drive
	if h.call(dK32, "CreateSymbolicLinkW", h.wstr(work+`\rel`), h.wstr("x"), 0) != 0 || h.lastError() != errAlreadyExists {
		t.Fatalf("existing link: %d", h.lastError())
	}
	if h.call(dK32, "CreateSymbolicLinkW", h.wstr(work+`\no\rel`), h.wstr("x"), 0) != 0 || h.lastError() != errPathNotFound {
		t.Fatalf("missing directory: %d", h.lastError())
	}
	if h.call(dK32, "CreateSymbolicLinkW", h.wstr(work+`\z`), h.wstr("x"), 8) != 0 || h.lastError() != errInvalidParameter {
		t.Fatalf("bad flags: %d", h.lastError())
	}
	// the host link is relative where the guest's is, and never climbs out
	for n, want := range map[string]string{"rel": "dir/file.txt", "dlink": "dir", "up": filepath.Join(hostWork, "dir"), "abs": filepath.Join(hostWork, "dir", "file.txt")} {
		if got, _ := os.Readlink(filepath.Join(hostWork, n)); got != want {
			t.Errorf("host link %s -> %s, want %s", n, got, want)
		}
	}
	// attributes are the link's
	for n, want := range map[string]uint64{"rel": attrArchive | attrReparse, "dlink": attrDirectory | attrReparse, "dangling": attrArchive | attrReparse, "dir": attrDirectory} {
		if got := h.call(dK32, "GetFileAttributesW", h.wstr(work+`\`+n)); got != want {
			t.Errorf("attributes of %s = %#x, want %#x", n, got, want)
		}
	}
	fd := h.alloc(592)
	ff := h.call(dK32, "FindFirstFileW", h.wstr(work+`\dlink`), fd)
	if ff == invalidHandle || h.r32(fd) != attrDirectory|attrReparse || h.r32(fd+36) != tagSymlink {
		t.Fatalf("FindFirstFile: attributes %#x tag %#x", h.r32(fd), h.r32(fd+36))
	}
	// opens follow
	f := h.createFileT(work+`\abs`, genericRead, 7, 3, 0)
	buf, n := h.alloc(1024), h.alloc(4)
	if h.call(dK32, "ReadFile", f, buf, 100, n, 0) != 1 || string(h.read(buf, int(h.r32(n)))) != "hello" {
		t.Fatal("reading through the link")
	}
	if h.call(dK32, "GetFinalPathNameByHandleW", f, buf, 500, 0) == 0 || h.readWStr(buf) != `\\?\`+work+`\dir\file.txt` {
		t.Fatalf("final path %q", h.readWStr(buf))
	}
	if h.call(dK32, "DeviceIoControl", f, fsctlGetReparsePoint, 0, 0, buf, 1024, n, 0) != 0 || h.lastError() != errNotAReparsePoint {
		t.Fatalf("reparse point of a file: %d", h.lastError())
	}
	if h.createFileT(work+`\dangling`, genericRead, 7, 3, 0) != invalidHandle || h.lastError() != errFileNotFound {
		t.Fatalf("dangling link: %d", h.lastError())
	}
	// the link itself
	read := func(name string) (tag uint32, print, subst string, flags uint32) {
		t.Helper()
		l := h.createFileT(work+`\`+name, 0, 7, 3, fileFlagBackup|fileFlagOpenReparse)
		if l == invalidHandle {
			t.Fatalf("open link %s: %d", name, h.lastError())
		}
		defer h.closeT(l)
		if h.call(dK32, "DeviceIoControl", l, fsctlGetReparsePoint, 0, 0, buf, 1024, n, 0) != 1 {
			t.Fatalf("FSCTL_GET_REPARSE_POINT %s: %d", name, h.lastError())
		}
		tag = h.r32(buf)
		at := buf + 16
		if tag == tagSymlink {
			flags = h.r32(buf + 16)
			at += 4
		}
		subst = h.readWStrN(at+uint64(h.r16(buf+8)), int(h.r16(buf+10)/2))
		print = h.readWStrN(at+uint64(h.r16(buf+12)), int(h.r16(buf+14)/2))
		if int(h.r32(n)) != 8+int(h.r16(buf+4)) {
			t.Fatalf("length %d, data %d", h.r32(n), h.r16(buf+4))
		}
		return
	}
	if tag, p, s, fl := read("rel"); tag != tagSymlink || p != `dir\file.txt` || s != p || fl != 1 {
		t.Fatalf("rel: %#x %q %q %d", tag, p, s, fl)
	}
	if tag, p, s, fl := read("abs"); tag != tagSymlink || p != work+`\dir\file.txt` || s != `\??\`+p || fl != 0 {
		t.Fatalf("abs: %#x %q %q %d", tag, p, s, fl)
	}
	l := h.createFileT(work+`\rel`, accessDelete|0x80, 7, 3, fileFlagBackup|fileFlagOpenReparse)
	info := h.alloc(64)
	if h.call(dK32, "GetFileInformationByHandleEx", l, 9, info, 8) != 1 || h.r32(info) != attrArchive|attrReparse || h.r32(info+4) != tagSymlink {
		t.Fatalf("attribute tag: %#x %#x", h.r32(info), h.r32(info+4))
	}
	if h.call(dK32, "DeviceIoControl", l, fsctlGetReparsePoint, 0, 0, buf, 10, n, 0) != 0 || h.lastError() != errInsufficientBuf {
		t.Fatalf("tiny buffer: %d", h.lastError())
	}
	if h.call(dK32, "DeviceIoControl", l, fsctlGetReparsePoint, 0, 0, buf, 24, n, 0) != 0 || h.lastError() != errMoreData || h.r32(n) != 24 {
		t.Fatalf("small buffer: %d", h.lastError())
	}
	if h.call(dK32, "DeviceIoControl", l, 0x12345, 0, 0, buf, 24, n, 0) != 0 || h.lastError() != errInvalidFunction {
		t.Fatalf("unknown control: %d", h.lastError())
	}
	// deleting through the handle deletes the link
	h.w32(info, 1)
	if h.call(dK32, "SetFileInformationByHandle", l, 4, info, 1) != 1 {
		t.Fatalf("disposition: %d", h.lastError())
	}
	h.closeT(l)
	if lstatOK(filepath.Join(hostWork, "rel")) || !lstatOK(filepath.Join(hostWork, "dir", "file.txt")) {
		t.Fatal("the link was not deleted, or its target was")
	}
	if h.call(dK32, "DeleteFileW", h.wstr(work+`\dlink`)) != 0 || h.lastError() != errAccessDenied {
		t.Fatalf("DeleteFile of a directory link: %d", h.lastError())
	}
	if h.call(dK32, "RemoveDirectoryW", h.wstr(work+`\dlink`)) != 1 || !lstatOK(filepath.Join(hostWork, "dir")) {
		t.Fatalf("RemoveDirectory of a directory link: %d", h.lastError())
	}
	// a junction: set on an empty directory, read back, deleted
	if h.call(dK32, "CreateDirectoryW", h.wstr(work+`\junc`), 0) != 1 {
		t.Fatal("mkdir")
	}
	j := h.createFileT(work+`\junc`, genericWrite, 7, 3, fileFlagBackup|fileFlagOpenReparse)
	data := reparseBuffer(tagMountPoint, `\??\`+work+`\dir`, work+`\dir`, 0)
	h.write(buf, data)
	if h.call(dK32, "DeviceIoControl", j, fsctlSetReparsePoint, buf, uint64(len(data)), 0, 0, n, 0) != 1 {
		t.Fatalf("FSCTL_SET_REPARSE_POINT: %d", h.lastError())
	}
	h.closeT(j)
	if tag, p, s, _ := read("junc"); tag != tagMountPoint || p != work+`\dir` || s != `\??\`+p {
		t.Fatalf("junction: %#x %q %q", tag, p, s)
	}
	if h.call(dK32, "GetFileAttributesW", h.wstr(work+`\junc\file.txt`)) != attrArchive {
		t.Fatal("through the junction")
	}
	if h.call(dK32, "RemoveDirectoryW", h.wstr(work+`\junc`)) != 1 || lstatOK(filepath.Join(hostWork, "junc")) {
		t.Fatalf("remove junction: %d", h.lastError())
	}
	full := h.createFileT(work+`\dir`, genericWrite, 7, 3, fileFlagBackup|fileFlagOpenReparse)
	h.write(buf, data)
	if h.call(dK32, "DeviceIoControl", full, fsctlSetReparsePoint, buf, uint64(len(data)), 0, 0, n, 0) != 0 || h.lastError() != errDirNotEmpty {
		t.Fatalf("junction over a full directory: %d", h.lastError())
	}
	// directory listings show links as such
	d := h.createFileT(work, 1, 7, 3, fileFlagBackup)
	if h.call(dK32, "GetFileInformationByHandleEx", d, 10, buf, 1024) != 1 {
		t.Fatal("listing")
	}
	seen := false
	for a := buf; ; a += uint64(h.r32(a)) {
		if h.readWStrN(a+104, int(h.r32(a+60)/2)) == "root" {
			seen = h.r32(a+56) == attrDirectory|attrReparse && h.r32(a+64) == tagSymlink
		}
		if h.r32(a) == 0 {
			break
		}
	}
	if !seen {
		t.Fatal("link in the listing")
	}
}

func TestDotFilesAndHidden(t *testing.T) {
	h := newTestEmu(t)
	p := filepath.Join(h.dir, ".dot")
	os.WriteFile(p, nil, 0o644)
	w := h.wstr(h.E.fs.toWin(p))
	if a := h.call(dK32, "GetFileAttributesW", w); a != attrArchive {
		t.Fatalf("attributes of a dot-file: %#x", a)
	}
	if h.call(dK32, "SetFileAttributesW", w, attrReadonly) != 1 || h.call(dK32, "GetFileAttributesW", w) != attrArchive|attrReadonly {
		t.Fatal("read-only")
	}
	h.call(dK32, "SetFileAttributesW", w, attrNormal)
	st, _ := os.Stat(p)
	if setHostHidden(p, st, true) == nil {
		if st, _ = os.Stat(p); hostHidden(st) && h.call(dK32, "GetFileAttributesW", w) != attrArchive|attrHidden {
			t.Fatal("the host's hidden mark")
		}
	}
}

func TestFileControls(t *testing.T) {
	h := newTestEmu(t)
	host := filepath.Join(h.dir, "z.bin")
	os.WriteFile(host, []byte("0123456789"), 0o644)
	f := h.createFileT(h.E.fs.toWin(host), genericRead|genericWrite, 7, 3, 0)
	in, out, n := h.alloc(16), h.alloc(16), h.alloc(4)
	if h.call(dK32, "DeviceIoControl", f, fsctlSetSparse, 0, 0, 0, 0, n, 0) != 1 {
		t.Fatal("sparse")
	}
	h.w64(in, 2)
	h.w64(in+8, 5)
	if h.call(dK32, "DeviceIoControl", f, fsctlSetZeroData, in, 16, 0, 0, n, 0) != 1 {
		t.Fatal("zero data")
	}
	if b, _ := os.ReadFile(host); string(b) != "01\x00\x00\x0056789" {
		t.Fatalf("contents %q", b)
	}
	h.w64(in, 4)
	h.w64(in+8, 100)
	if h.call(dK32, "DeviceIoControl", f, fsctlQueryAllocatedRanges, in, 16, out, 16, n, 0) != 1 || h.r32(n) != 16 || h.r64(out) != 4 || h.r64(out+8) != 6 {
		t.Fatalf("ranges %d %d", h.r64(out), h.r64(out+8))
	}
	if h.call(dK32, "DeviceIoControl", f, fsctlGetCompression, 0, 0, out, 2, n, 0) != 1 || h.r16(out) != 0 {
		t.Fatal("compression")
	}
	if h.call(dK32, "DeviceIoControl", 0x7777, fsctlSetSparse, 0, 0, 0, 0, n, 0) != 0 || h.lastError() != errInvalidHandle {
		t.Fatal("bad handle")
	}
	ro := h.createFileT(h.E.fs.toWin(host), genericRead, 7, 3, 0)
	if h.call(dK32, "DeviceIoControl", ro, fsctlSetZeroData, in, 16, 0, 0, n, 0) != 0 || h.lastError() != errAccessDenied {
		t.Fatal("zero data without write access")
	}
}
