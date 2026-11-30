package win

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"
)

const (
	statusSuccess         = 0
	statusNoMoreFiles     = 0x80000006
	statusInvalidInfo     = 0xC0000003 // STATUS_INVALID_INFO_CLASS
	statusInfoLength      = 0xC0000004 // STATUS_INFO_LENGTH_MISMATCH
	statusInvalidParam    = 0xC000000D
	statusNoSuchFile      = 0xC000000F
	statusInvalidDevReq   = 0xC0000010
	statusAccessDenied    = 0xC0000022
	statusBufferTooSmall  = 0xC0000023
	statusNameInvalid     = 0xC0000033
	statusNameNotFound    = 0xC0000034
	statusNameCollision   = 0xC0000035
	statusPathNotFound    = 0xC000003A
	statusSharing         = 0xC0000043
	statusLockNotGranted  = 0xC0000055
	statusNotLocked       = 0xC000007E
	statusFileIsADir      = 0xC00000BA
	statusNotSupported    = 0xC00000BB
	statusDirNotEmpty     = 0xC0000101
	statusNotADirectory   = 0xC0000103
	statusCannotDelete    = 0xC0000121
	statusNotReparsePoint = 0xC0000275
	statusInvalidHandle   = 0xC0000008
	statusTypeMismatch    = 0xC0000024 // STATUS_OBJECT_TYPE_MISMATCH
)

// winToNT is the NTSTATUS a native call reports for a Win32 error.
func winToNT(code uint32) uint64 {
	switch code {
	case errFileNotFound:
		return statusNameNotFound
	case errPathNotFound:
		return statusPathNotFound
	case errFileExists, errAlreadyExists:
		return statusNameCollision
	case errInvalidHandle:
		return statusInvalidHandle
	case errSharing:
		return statusSharing
	case errInvalidName:
		return statusNameInvalid
	case errInvalidFunction:
		return statusInvalidDevReq
	case errNotSupported:
		return statusNotSupported
	case errDirNotEmpty:
		return statusDirNotEmpty
	case 267:
		return statusNotADirectory
	case errNotLocked:
		return statusNotLocked
	case errNotAReparsePoint:
		return statusNotReparsePoint
	case errInsufficientBuf:
		return statusBufferTooSmall
	case errNotEnoughMemory:
		return 0xC0000017
	case errIOPending:
		return statusPending
	case 112:
		return 0xC000007F // STATUS_DISK_FULL
	}
	if st, ok := pipeStatus[code]; ok {
		return uint64(st)
	}
	return statusInvalidParam
}

// ntName reads a UNICODE_STRING.
func (e *Emu) ntName(us uint64) string {
	if us == 0 {
		return ""
	}
	return e.Mem.WStrN(e.Mem.R64(us+8), int(e.Mem.R16(us)/2))
}

// ntPath resolves OBJECT_ATTRIBUTES to a Windows path. Device paths come
// out as the Win32 path of the same object.
func (e *Emu) ntPath(oa uint64) string {
	root := e.Mem.R64(oa + 8)
	name := e.ntName(e.Mem.R64(oa + 16))
	if root != 0 {
		if fo := e.fileObj(root); fo != nil {
			if fo.ntRoot != "" {
				return fo.ntRoot + name
			}
			base := fo.win
			if base == "" {
				base = e.fs.toWin(fo.host)
			}
			if name == "" {
				return base
			}
			return strings.TrimRight(base, `\`) + `\` + name
		}
	}
	low := strings.ToLower(name)
	for _, d := range []string{`\??\`, `\dosdevices\`} {
		if strings.HasPrefix(low, d) {
			rest := name[len(d):]
			if strings.HasPrefix(strings.ToLower(rest), `pipe\`) {
				return `\\.\` + rest
			}
			return rest
		}
	}
	if strings.HasPrefix(low, `\device\namedpipe\`) {
		return `\\.\pipe\` + name[len(`\device\namedpipe\`):]
	}
	if low == `\device\null` {
		return "NUL"
	}
	for _, v := range volumes {
		if strings.HasPrefix(low, strings.ToLower(v.device)+`\`) {
			return v.drive + name[len(v.device):]
		}
	}
	return name
}

// dirListing loads the entries of a directory handle for enumeration.
func (e *Emu) dirListing(fo *fileObj) []os.FileInfo {
	if fo.dirEnts != nil {
		return fo.dirEnts
	}
	ents, _ := os.ReadDir(fo.host)
	sort.Slice(ents, func(a, b int) bool { return strings.ToLower(ents[a].Name()) < strings.ToLower(ents[b].Name()) })
	list := []os.FileInfo{}
	if st, err := os.Stat(fo.host); err == nil {
		list = append(list, renamed{st, "."}, renamed{st, ".."})
	}
	for _, en := range ents {
		if st, err := en.Info(); err == nil {
			list = append(list, asLink(st, filepath.Join(fo.host, en.Name())))
		}
	}
	fo.dirEnts = list
	return list
}

type renamed struct {
	os.FileInfo
	name string
}

func (r renamed) Name() string { return r.name }

// dirRecord is the layout of a directory information class: where the
// fields behind the common header (times, sizes, attributes, name length)
// are; 0 means the class has no such field.
type dirRecord struct {
	ea, tag, short, id, id128, name uint32
}

var dirRecords = map[uint32]dirRecord{
	1:  {name: 64},                                         // FileDirectoryInformation
	2:  {ea: 64, name: 68},                                 // FileFullDirectoryInformation
	3:  {ea: 64, short: 68, name: 94},                      // FileBothDirectoryInformation
	37: {ea: 64, short: 68, id: 96, name: 104},             // FileIdBothDirectoryInformation
	38: {ea: 64, id: 72, name: 80},                         // FileIdFullDirectoryInformation
	60: {ea: 64, tag: 68, id128: 72, name: 88},             // FileIdExtdDirectoryInformation
	63: {ea: 64, tag: 68, id128: 72, short: 88, name: 114}, // FileIdExtdBothDirectoryInformation
	12: {name: 12},                                         // FileNamesInformation
}

// fillDirInfo writes records of a directory information class into buf. It
// returns the bytes used and whether any record was written.
func (e *Emu) fillDirInfo(fo *fileObj, buf uint64, size, class uint32, single bool) (uint32, bool) {
	list := e.dirListing(fo)
	r := dirRecords[class]
	m := e.Mem
	var off, prev uint32
	wrote := false
	for ; fo.dirPos < len(list); fo.dirPos++ {
		st := list[fo.dirPos]
		if fo.dirPat != "" && !wildMatch(fo.dirPat, st.Name()) {
			continue
		}
		name := utf16.Encode([]rune(st.Name()))
		used := r.name + uint32(2*len(name))
		rec := (used + 7) &^ 7
		if off+used > size {
			break
		}
		a := buf + uint64(off)
		m.Fill(a, 0, uint64(min(rec, size-off)))
		if class == 12 {
			m.W32(a+8, uint32(2*len(name)))
		} else {
			c, ac, w := fileTimes(st)
			m.W64(a+8, c)
			m.W64(a+16, ac)
			m.W64(a+24, w)
			m.W64(a+32, w)
			sz := uint64(st.Size())
			if st.IsDir() {
				sz = 0
			}
			m.W64(a+40, sz)
			m.W64(a+48, (sz+4095)&^4095)
			m.W32(a+56, fileAttrs(st, st.Name()))
			m.W32(a+60, uint32(2*len(name)))
		}
		tag := uint32(0)
		if st.Mode()&os.ModeSymlink != 0 {
			tag = reparseTag(st, filepath.Join(fo.host, st.Name()))
		}
		if r.ea != 0 {
			m.W32(a+uint64(r.ea), tag) // EaSize holds the tag of a reparse point
		}
		if r.tag != 0 {
			m.W32(a+uint64(r.tag), tag)
		}
		ino, _, _ := fileID(st)
		if r.id != 0 {
			m.W64(a+uint64(r.id), ino)
		}
		if r.id128 != 0 {
			m.W64(a+uint64(r.id128), ino)
		}
		m.WriteUnits(a+uint64(r.name), name)
		if wrote {
			m.W32(buf+uint64(prev), off-prev)
		}
		prev = off
		off += rec
		wrote = true
		if single {
			fo.dirPos++
			break
		}
	}
	return min(off, size), wrote
}

// queryDirectory implements NtQueryDirectoryFile.
func (e *Emu) queryDirectory() uint64 {
	// (h, event, apc, apcctx, iosb, buf, len, class, single, filename, restart)
	fo := e.fileObj(e.Arg(0))
	if fo == nil {
		return statusInvalidHandle
	}
	class, iosb, single := e.Arg32(7), e.Arg(4), e.Arg32(8)&0xFF != 0
	if _, ok := dirRecords[class]; !ok {
		return statusInvalidInfo
	}
	if !fo.isDir || fo.link {
		return statusInvalidParam
	}
	first := !fo.dirStarted
	fo.dirStarted = true
	if e.Arg32(10)&0xFF != 0 { // RestartScan: also re-reads the directory
		fo.dirPos, fo.dirEnts = 0, nil
		first = first || e.Arg(9) != 0
	}
	if first { // the file name of the first call holds for the scan
		fo.dirPat = e.ntName(e.Arg(9))
	}
	start := fo.dirPos
	nb, ok := e.fillDirInfo(fo, e.Arg(5), e.Arg32(6), class, single)
	if !ok {
		if fo.dirPos >= len(e.dirListing(fo)) {
			st := uint64(statusNoMoreFiles)
			if first {
				st = statusNoSuchFile
			}
			if iosb != 0 {
				e.Mem.W64(iosb, st)
				e.Mem.W64(iosb+8, 0)
			}
			return st
		}
		fo.dirPos = start
		return statusInfoLength
	}
	if iosb != 0 {
		e.Mem.W64(iosb, 0)
		e.Mem.W64(iosb+8, uint64(nb))
	}
	e.ntEvent(e.Arg(1))
	return statusSuccess
}

// ntEvent sets the event of a native call that has completed.
func (e *Emu) ntEvent(h uint64) {
	if o, ok := e.handles.get(h).(*eventObj); ok && h != 0 {
		e.setEventObj(o, true)
	}
}

// ntCreateFile implements NtCreateFile and NtOpenFile.
func (e *Emu) ntCreateFile(hp uint64, access uint32, oa, iosb uint64, share, disp, opts uint32) uint64 {
	if e.Arg(2) == 0 {
		return statusInvalidParam
	}
	if st, done := e.ntOpenPipe(hp, access, oa, iosb, share, opts); done {
		return st
	}
	path := e.ntPath(oa)
	host := e.fs.toHost(path)
	st, err := os.Stat(host)
	isDir := err == nil && st.IsDir()
	if opts&0x1 != 0 && err == nil && !isDir { // FILE_DIRECTORY_FILE
		return statusNotADirectory
	}
	if opts&0x40 != 0 && isDir { // FILE_NON_DIRECTORY_FILE
		if opts&0x200000 == 0 || !lstatIsLink(host) {
			return statusFileIsADir
		}
	}
	info := uint64(1) // FILE_OPENED
	switch {
	case err != nil:
		info = 2 // FILE_CREATED
	case disp == 4 || disp == 5:
		info = 3 // FILE_OVERWRITTEN
	case disp == 0:
		info = 0 // FILE_SUPERSEDED
	}
	if opts&0x1 != 0 && (disp == 2 || disp == 3) {
		switch {
		case err == nil && disp == 2:
			return statusNameCollision
		case err != nil:
			if mkErr := os.Mkdir(host, 0o755); mkErr != nil {
				return winToNT(winErrPath(mkErr, host))
			}
		}
		disp = 1
	}
	w32disp, ok := map[uint32]uint32{0: 2, 1: 3, 2: 1, 3: 4, 4: 5, 5: 2}[disp]
	if !ok {
		return statusInvalidParam
	}
	flags := uint32(0x02000000) // allow directories
	if opts&0x1000 != 0 {
		flags |= fileFlagDeleteOnClose
	}
	if opts&0x200000 != 0 {
		flags |= fileFlagOpenReparse
	}
	if opts&0x30 == 0 { // neither FILE_SYNCHRONOUS_IO_ALERT nor _NONALERT
		flags |= fileFlagOverlapped
	}
	saved := e.LastError()
	h := e.createFile(path, access, share, w32disp, flags)
	code := e.LastError()
	e.SetLastError(saved)
	if h == invalidHandle || h == 0 {
		return winToNT(code)
	}
	e.handles.setInherit(h, e.Mem.R32(oa+24)&2 != 0) // OBJ_INHERIT
	e.Mem.W64(hp, h)
	if iosb != 0 {
		e.Mem.W64(iosb, 0)
		e.Mem.W64(iosb+8, info)
	}
	return statusSuccess
}

func lstatIsLink(host string) bool {
	st, err := os.Lstat(host)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

// ntTransfer implements NtReadFile and NtWriteFile.
func (e *Emu) ntTransfer(write bool) uint64 {
	nt := &ntIO{iosb: e.Arg(4), event: e.Arg(1), apc: e.Arg(2), ctx: e.Arg(3)}
	c := ioCall{buf: e.Arg(5), n: e.Arg32(6), nt: nt}
	if p := e.Arg(7); p != 0 {
		nt.hasOff, nt.off = true, int64(e.Mem.R64(p))
	}
	saved := e.LastError()
	var r uint64
	if write {
		r = e.writeFile(e.Arg(0), c)
	} else {
		r = e.readFile(e.Arg(0), c)
	}
	code := e.LastError()
	e.SetLastError(saved)
	switch {
	case e.skipRet: // parked, to be executed again
		return 0
	case r != 0:
		return uint64(uint32(e.Mem.R64(nt.iosb)))
	}
	return winToNT(code)
}

func init() {
	n := dNt
	reg(n, "NtCreateFile", func(e *Emu) uint64 {
		return e.ntCreateFile(e.Arg(0), e.Arg32(1), e.Arg(2), e.Arg(3), e.Arg32(6), e.Arg32(7), e.Arg32(8))
	})
	reg(n, "NtOpenFile", func(e *Emu) uint64 {
		return e.ntCreateFile(e.Arg(0), e.Arg32(1), e.Arg(2), e.Arg(3), e.Arg32(4), 1, e.Arg32(5))
	})
	reg(n, "NtQueryDirectoryFile", func(e *Emu) uint64 { return e.queryDirectory() })
	reg(n, "NtReadFile", func(e *Emu) uint64 { return e.ntTransfer(false) })
	reg(n, "NtWriteFile", func(e *Emu) uint64 { return e.ntTransfer(true) })
	reg(n, "RtlDosPathNameToNtPathName_U", func(e *Emu) uint64 {
		full := `\??\` + e.fs.full(e.WStr(e.Arg(0)))
		u := utf16.Encode([]rune(full))
		buf := e.heapAlloc(uint64(2*len(u)+2), false)
		e.Mem.WriteUnits(buf, append(u, 0))
		us := e.Arg(1)
		e.Mem.W16(us, uint16(2*len(u)))
		e.Mem.W16(us+2, uint16(2*len(u)+2))
		e.Mem.W64(us+8, buf)
		return 1
	})
	reg(dUcrt+","+dMsvc, "_register_thread_local_exe_atexit_callback", retZero)
}
