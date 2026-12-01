package win

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

const (
	genericRead    = 0x80000000
	genericWrite   = 0x40000000
	genericAll     = 0x10000000
	fileReadData   = 1
	fileWriteData  = 2
	fileAppendData = 4

	attrReadonly  = 0x1
	attrHidden    = 0x2
	attrDirectory = 0x10
	attrArchive   = 0x20
	attrNormal    = 0x80
	attrReparse   = 0x400

	fileFlagDeleteOnClose = 0x04000000
	fileFlagOpenReparse   = 0x00200000

	invalidAttrs = 0xFFFFFFFF
)

// ---------------------------------------------------------------------------
// file object helpers

func (e *Emu) fileObj(h uint64) *fileObj {
	switch h {
	case 0xFFFFFFF6: // STD_INPUT_HANDLE passed as a handle by mistake
		h = stdInputHandle
	case 0xFFFFFFF5:
		h = stdOutputHandle
	case 0xFFFFFFF4:
		h = stdErrorHandle
	}
	fo, _ := e.handles.get(h).(*fileObj)
	return fo
}

// fileRead reads from a file object that has data or is at its end (see
// blockOnEmptyPipe and hostFileRead for those that can keep a reader
// waiting).
func (e *Emu) fileRead(fo *fileObj, p []byte) (int, error) {
	switch {
	case fo.nul:
		return 0, io.EOF
	case fo.pipe != nil:
		n, eof := fo.pipe.read(p)
		if n == 0 && eof && len(p) > 0 {
			return 0, io.ErrClosedPipe
		}
		return n, nil
	case fo.isDir:
		return 0, syscall.EISDIR
	}
	if fo.fcb != nil && fo.fcb.nlocks.Load() != 0 && e.lockedOut(fo, uint32(len(p)), false) {
		return 0, syscall.EACCES
	}
	return fo.f.Read(p)
}

// regularFile reports whether fileRead and fileWrite on fo go straight to
// fo.f (no NUL device, pipe, console or directory) and fo.f is a regular
// host file, where reading piece by piece equals one read (a FIFO or a
// character device returns short counts and can block on the next read).
func regularFile(fo *fileObj) bool {
	return fo.f != nil && fo.reg && fo.kind == fileDisk && fo.console == 0 && !fo.isDir && !fo.nul && fo.pipe == nil
}

// hostRegular reports whether f is a regular host file (fileObj.reg).
func hostRegular(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}

// maxDirectRead bounds ReadFile's chunk-wise reads: one os.File.Read
// returns at most 1 GiB (internal/poll maxRW), so a larger request is a
// short read there and keeps that single-read path.
const maxDirectRead = 1 << 30

// blockOnEmptyPipe makes the calling thread wait while fo is a pipe with no
// data and an open write end; the API call is re-executed when the thread
// resumes, and the other threads of the process keep running meanwhile. It
// reports whether the caller must return now (its return value is unused).
func (e *Emu) blockOnEmptyPipe(fo *fileObj, ov uint64) bool {
	if fo.pipe != nil {
		ready := func() bool { n, closedW := fo.pipe.state(); return n > 0 || closedW }
		if !ready() {
			e.blockIO(fo, ov, ready, false)
			return true
		}
	}
	if fo.in == nil { // else hostFileRead ends the wait
		e.endWaitIf()
	}
	return false
}

func (e *Emu) fileWrite(fo *fileObj, p []byte) (int, error) {
	switch {
	case fo.nul:
		return len(p), nil
	case fo.pipe != nil:
		if _, ok := fo.pipe.write(p, false); !ok {
			return 0, io.ErrClosedPipe
		}
		return len(p), nil
	case fo.console == 2:
		return e.con.write(fo, p)
	case fo.console == 1:
		return 0, syscall.EBADF
	}
	if fo.fcb != nil && fo.fcb.nlocks.Load() != 0 && e.lockedOut(fo, uint32(len(p)), true) {
		return 0, syscall.EACCES
	}
	if fo.append {
		fo.f.Seek(0, io.SeekEnd)
	}
	return fo.f.Write(p)
}

func fileAttrs(st os.FileInfo, name string) uint32 {
	var a uint32
	if st.IsDir() {
		a |= attrDirectory
	} else {
		a |= attrArchive
	}
	if st.Mode()&0o200 == 0 && st.Mode()&os.ModeSymlink == 0 {
		a |= attrReadonly
	}
	if st.Mode()&os.ModeSymlink != 0 {
		a |= attrReparse
	}
	if hostHidden(st) {
		a |= attrHidden
	}
	return a
}

func fileTimes(st os.FileInfo) (create, access, write uint64) {
	w := unixToFiletime(st.ModTime())
	a, c := w, w
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		at, ct := statTimes(s)
		a, c = unixToFiletime(at), unixToFiletime(ct)
	}
	return c, a, w
}

func fileID(st os.FileInfo) (uint64, uint64, uint32) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino), uint64(s.Dev), uint32(s.Nlink)
	}
	return 0, 0, 1
}

// ---------------------------------------------------------------------------
// CreateFile

func (e *Emu) createFile(name string, access, share, disp, flags uint32) uint64 {
	if key, ok := npKey(name); ok { // named pipe client (namedpipe.go)
		return e.openPipeClient(key, access, flags)
	}
	if dev := deviceName(name); dev != "" {
		switch dev {
		case "NUL":
			return e.handles.add(&fileObj{nul: true, kind: fileChar, win: "NUL", access: access})
		case "CONIN$":
			return e.handles.add(e.con.input())
		case "CONOUT$", "CON":
			fo := *e.fileObj(stdOutputHandle)
			if dev == "CON" && access&genericWrite == 0 {
				return e.handles.add(e.con.input())
			}
			fo.refs, fo.hrefs, fo.fdc, fo.fcb = 0, 0, nil, nil // the copy shares f: never park it
			return e.handles.add(&fo)
		}
		return e.fail(errFileNotFound)
	}
	if name == "" {
		return e.failH(errPathNotFound)
	}
	host := e.fs.toHost(name)
	st, statErr := os.Stat(host)
	exists := statErr == nil
	if flags&fileFlagDeleteOnClose != 0 {
		access |= accessDelete
	}
	sa := newShareAccess(access, share)
	if flags&fileFlagOpenReparse != 0 {
		if lst, err := os.Lstat(host); err == nil && lst.Mode()&os.ModeSymlink != 0 {
			return e.openLink(name, host, lst, access, disp, flags, sa)
		}
	}
	if exists && st.IsDir() {
		if flags&0x02000000 == 0 { // FILE_FLAG_BACKUP_SEMANTICS
			return e.failH(errAccessDenied)
		}
		switch disp {
		case 1:
			return e.failH(errFileExists)
		case 2, 5: // a directory is not overwritten
			return e.failH(errAccessDenied)
		}
		f, err := os.Open(host)
		if err != nil {
			return e.failH(winErr(err))
		}
		fcb, ok := e.k.files.open(st, sa)
		if !ok {
			f.Close()
			return e.failH(errSharing)
		}
		e.SetLastError(0)
		if disp == 4 {
			e.SetLastError(errAlreadyExists)
		}
		return e.handles.add(&fileObj{f: f, host: host, win: e.fs.full(name), kind: fileDisk, isDir: true, access: access,
			overlapped: flags&fileFlagOverlapped != 0, fcb: fcb, share: sa, delClose: flags&fileFlagDeleteOnClose != 0})
	}
	write := access&(genericWrite|genericAll|fileWriteData|fileAppendData|0x40000) != 0
	read := access&(genericRead|genericAll|fileReadData) != 0
	of := 0
	switch {
	case read && write:
		of = os.O_RDWR
	case write:
		of = os.O_WRONLY
	default:
		of = os.O_RDONLY
	}
	var lastErr uint32
	switch disp {
	case 1: // CREATE_NEW
		if exists {
			return e.failH(errFileExists)
		}
		of |= os.O_CREATE | os.O_EXCL
	case 2: // CREATE_ALWAYS
		of |= os.O_CREATE | os.O_TRUNC
		if exists {
			lastErr = errAlreadyExists
		}
	case 3: // OPEN_EXISTING
		if !exists {
			if _, err := os.Stat(filepath.Dir(host)); err != nil {
				return e.failH(errPathNotFound)
			}
			return e.failH(errFileNotFound)
		}
	case 4: // OPEN_ALWAYS
		of |= os.O_CREATE
		if exists {
			lastErr = errAlreadyExists
		}
	case 5: // TRUNCATE_EXISTING
		if !exists {
			return e.failH(errFileNotFound)
		}
		of |= os.O_TRUNC
	default:
		return e.failH(errInvalidParameter)
	}
	if of&os.O_CREATE != 0 && of&(os.O_WRONLY|os.O_RDWR) == 0 {
		of |= os.O_RDWR
	}
	perm := os.FileMode(0o644)
	if flags&attrReadonly != 0 {
		perm = 0o444
	}
	cacheFlags, cacheable := fdCacheFlags(of)
	cacheable = cacheable && flags&fileFlagDeleteOnClose == 0
	// the sharing check comes before the open, which may truncate the file
	var fc *fcb
	if exists {
		var ok bool
		if fc, ok = e.k.files.open(st, sa); !ok {
			return e.failH(errSharing)
		}
	}
	var f *os.File
	var openSt os.FileInfo
	if cacheable && exists {
		f, openSt = hostFdc.take(host, cacheFlags, st)
	}
	if f == nil {
		var err error
		var parked bool
		if e.Cur.mayPark && exists && st.Mode()&os.ModeNamedPipe != 0 {
			if f, err, parked = e.openFIFO(host, of); parked {
				fc.undo(sa)
				return 0
			}
		} else {
			f, err = os.OpenFile(host, of, perm)
		}
		if (errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)) && hostFdc.drop() {
			f, err = os.OpenFile(host, of, perm)
		}
		if err != nil && of&(os.O_WRONLY|os.O_RDWR) == 0 && !read {
			// metadata-only open of an unreadable file
			f, err = os.Open(host)
		}
		if err != nil {
			fc.undo(sa)
			code := winErr(err)
			if code == errFileNotFound {
				if _, e2 := os.Stat(filepath.Dir(host)); e2 != nil {
					code = errPathNotFound
				}
			}
			return e.failH(code)
		}
		openSt, err = f.Stat()
		if err != nil {
			openSt = nil
		}
	}
	if openSt != nil && (fc == nil || !os.SameFile(st, openSt)) { // created, or replaced meanwhile
		fc.undo(sa)
		var ok bool
		if fc, ok = e.k.files.open(openSt, sa); !ok {
			f.Close()
			return e.failH(errSharing)
		}
	}
	fo := &fileObj{f: f, host: host, win: e.fs.full(name), kind: fileDisk, access: access, fcb: fc, share: sa,
		overlapped: flags&fileFlagOverlapped != 0,
		reg:        openSt != nil && openSt.Mode().IsRegular(),
		append:     access&fileAppendData != 0 && access&(fileWriteData|genericWrite) == 0,
		delClose:   flags&0x04000000 != 0}
	if openSt != nil && openSt.Mode()&os.ModeNamedPipe != 0 {
		fo.in = newHostInput(e.k, f)
	}
	if cacheable && fo.reg && exists && os.SameFile(st, openSt) { // not for a file this open created
		fo.fdc, fo.fdcHost, fo.fdcFlags, fo.openSt = hostFdc, host, cacheFlags, openSt
	}
	e.SetLastError(lastErr)
	return e.handles.add(fo)
}

// failH sets last error and returns INVALID_HANDLE_VALUE.
func (e *Emu) failH(code uint32) uint64 {
	e.SetLastError(code)
	return invalidHandle
}

// ---------------------------------------------------------------------------
// find files

type findObj struct {
	dir     string
	entries []os.FileInfo
	names   []string
	idx     int
}

func wildMatch(pat, name string) bool {
	if pat == "*" || pat == "*.*" {
		return true
	}
	p := []rune(strings.ToLower(pat))
	s := []rune(strings.ToLower(name))
	var match func(i, j int) bool
	match = func(i, j int) bool {
		for i < len(p) {
			switch p[i] {
			case '*', '<':
				for k := j; k <= len(s); k++ {
					if match(i+1, k) {
						return true
					}
				}
				return false
			case '?', '>':
				if j >= len(s) {
					// '?' may match end of name before a dot in DOS semantics
					i++
					continue
				}
				i++
				j++
			case '"':
				if j < len(s) && s[j] == '.' {
					j++
				}
				i++
			default:
				if j >= len(s) || s[j] != p[i] {
					return false
				}
				i++
				j++
			}
		}
		return j == len(s)
	}
	if match(0, 0) {
		return true
	}
	// "*." matches names without extension
	if strings.HasSuffix(pat, ".") && !strings.Contains(name, ".") {
		return match(0, 0) || wildMatch(strings.TrimSuffix(pat, "."), name)
	}
	return false
}

func (e *Emu) findFirst(pattern string) (*findObj, uint32) {
	full := e.fs.full(pattern)
	i := strings.LastIndexByte(full, '\\')
	dirWin, pat := full[:i], full[i+1:]
	if len(dirWin) == 2 {
		dirWin += `\`
	}
	host := e.fs.toHost(dirWin)
	if pat == "" {
		return nil, errFileNotFound
	}
	if !strings.ContainsAny(pat, "*?<>\"") {
		// exact name
		p := e.fs.toHost(full)
		st, err := lstatWin(p)
		if err != nil {
			return nil, winErrPath(err, p)
		}
		return &findObj{dir: host, entries: []os.FileInfo{st}, names: []string{filepath.Base(p)}}, 0
	}
	ents, err := os.ReadDir(host)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errPathNotFound
		}
		return nil, winErr(err)
	}
	fo := &findObj{dir: host}
	isRoot := len(dirWin) <= 3
	if !isRoot {
		if st, err := os.Stat(host); err == nil {
			for _, n := range []string{".", ".."} {
				if wildMatch(pat, n) {
					fo.entries = append(fo.entries, st)
					fo.names = append(fo.names, n)
				}
			}
		}
	}
	sort.Slice(ents, func(a, b int) bool { return strings.ToLower(ents[a].Name()) < strings.ToLower(ents[b].Name()) })
	for _, en := range ents {
		if !wildMatch(pat, en.Name()) {
			continue
		}
		st, err := en.Info()
		if err != nil {
			continue
		}
		fo.entries = append(fo.entries, asLink(st, filepath.Join(host, en.Name())))
		fo.names = append(fo.names, en.Name())
	}
	if len(fo.entries) == 0 {
		return nil, errFileNotFound
	}
	return fo, 0
}

func (e *Emu) writeFindData(a uint64, fo *findObj, i int, wide bool) {
	st, name := fo.entries[i], fo.names[i]
	m := e.Mem
	size := uint64(592)
	if !wide {
		size = 320
	}
	m.Fill(a, 0, size)
	m.W32(a, fileAttrs(st, name))
	c, ac, w := fileTimes(st)
	m.W64(a+4, c)
	m.W64(a+12, ac)
	m.W64(a+20, w)
	sz := uint64(st.Size())
	if st.IsDir() {
		sz = 0
	}
	m.W32(a+28, uint32(sz>>32))
	m.W32(a+32, uint32(sz))
	if st.Mode()&os.ModeSymlink != 0 {
		m.W32(a+36, reparseTag(st, filepath.Join(fo.dir, name))) // dwReserved0
	}
	if wide {
		u := utf16.Encode([]rune(name))
		if len(u) > 259 {
			u = u[:259]
		}
		m.WriteUnits(a+44, append(u, 0))
	} else {
		if len(name) > 259 {
			name = name[:259]
		}
		m.WriteCStr(a+44, name)
	}
}

func init() {
	k := dK32
	regAW(k, "CreateFile", func(e *Emu, w bool) uint64 {
		h := e.createFileParking(e.strArg(0, w), e.Arg32(1), e.Arg32(2), e.Arg32(4), e.Arg32(5))
		if h != invalidHandle {
			e.handles.setInherit(h, e.saInherit(e.Arg(3)))
		}
		return h
	})
	reg(k, "CreateFile2", func(e *Emu) uint64 {
		var flags uint32
		var sa uint64
		if p := e.Arg(4); p != 0 {
			flags = e.Mem.R32(p+4) | e.Mem.R32(p+8)
			sa = e.Mem.R64(p + 16) // lpSecurityAttributes
		}
		h := e.createFileParking(e.WStr(e.Arg(0)), e.Arg32(1), e.Arg32(2), e.Arg32(3), flags)
		if h != invalidHandle {
			e.handles.setInherit(h, e.saInherit(sa))
		}
		return h
	})
	reg(k, "CloseHandle", func(e *Emu) uint64 {
		h := e.Arg(0)
		if h == pseudoProcess || h == pseudoThread {
			return 1
		}
		if !e.handles.close(h) {
			return e.fail(errInvalidHandle)
		}
		return 1
	})
	reg(k, "GetStdHandle", func(e *Emu) uint64 {
		switch e.Arg32(0) {
		case 0xFFFFFFF6:
			return e.stdHandle(0)
		case 0xFFFFFFF5:
			return e.stdHandle(1)
		case 0xFFFFFFF4:
			return e.stdHandle(2)
		}
		return e.failH(errInvalidHandle)
	})
	reg(k, "SetStdHandle", func(e *Emu) uint64 {
		h := e.Arg(1)
		switch e.Arg32(0) {
		case 0xFFFFFFF6:
			e.crt.stdH[0] = h
		case 0xFFFFFFF5:
			e.crt.stdH[1] = h
		case 0xFFFFFFF4:
			e.crt.stdH[2] = h
		default:
			return e.fail(errInvalidHandle)
		}
		return 1
	})
	reg(k, "SetStdHandleEx", func(e *Emu) uint64 { return 1 })
	reg(k, "GetFileType", func(e *Emu) uint64 {
		if e.npEndOf(e.Arg(0)) != nil {
			return filePipe
		}
		fo := e.fileObj(e.Arg(0))
		if fo == nil {
			if _, ok := e.handles.get(e.Arg(0)).(*processObj); ok {
				return 0
			}
			e.SetLastError(errInvalidHandle)
			return 0
		}
		if fo.nul {
			return fileChar
		}
		if fo.pipe != nil {
			return filePipe
		}
		e.SetLastError(0)
		return uint64(fo.kind)
	})
	reg(k, "FlushFileBuffers", func(e *Emu) uint64 {
		if x := e.npEndOf(e.Arg(0)); x != nil {
			return e.npFlush(x)
		}
		fo := e.fileObj(e.Arg(0))
		if fo == nil {
			return e.fail(errInvalidHandle)
		}
		if fo.f != nil && fo.console == 0 {
			fo.f.Sync()
		}
		return 1
	})
	reg(k, "GetFileSize", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			e.SetLastError(errInvalidHandle)
			return 0xFFFFFFFF
		}
		st, err := fo.f.Stat()
		if err != nil {
			return 0xFFFFFFFF
		}
		if e.Arg(1) != 0 {
			e.Mem.W32(e.Arg(1), uint32(uint64(st.Size())>>32))
		}
		e.SetLastError(0)
		return uint64(uint32(st.Size()))
	})
	reg(k, "GetFileSizeEx", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			return e.fail(errInvalidHandle)
		}
		st, err := fo.f.Stat()
		if err != nil {
			return e.fail(winErr(err))
		}
		e.Mem.W64(e.Arg(1), uint64(st.Size()))
		return 1
	})
	reg(k, "SetFilePointer", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			e.SetLastError(errInvalidHandle)
			return 0xFFFFFFFF
		}
		off := int64(int32(e.Arg32(1)))
		if hp := e.Arg(2); hp != 0 {
			off = int64(uint64(e.Arg32(1)) | uint64(e.Mem.R32(hp))<<32)
		}
		if fo.console != 0 {
			return 0
		}
		pos, err := fo.f.Seek(off, int(e.Arg32(3)))
		if err != nil {
			e.SetLastError(131)
			return 0xFFFFFFFF
		}
		if hp := e.Arg(2); hp != 0 {
			e.Mem.W32(hp, uint32(uint64(pos)>>32))
		}
		e.SetLastError(0)
		return uint64(uint32(pos))
	})
	reg(k, "SetFilePointerEx", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			return e.fail(errInvalidHandle)
		}
		if fo.console != 0 {
			if e.Arg(2) != 0 {
				e.Mem.W64(e.Arg(2), 0)
			}
			return 1
		}
		pos, err := fo.f.Seek(int64(e.Arg(1)), int(e.Arg32(3)))
		if err != nil {
			return e.fail(131)
		}
		if e.Arg(2) != 0 {
			e.Mem.W64(e.Arg(2), uint64(pos))
		}
		return 1
	})
	reg(k, "SetEndOfFile", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			return e.fail(errInvalidHandle)
		}
		pos, _ := fo.f.Seek(0, io.SeekCurrent)
		if err := fo.f.Truncate(pos); err != nil {
			return e.fail(winErr(err))
		}
		return 1
	})
	reg(k, "SetFileValidData", retTrue)
	reg(k, "GetFileTime", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.f == nil {
			return e.fail(errInvalidHandle)
		}
		st, err := fo.f.Stat()
		if err != nil {
			return e.fail(winErr(err))
		}
		c, a, w := fileTimes(st)
		for i, v := range []uint64{c, a, w} {
			if p := e.Arg(i + 1); p != 0 {
				e.Mem.W64(p, v)
			}
		}
		return 1
	})
	reg(k, "SetFileTime", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.host == "" {
			return e.fail(errInvalidHandle)
		}
		st, err := os.Stat(fo.host)
		if err != nil {
			return e.fail(winErr(err))
		}
		at, mt := st.ModTime(), st.ModTime()
		if p := e.Arg(2); p != 0 && e.Mem.R64(p) != 0 && e.Mem.R64(p) != ^uint64(0) {
			at = filetimeToUnix(e.Mem.R64(p))
		}
		if p := e.Arg(3); p != 0 && e.Mem.R64(p) != 0 && e.Mem.R64(p) != ^uint64(0) {
			mt = filetimeToUnix(e.Mem.R64(p))
		}
		os.Chtimes(fo.host, at, mt)
		return 1
	})
	reg(k, "GetFileInformationByHandle", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil {
			return e.fail(errInvalidHandle)
		}
		st, err := e.statObj(fo)
		if err != nil {
			return e.fail(winErr(err))
		}
		a := e.Arg(1)
		m := e.Mem
		m.Fill(a, 0, 52)
		m.W32(a, fileAttrs(st, filepath.Base(fo.host)))
		c, ac, w := fileTimes(st)
		m.W64(a+4, c)
		m.W64(a+12, ac)
		m.W64(a+20, w)
		ino, dev, nl := fileID(st)
		m.W32(a+28, uint32(dev))
		m.W32(a+32, uint32(uint64(st.Size())>>32))
		m.W32(a+36, uint32(st.Size()))
		m.W32(a+40, nl)
		m.W32(a+44, uint32(ino>>32))
		m.W32(a+48, uint32(ino))
		return 1
	})
	regAW(k, "GetFinalPathNameByHandle", func(e *Emu, w bool) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.host == "" {
			return e.fail(errInvalidHandle)
		}
		p := e.finalPath(fo)
		switch e.Arg32(3) &^ 8 { // FILE_NAME_OPENED
		case 0: // VOLUME_NAME_DOS
			p = `\\?\` + p
		case 1: // VOLUME_NAME_GUID
			v, ok := volumeOfDrive(p[:2])
			if !ok {
				return e.fail(errPathNotFound)
			}
			p = v.guid + strings.TrimPrefix(p[2:], `\`)
		case 2: // VOLUME_NAME_NT
			p = e.nativePath(p)
		case 4: // VOLUME_NAME_NONE
			p = p[2:]
		default:
			return e.fail(errInvalidParameter)
		}
		return e.putStr(w, e.Arg(1), e.Arg32(2), p)
	})
	regAW(k, "GetFileAttributes", func(e *Emu, w bool) uint64 {
		name := e.strArg(0, w)
		if deviceName(name) != "" {
			return attrArchive
		}
		h := e.fs.toHost(name)
		st, err := lstatWin(h)
		if err != nil {
			e.SetLastError(winErrPath(err, h))
			return invalidAttrs
		}
		return uint64(fileAttrs(st, filepath.Base(h)))
	})
	regAW(k, "GetFileAttributesEx", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(0, w))
		st, err := lstatWin(h)
		if err != nil {
			return e.fail(winErrPath(err, h))
		}
		a := e.Arg(2)
		m := e.Mem
		m.W32(a, fileAttrs(st, filepath.Base(h)))
		c, ac, wt := fileTimes(st)
		m.W64(a+4, c)
		m.W64(a+12, ac)
		m.W64(a+20, wt)
		sz := uint64(st.Size())
		if st.IsDir() {
			sz = 0
		}
		m.W32(a+28, uint32(sz>>32))
		m.W32(a+32, uint32(sz))
		return 1
	})
	regAW(k, "SetFileAttributes", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(0, w))
		if _, err := os.Stat(h); err != nil {
			return e.fail(winErrPath(err, h))
		}
		if err := e.setAttrs(h, e.Arg32(1)); err != nil {
			return e.fail(winErr(err))
		}
		return 1
	})
	regAW(k, "DeleteFile", func(e *Emu, w bool) uint64 {
		if code := e.deleteFile(e.fs.toHost(e.strArg(0, w))); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	regAW(k, "CreateDirectory", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(0, w))
		if err := os.Mkdir(h, 0o755); err != nil {
			if os.IsExist(err) {
				return e.fail(errAlreadyExists)
			}
			return e.fail(winErrPath(err, h))
		}
		return 1
	})
	regAW(k, "CreateDirectoryEx", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(1, w))
		if err := os.Mkdir(h, 0o755); err != nil {
			if os.IsExist(err) {
				return e.fail(errAlreadyExists)
			}
			return e.fail(winErrPath(err, h))
		}
		return 1
	})
	regAW(k, "RemoveDirectory", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(0, w))
		st, err := lstatWin(h)
		if err != nil {
			return e.fail(winErrPath(err, h))
		}
		link := st.Mode()&os.ModeSymlink != 0
		if !st.IsDir() && !(link && reparseTag(st, h) == tagMountPoint) {
			return e.fail(267) // ERROR_DIRECTORY
		}
		if e.k.files.check(h, accessDelete, fileShareAll) {
			return e.fail(errSharing)
		}
		if link {
			err = os.Remove(h)
		} else {
			err = syscall.Rmdir(h)
		}
		if err != nil {
			return e.fail(winErr(err))
		}
		return 1
	})
	moveFile := func(e *Emu, src, dst string, flags uint32) uint64 {
		hs, hd := e.fs.toHost(src), e.fs.toHost(dst)
		if _, err := os.Lstat(hs); err != nil {
			return e.fail(winErrPath(err, hs))
		}
		if dst == "" {
			if flags&4 != 0 { // DELAY_UNTIL_REBOOT with NULL dst
				return 1
			}
			return e.fail(errInvalidParameter)
		}
		if _, err := os.Lstat(hd); err == nil && flags&1 == 0 && !strings.EqualFold(hs, hd) {
			return e.fail(errAlreadyExists)
		}
		if e.k.files.check(hs, accessDelete, fileShareAll) {
			return e.fail(errSharing)
		}
		if !sameFile(hs, hd) && e.k.files.check(hd, accessDelete, fileShareAll) {
			return e.fail(errAccessDenied) // the target is open without FILE_SHARE_DELETE
		}
		hostFdc.forget(hd)
		if err := os.Rename(hs, hd); err != nil {
			if flags&2 != 0 { // COPY_ALLOWED
				if err2 := copyFile(hs, hd); err2 == nil {
					hostFdc.forget(hs)
					os.Remove(hs)
					return 1
				}
			}
			return e.fail(winErr(err))
		}
		return 1
	}
	regAW(k, "MoveFile", func(e *Emu, w bool) uint64 { return moveFile(e, e.strArg(0, w), e.strArg(1, w), 2) })
	regAW(k, "MoveFileEx", func(e *Emu, w bool) uint64 { return moveFile(e, e.strArg(0, w), e.strArg(1, w), e.Arg32(2)) })
	regAW(k, "MoveFileWithProgress", func(e *Emu, w bool) uint64 { return moveFile(e, e.strArg(0, w), e.strArg(1, w), e.Arg32(4)) })
	regAW(k, "ReplaceFile", func(e *Emu, w bool) uint64 { return moveFile(e, e.strArg(1, w), e.strArg(0, w), 1) })
	regAW(k, "CopyFile", func(e *Emu, w bool) uint64 {
		hs, hd := e.fs.toHost(e.strArg(0, w)), e.fs.toHost(e.strArg(1, w))
		if _, err := os.Stat(hd); err == nil && e.Arg32(2) != 0 {
			return e.fail(errFileExists)
		}
		if code := e.copyFile(hs, hd); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	regAW(k, "CopyFileEx", func(e *Emu, w bool) uint64 {
		hs, hd := e.fs.toHost(e.strArg(0, w)), e.fs.toHost(e.strArg(1, w))
		if _, err := os.Stat(hd); err == nil && e.Arg32(5)&1 != 0 {
			return e.fail(errFileExists)
		}
		if code := e.copyFile(hs, hd); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	reg(k, "CopyFile2", func(e *Emu) uint64 {
		hs, hd := e.fs.toHost(e.WStr(e.Arg(0))), e.fs.toHost(e.WStr(e.Arg(1)))
		if code := e.copyFile(hs, hd); code != 0 {
			return 0x80070000 | uint64(code)
		}
		return 0
	})
	regAW(k, "CreateHardLink", func(e *Emu, w bool) uint64 {
		if err := os.Link(e.fs.toHost(e.strArg(1, w)), e.fs.toHost(e.strArg(0, w))); err != nil {
			return e.fail(winErr(err))
		}
		return 1
	})
	regAW(k, "CreateSymbolicLink", func(e *Emu, w bool) uint64 {
		if code := e.createSymlink(e.strArg(0, w), e.strArg(1, w), e.Arg32(2)); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	regAW(k, "FindFirstFile", func(e *Emu, w bool) uint64 {
		fo, code := e.findFirst(e.strArg(0, w))
		if fo == nil {
			return e.failH(code)
		}
		e.writeFindData(e.Arg(1), fo, 0, w)
		fo.idx = 1
		return e.handles.add(fo)
	})
	regAW(k, "FindFirstFileEx", func(e *Emu, w bool) uint64 {
		fo, code := e.findFirst(e.strArg(0, w))
		if fo == nil {
			return e.failH(code)
		}
		if e.Arg32(3) == 1 { // FindExSearchLimitToDirectories: advisory only
		}
		e.writeFindData(e.Arg(2), fo, 0, w)
		fo.idx = 1
		return e.handles.add(fo)
	})
	regAW(k, "FindNextFile", func(e *Emu, w bool) uint64 {
		fo, ok := e.handles.get(e.Arg(0)).(*findObj)
		if !ok {
			return e.fail(errInvalidHandle)
		}
		if fo.idx >= len(fo.entries) {
			return e.fail(errNoMoreFiles)
		}
		e.writeFindData(e.Arg(1), fo, fo.idx, w)
		fo.idx++
		return 1
	})
	reg(k, "FindClose", func(e *Emu) uint64 { e.handles.close(e.Arg(0)); return 1 })
	regAW(k, "GetCurrentDirectory", func(e *Emu, w bool) uint64 {
		return e.putStr(w, e.Arg(1), e.Arg32(0), e.fs.cwd)
	})
	regAW(k, "SetCurrentDirectory", func(e *Emu, w bool) uint64 {
		full := e.fs.full(e.strArg(0, w))
		h := e.fs.toHost(full)
		st, err := os.Stat(h)
		if err != nil {
			return e.fail(winErrPath(err, h))
		}
		if !st.IsDir() {
			return e.fail(267)
		}
		e.fs.cwd = strings.TrimSuffix(full, `\`)
		if len(e.fs.cwd) == 2 {
			e.fs.cwd += `\`
		}
		return 1
	})
	regAW(k, "GetFullPathName", func(e *Emu, w bool) uint64 {
		in := e.strArg(0, w)
		full := e.fs.full(in)
		if (strings.HasSuffix(in, `\`) || strings.HasSuffix(in, "/")) && !strings.HasSuffix(full, `\`) {
			full += `\`
		}
		r := e.putStr(w, e.Arg(2), e.Arg32(1), full)
		if fp := e.Arg(3); fp != 0 && r < uint64(e.Arg32(1)) {
			i := strings.LastIndexByte(full, '\\')
			off := uint64(len(utf16.Encode([]rune(full[:i+1]))))
			if !w {
				off = uint64(i + 1)
			}
			if i == len(full)-1 {
				e.Mem.W64(fp, 0)
			} else if w {
				e.Mem.W64(fp, e.Arg(2)+2*off)
			} else {
				e.Mem.W64(fp, e.Arg(2)+off)
			}
		}
		return r
	})
	regAW(k, "GetLongPathName", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		h := e.fs.toHost(s)
		if _, err := os.Stat(h); err != nil {
			return e.fail(winErrPath(err, h))
		}
		return e.putStr(w, e.Arg(1), e.Arg32(2), s)
	})
	regAW(k, "GetShortPathName", func(e *Emu, w bool) uint64 {
		return e.putStr(w, e.Arg(1), e.Arg32(2), e.strArg(0, w))
	})
	regAW(k, "GetTempPath", func(e *Emu, w bool) uint64 {
		return e.putStr(w, e.Arg(1), e.Arg32(0), e.fs.tempDir())
	})
	regAW(k, "GetTempPath2", func(e *Emu, w bool) uint64 {
		return e.putStr(w, e.Arg(1), e.Arg32(0), e.fs.tempDir())
	})
	regAW(k, "GetTempFileName", func(e *Emu, w bool) uint64 {
		dir, prefix, unique := e.strArg(0, w), e.strArg(1, w), e.Arg32(2)
		if len(prefix) > 3 {
			prefix = prefix[:3]
		}
		dir = strings.TrimRight(dir, `\/`)
		for i := uint32(0); i < 0xFFFF; i++ {
			u := unique
			if u == 0 {
				u = (uint32(time.Now().UnixNano()) + i) & 0xFFFF
				if u == 0 {
					u = 1
				}
			}
			name := dir + `\` + prefix + strings.ToUpper(hex16(u)) + ".tmp"
			h := e.fs.toHost(name)
			if unique != 0 {
				e.writeStrBuf(w, e.Arg(3), name)
				return uint64(u)
			}
			f, err := os.OpenFile(h, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err == nil {
				f.Close()
				e.writeStrBuf(w, e.Arg(3), name)
				return uint64(u)
			}
			if !os.IsExist(err) {
				return e.fail(winErrPath(err, h))
			}
		}
		return e.fail(errFileExists)
	})
	regAW(k, "SearchPath", func(e *Emu, w bool) uint64 {
		name := e.strArg(1, w)
		ext := e.strArg(2, w)
		dirs := []string{}
		if e.Arg(0) != 0 {
			dirs = strings.Split(e.strArg(0, w), ";")
		} else {
			dirs = []string{e.fs.toWin(filepath.Dir(e.exeHost)), e.fs.cwd, `C:\windows\system32`, `C:\windows`}
		}
		cands := []string{name}
		if ext != "" && winExt(name) == "" {
			cands = append([]string{name + ext}, cands...)
		}
		// a fully qualified name or one relative to the current directory
		// (".\", "..\") is not searched for
		if strings.ContainsRune(name, ':') || strings.HasPrefix(name, `\`) || strings.HasPrefix(name, "/") ||
			strings.HasPrefix(name, `.\`) || strings.HasPrefix(name, `..\`) || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
			dirs = []string{""}
		}
		for _, d := range dirs {
			for _, c := range cands {
				p := e.fs.full(c)
				if d != "" {
					p = e.fs.full(d + `\` + c)
				}
				if _, err := os.Stat(e.fs.toHost(p)); err == nil {
					return e.putStr(w, e.Arg(4), e.Arg32(3), p)
				}
			}
		}
		return e.fail(errFileNotFound)
	})
	regAW(k, "GetDriveType", func(e *Emu, w bool) uint64 {
		root := strings.ToUpper(e.strArg(0, w))
		if root == "" || strings.HasPrefix(root, "C:") || strings.HasPrefix(root, "Z:") {
			return 3 // DRIVE_FIXED
		}
		return 1 // DRIVE_NO_ROOT_DIR
	})
	reg(k, "GetLogicalDrives", ret(1<<2|1<<25))
	regAW(k, "GetLogicalDriveStrings", func(e *Emu, w bool) uint64 {
		parts := []string{`C:\`, `Z:\`}
		need := 0
		for _, p := range parts {
			need += len(p) + 1
		}
		need++
		if e.Arg32(0) < uint32(need) {
			return uint64(need)
		}
		a := e.Arg(1)
		for _, p := range parts {
			if w {
				n := e.Mem.WriteWStr(a, p)
				a += uint64(2*n + 2)
			} else {
				e.Mem.WriteCStr(a, p)
				a += uint64(len(p) + 1)
			}
		}
		if w {
			e.Mem.W16(a, 0)
		} else {
			e.Mem.W8(a, 0)
		}
		return uint64(need - 1)
	})
	regAW(k, "GetDiskFreeSpaceEx", func(e *Emu, w bool) uint64 {
		free, total := diskFree(e.fs.hostCwd())
		for i, v := range []uint64{free, total, free} {
			if p := e.Arg(i + 1); p != 0 {
				e.Mem.W64(p, v)
			}
		}
		return 1
	})
	regAW(k, "GetDiskFreeSpace", func(e *Emu, w bool) uint64 {
		free, total := diskFree(e.fs.hostCwd())
		vals := []uint32{8, 512, uint32(free / 4096), uint32(total / 4096)}
		for i, v := range vals {
			if p := e.Arg(i + 1); p != 0 {
				e.Mem.W32(p, v)
			}
		}
		return 1
	})
	regAW(k, "GetVolumeInformation", func(e *Emu, w bool) uint64 {
		if e.Arg(1) != 0 {
			e.putStr(w, e.Arg(1), e.Arg32(2), "WINEMU")
		}
		if e.Arg(3) != 0 {
			e.Mem.W32(e.Arg(3), 0x12345678)
		}
		if e.Arg(4) != 0 {
			e.Mem.W32(e.Arg(4), 255)
		}
		if e.Arg(5) != 0 {
			e.Mem.W32(e.Arg(5), 0x3|0x2|0x40000)
		}
		if e.Arg(6) != 0 {
			e.putStr(w, e.Arg(6), e.Arg32(7), "NTFS")
		}
		return 1
	})
	reg(k, "GetVolumeInformationByHandleW", func(e *Emu) uint64 {
		if e.Arg(1) != 0 {
			e.putStrW(e.Arg(1), e.Arg32(2), "WINEMU")
		}
		if e.Arg(3) != 0 {
			e.Mem.W32(e.Arg(3), 0x12345678)
		}
		if e.Arg(4) != 0 {
			e.Mem.W32(e.Arg(4), 255)
		}
		if e.Arg(5) != 0 {
			e.Mem.W32(e.Arg(5), 0x3|0x2|0x40000)
		}
		if e.Arg(6) != 0 {
			e.putStrW(e.Arg(6), e.Arg32(7), "NTFS")
		}
		return 1
	})
	regAW(k, "GetVolumePathName", func(e *Emu, w bool) uint64 {
		full := e.fs.full(e.strArg(0, w))
		e.putStr(w, e.Arg(1), e.Arg32(2), full[:3])
		return 1
	})
	reg(k, "AreFileApisANSI", retTrue)
	reg(k, "SetFileApisToANSI", retZero)
	reg(k, "SetFileApisToOEM", retZero)
	reg(k, "GetBinaryTypeW", func(e *Emu) uint64 { e.Mem.W32(e.Arg(1), 6); return 1 })
	reg(k, "Wow64DisableWow64FsRedirection", retTrue)
	reg(k, "Wow64RevertWow64FsRedirection", retTrue)

	// ---- handles ----
	reg(k, "GetHandleInformation", func(e *Emu) uint64 {
		if e.handles.get(e.Arg(0)) == nil {
			return e.fail(errInvalidHandle)
		}
		e.Mem.W32(e.Arg(1), uint32(b2u(e.handles.inheritable(e.Arg(0))))) // HANDLE_FLAG_INHERIT
		return 1
	})
	reg(k, "SetHandleInformation", func(e *Emu) uint64 {
		h, mask, flags := e.Arg(0), e.Arg32(1), e.Arg32(2)
		if e.handles.get(h) == nil {
			return e.fail(errInvalidHandle)
		}
		if mask&1 != 0 {
			e.handles.setInherit(h, flags&1 != 0)
		}
		return 1
	})
	reg(k, "CompareObjectHandles", func(e *Emu) uint64 {
		return b2u(e.handles.get(e.Arg(0)) == e.handles.get(e.Arg(1)))
	})
	reg(k, "PeekNamedPipe", func(e *Emu) uint64 {
		if x := e.npEndOf(e.Arg(0)); x != nil {
			return e.npPeek(x, e.Arg(1), e.Arg32(2), e.Arg(3), e.Arg(4), e.Arg(5))
		}
		fo := e.fileObj(e.Arg(0))
		if fo == nil {
			return e.fail(errInvalidHandle)
		}
		avail := uint32(0)
		switch {
		case fo.pipe != nil:
			n, _ := fo.pipe.state()
			avail = uint32(n)
		case fo.in != nil && fo.in.wait && !fo.in.tty:
			n, eof := fo.in.available()
			if eof {
				return e.fail(errBrokenPipe)
			}
			avail = uint32(n)
		case fo.console == 1 && e.con.kbhit():
			avail = 1
		}
		if e.Arg(4) != 0 {
			e.Mem.W32(e.Arg(4), avail)
		}
		if e.Arg(3) != 0 {
			e.Mem.W32(e.Arg(3), 0)
		}
		return 1
	})

	// ---- file mapping ----
	// file mappings: xproc_section.go
}

func (e *Emu) writeStrBuf(w bool, a uint64, s string) {
	if w {
		e.Mem.WriteWStr(a, s)
	} else {
		e.Mem.WriteCStr(a, s)
	}
}

func hex16(v uint32) string {
	const d = "0123456789abcdef"
	return string([]byte{d[v>>12&15], d[v>>8&15], d[v>>4&15], d[v&15]})
}

func (e *Emu) stdHandle(i int) uint64 {
	if e.crt.stdH[i] != 0 {
		return e.crt.stdH[i]
	}
	return []uint64{stdInputHandle, stdOutputHandle, stdErrorHandle}[i]
}

func (e *Emu) statObj(fo *fileObj) (os.FileInfo, error) {
	if fo.link {
		return lstatWin(fo.host)
	}
	if fo.f != nil {
		if fo.console != 0 {
			return fo.f.Stat()
		}
		return fo.f.Stat()
	}
	if fo.nul || fo.pipe != nil {
		return nulInfo{}, nil
	}
	return nil, syscall.EBADF
}

type nulInfo struct{}

func (nulInfo) Name() string       { return "NUL" }
func (nulInfo) Size() int64        { return 0 }
func (nulInfo) Mode() fs.FileMode  { return fs.ModeCharDevice }
func (nulInfo) ModTime() time.Time { return time.Now() }
func (nulInfo) IsDir() bool        { return false }
func (nulInfo) Sys() any           { return nil }

// setAttrs applies FILE_ATTRIBUTE_READONLY and, where the host has such a
// mark, FILE_ATTRIBUTE_HIDDEN; the other attributes are not kept.
func (e *Emu) setAttrs(host string, a uint32) error {
	st, err := os.Stat(host)
	if err != nil {
		return err
	}
	mode := st.Mode().Perm()
	if a&attrReadonly != 0 {
		mode &^= 0o222
	} else {
		mode |= 0o200
	}
	if mode != st.Mode().Perm() {
		if err := os.Chmod(host, mode); err != nil {
			return err
		}
	}
	return setHostHidden(host, st, a&attrHidden != 0)
}

// winErrPath distinguishes file-not-found and path-not-found.
func winErrPath(err error, host string) uint32 {
	c := winErr(err)
	if c == errFileNotFound {
		if _, e2 := os.Stat(filepath.Dir(host)); e2 != nil {
			return errPathNotFound
		}
	}
	return c
}

// deleteFile implements DeleteFile for the host path h.
func (e *Emu) deleteFile(h string) uint32 {
	st, err := lstatWin(h)
	if err != nil {
		return winErrPath(err, h)
	}
	if st.IsDir() {
		return errAccessDenied
	}
	if e.k.files.check(h, accessDelete, fileShareAll) {
		return errSharing
	}
	hostFdc.forget(h)
	if err := os.Remove(h); err != nil {
		return winErr(err)
	}
	return 0
}

// sameFile reports whether two paths name one file (or link).
func sameFile(a, b string) bool {
	sa, err1 := os.Lstat(a)
	sb, err2 := os.Lstat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// copyFile implements CopyFile for host paths.
func (e *Emu) copyFile(src, dst string) uint32 {
	if e.k.files.check(followLink(src), genericRead, fileShareAll) || e.k.files.check(followLink(dst), genericWrite, fileShareAll) {
		return errSharing
	}
	if err := copyFile(src, dst); err != nil {
		return winErrPath(err, src)
	}
	return 0
}

func followLink(p string) string {
	if t, err := filepath.EvalSymlinks(p); err == nil {
		return t
	}
	return p
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	os.Chtimes(dst, st.ModTime(), st.ModTime())
	return out.Close()
}
