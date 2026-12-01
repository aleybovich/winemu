package win

// File information classes: NtQueryInformationFile, NtSetInformationFile,
// GetFileInformationByHandleEx, SetFileInformationByHandle, the volume
// classes, and the native attribute and object queries.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

const (
	fileGenericRead    = 0x120089
	fileGenericWrite   = 0x120116
	fileGenericExecute = 0x1200A0

	fileSyncIONonalert = 0x20
)

// grantedAccess maps the generic rights of a file open.
func grantedAccess(a uint32) uint32 {
	for _, g := range [][2]uint32{{genericRead, fileGenericRead}, {genericWrite, fileGenericWrite}, {genericExecute, fileGenericExecute},
		{genericAll, fileAllAccess}, {accessMaxAllowed, fileAllAccess}} {
		if a&g[0] != 0 {
			a = a&^g[0] | g[1]
		}
	}
	return a | 0x100000 | 0x80 // SYNCHRONIZE, FILE_READ_ATTRIBUTES: CreateFile adds them
}

// handleAccess is the access a file or pipe handle was opened with.
func (e *Emu) handleAccess(h uint64) uint32 {
	if x := e.npEndOf(h); x != nil {
		if !x.server {
			return grantedAccess(x.access)
		}
		a := uint32(0)
		if x.inst.p.access&pipeAccessInbound != 0 {
			a |= fileGenericRead
		}
		if x.inst.p.access&pipeAccessOutbound != 0 {
			a |= fileGenericWrite
		}
		return a
	}
	fo := e.fileObj(h)
	switch {
	case fo == nil:
		return 0
	case fo.access != 0:
		return grantedAccess(fo.access)
	case fo.console == 1:
		return fileGenericRead | 0x100 // console input: mode changes too
	case fo.console == 2:
		return fileGenericWrite | 0x80
	case fo.pipe != nil && fo.pipeW:
		return fileGenericWrite | 0x80
	case fo.pipe != nil:
		return fileGenericRead | 0x100
	}
	return fileAllAccess // streams of the CRT
}

// fileName is the name part of a file handle's object: the path without its
// volume, or the pipe's name.
func (e *Emu) fileName(h uint64) (string, bool) {
	if x := e.npEndOf(h); x != nil {
		return `\` + strings.TrimPrefix(x.inst.p.key, "pipe:"), true
	}
	fo := e.fileObj(h)
	if fo == nil {
		return "", false
	}
	if fo.pipe != nil {
		return anonPipeName(fo.pipe), true
	}
	name := fo.win
	if name == "" && fo.host != "" {
		name = e.fs.toWin(fo.host)
	}
	if len(name) >= 2 && name[1] == ':' {
		name = name[2:]
	}
	return name, true
}

// anonPipeName is the made-up name anonymous pipes have on Windows.
func anonPipeName(p *pipeBuf) string { return fmt.Sprintf(`\Win32Pipes.%016x`, p.id()) }

// putName appends {u32 length, name}.
func putName(out []byte, name string) []byte {
	u := utf16.Encode([]rune(name))
	out = append(out, le.AppendUint32(nil, uint32(2*len(u)))...)
	for _, c := range u {
		out = le.AppendUint16(out, c)
	}
	return out
}

// fileInfo is the result of a query: what there is to return, and how much
// of it the buffer has to hold at least.
type fileInfo struct {
	b   []byte
	min int // smaller buffers are a length mismatch; between min and len(b): buffer overflow
}

func (e *Emu) basicInfo(st os.FileInfo, name string) []byte {
	c, ac, w := fileTimes(st)
	b := le.AppendUint64(nil, c)
	b = le.AppendUint64(b, ac)
	b = le.AppendUint64(b, w)
	b = le.AppendUint64(b, w)
	b = le.AppendUint32(b, fileAttrs(st, name))
	return le.AppendUint32(b, 0)
}

func standardInfo(fo *fileObj, st os.FileInfo) []byte {
	sz := uint64(st.Size())
	if st.IsDir() {
		sz = 0
	}
	_, _, nl := fileID(st)
	b := le.AppendUint64(nil, (sz+4095)&^4095)
	b = le.AppendUint64(b, sz)
	b = le.AppendUint32(b, nl)
	return append(b, byte(b2u(fo != nil && fo.delClose)), byte(b2u(st.IsDir())), 0, 0)
}

// fileOffset is the current byte offset.
func fileOffset(fo *fileObj) uint64 {
	if fo == nil || fo.f == nil || fo.console != 0 || fo.isDir {
		return 0
	}
	pos, err := fo.f.Seek(0, 1)
	if err != nil {
		return 0
	}
	return uint64(pos)
}

// queryFile returns the information of NT class class for handle h.
func (e *Emu) queryFile(h uint64, class uint32) (fileInfo, uint64) {
	x, fo := e.npEndOf(h), e.fileObj(h)
	if x == nil && fo == nil {
		if e.handles.get(h) != nil {
			return fileInfo{}, statusTypeMismatch
		}
		return fileInfo{}, statusInvalidHandle
	}
	var st os.FileInfo = nulInfo{}
	if fo != nil {
		var err error
		if st, err = e.statObj(fo); err != nil {
			return fileInfo{}, winToNT(winErr(err))
		}
	}
	base := ""
	if fo != nil {
		base = filepath.Base(fo.host)
	}
	fixed := func(b []byte) (fileInfo, uint64) { return fileInfo{b, len(b)}, 0 }
	u32 := func(vs ...uint32) []byte {
		var b []byte
		for _, v := range vs {
			b = le.AppendUint32(b, v)
		}
		return b
	}
	ino, dev, _ := fileID(st)
	mode := uint32(0)
	if x != nil && !x.overlapped || fo != nil && !fo.overlapped {
		mode = fileSyncIONonalert
	}
	isPipe := x != nil || fo.pipe != nil || fo.kind == filePipe
	switch class {
	case 4: // FileBasicInformation
		return fixed(e.basicInfo(st, base))
	case 5: // FileStandardInformation
		return fixed(standardInfo(fo, st))
	case 6: // FileInternalInformation
		return fixed(le.AppendUint64(nil, ino))
	case 7: // FileEaInformation
		return fixed(u32(0))
	case 8: // FileAccessInformation
		return fixed(u32(e.handleAccess(h)))
	case 9, 48: // FileNameInformation, FileNormalizedNameInformation
		name, _ := e.fileName(h)
		return fileInfo{putName(nil, name), 4}, 0
	case 14: // FilePositionInformation
		return fixed(le.AppendUint64(nil, fileOffset(fo)))
	case 16: // FileModeInformation
		return fixed(u32(mode))
	case 17: // FileAlignmentInformation
		return fixed(u32(0))
	case 18: // FileAllInformation
		name, _ := e.fileName(h)
		b := e.basicInfo(st, base)
		b = append(b, standardInfo(fo, st)...)
		b = le.AppendUint64(b, ino)
		b = append(b, u32(0, e.handleAccess(h))...)
		b = le.AppendUint64(b, fileOffset(fo))
		b = append(b, u32(mode, 0)...)
		b = putName(b, name)
		return fileInfo{b, 104}, 0
	case 22: // FileStreamInformation
		if st.IsDir() || fo == nil || fo.kind != fileDisk {
			return fileInfo{}, 0
		}
		name := utf16.Encode([]rune("::$DATA"))
		b := u32(0, uint32(2*len(name)))
		b = le.AppendUint64(b, uint64(st.Size()))
		b = le.AppendUint64(b, uint64((st.Size()+4095)&^4095))
		for _, c := range name {
			b = le.AppendUint16(b, c)
		}
		return fileInfo{b, 24}, 0
	case 23: // FilePipeInformation
		if !isPipe {
			return fileInfo{}, statusInvalidParam
		}
		var rm, cm uint32
		if x != nil {
			x.k().mu.Lock()
			rm, cm = uint32(b2u(x.readMsg)), uint32(b2u(x.nowait))
			x.k().mu.Unlock()
		}
		return fixed(u32(rm, cm))
	case 24: // FilePipeLocalInformation
		if !isPipe {
			return fileInfo{}, statusInvalidParam
		}
		return fixed(u32(e.pipeLocalInfo(x, fo)...))
	case 28: // FileCompressionInformation
		b := le.AppendUint64(nil, uint64(st.Size()))
		return fixed(append(b, make([]byte, 8)...))
	case 34: // FileNetworkOpenInformation
		return fixed(e.networkOpenInfo(st, base))
	case 35: // FileAttributeTagInformation
		tag := uint32(0)
		if fo != nil {
			tag = reparseTag(st, fo.host)
		}
		return fixed(u32(fileAttrs(st, base), tag))
	case 41: // FileIoCompletionNotificationInformation
		skip := false
		if x != nil {
			x.k().mu.Lock()
			skip = x.skipPort
			x.k().mu.Unlock()
		} else {
			_, _, skip = fo.completionPort()
		}
		return fixed(u32(uint32(b2u(skip))))
	case 51: // FileIsRemoteDeviceInformation
		return fixed([]byte{0})
	case 59: // FileIdInformation
		b := le.AppendUint64(nil, dev)
		b = le.AppendUint64(b, ino)
		return fixed(append(b, make([]byte, 8)...))
	case 68: // FileStatInformation
		return fixed(e.statInfo(h, fo, st, base))
	}
	return fileInfo{}, statusInvalidInfo
}

func (e *Emu) networkOpenInfo(st os.FileInfo, name string) []byte {
	b := e.basicInfo(st, name)[:32]
	s := standardInfo(nil, st)
	b = append(b, s[:16]...)
	b = le.AppendUint32(b, fileAttrs(st, name))
	return le.AppendUint32(b, 0)
}

// statInfo is FILE_STAT_INFORMATION.
func (e *Emu) statInfo(h uint64, fo *fileObj, st os.FileInfo, name string) []byte {
	ino, _, nl := fileID(st)
	b := le.AppendUint64(nil, ino)
	b = append(b, e.basicInfo(st, name)[:32]...)
	b = append(b, standardInfo(fo, st)[:16]...)
	b = le.AppendUint32(b, fileAttrs(st, name))
	tag := uint32(0)
	if fo != nil {
		tag = reparseTag(st, fo.host)
	}
	b = le.AppendUint32(b, tag)
	b = le.AppendUint32(b, nl)
	return le.AppendUint32(b, e.handleAccess(h))
}

// pipeLocalInfo is FILE_PIPE_LOCAL_INFORMATION.
func (e *Emu) pipeLocalInfo(x *npEnd, fo *fileObj) []uint32 {
	const defQuota = 65536
	if x == nil { // anonymous: the write end is the server's, data flows one way
		n, closedW, size := 0, false, defQuota
		if fo.pipe != nil {
			n, closedW = fo.pipe.state()
			size = fo.pipe.size
		}
		state, end, avail := uint32(3), uint32(0), uint32(n)
		if closedW {
			state = 4
		}
		if fo.pipeW {
			end, avail = 1, 0
		}
		return []uint32{0, 1, 1, 1, uint32(size), avail, uint32(size), uint32(max(0, size-n)), state, end}
	}
	k := x.k()
	k.mu.Lock()
	defer k.mu.Unlock()
	p := x.inst.p
	quota := func(n uint32) uint32 {
		if n == 0 {
			return defQuota
		}
		return n
	}
	inQ, outQ := quota(p.inSize), quota(p.outSize)
	if !x.server {
		inQ, outQ = outQ, inQ
	}
	state := uint32(3) // FILE_PIPE_CONNECTED_STATE
	switch {
	case x.server && x.inst.state == npListening:
		state = 2
	case x.server && x.inst.state == npDisconnected, x.detached:
		state = 1
	case x.peerClosed():
		state = 4
	}
	maxInst := uint32(p.maxInst)
	if maxInst == pipeUnlimited {
		maxInst = 0xFFFFFFFF
	}
	used := uint32(x.outQ().avail())
	return []uint32{uint32(b2u(p.msgType)), p.access - 1, maxInst, uint32(len(p.insts)), inQ, uint32(x.inQ().avail()),
		outQ, outQ - min(outQ, used), state, uint32(b2u(x.server))}
}

// setFile implements NtSetInformationFile for the NT class.
func (e *Emu) setFile(h uint64, class uint32, a uint64, n uint32) uint64 {
	x, fo := e.npEndOf(h), e.fileObj(h)
	if x == nil && fo == nil {
		return statusInvalidHandle
	}
	m := e.Mem
	need := map[uint32]uint32{4: 40, 10: 20, 11: 20, 13: 1, 14: 8, 16: 4, 19: 8, 20: 8, 23: 8, 30: 16, 41: 4, 61: 16, 64: 4, 65: 20, 72: 20}[class]
	if need == 0 {
		return statusInvalidInfo
	}
	if n < need {
		return statusInfoLength
	}
	switch class {
	case 23: // FilePipeInformation
		if x == nil {
			return statusInvalidParam
		}
		rm, cm := m.R32(a), m.R32(a+4)
		if rm > 1 || cm > 1 || rm == 1 && !x.inst.p.msgType {
			return statusInvalidParam
		}
		x.k().mu.Lock()
		x.readMsg, x.nowait = rm == 1, cm == 1
		x.k().mu.Unlock()
		return 0
	case 30, 61: // FileCompletionInformation, FileReplaceCompletionInformation
		port, key := m.R64(a), m.R64(a+8)
		var po *iocpObj
		if port != 0 {
			var ok bool
			if po, ok = e.handles.get(port).(*iocpObj); !ok {
				return statusInvalidHandle
			}
		}
		obj := e.handles.get(h)
		if class == 61 {
			e.unbindPort(obj)
			if po == nil {
				return 0
			}
		}
		if po == nil || e.bindPort(obj, po, key) != 0 {
			return statusInvalidParam
		}
		return 0
	case 41: // FileIoCompletionNotificationInformation
		skip := m.R32(a)&fileSkipPortOnSuccess != 0
		if x != nil {
			x.k().mu.Lock()
			x.skipPort = skip
			x.k().mu.Unlock()
		} else {
			fileRefMu.Lock()
			fo.skipPort = skip
			fileRefMu.Unlock()
		}
		return 0
	case 16: // FileModeInformation: only the write-through and sequential hints can change
		return 0
	}
	if fo == nil || fo.kind != fileDisk || fo.host == "" {
		return statusInvalidParam
	}
	switch class {
	case 4:
		return winToNTOK(e.setBasicInfo(fo, a))
	case 10, 65: // FileRenameInformation(Ex)
		flags := m.R32(a)
		if class == 10 {
			flags = uint32(m.R8(a))
		}
		return winToNTOK(e.renameByHandle(fo, e.renameTarget(fo, a), flags&1 != 0))
	case 11, 72: // FileLinkInformation(Ex)
		dst := e.renameTarget(fo, a)
		hd := e.fs.toHost(dst)
		if m.R8(a)&1 != 0 {
			if _, err := os.Lstat(hd); err == nil {
				hostFdc.forget(hd)
				if err := os.Remove(hd); err != nil {
					return winToNT(winErr(err))
				}
			}
		}
		if err := os.Link(fo.host, hd); err != nil {
			return winToNT(winErrPath(err, hd))
		}
		return 0
	case 13, 64: // FileDispositionInformation(Ex)
		flags := m.R32(a)
		if class == 13 {
			flags = uint32(m.R8(a) & 1)
		}
		return winToNTOK(e.setDisposition(fo, flags))
	case 14:
		if fo.f == nil || fo.isDir {
			return statusInvalidParam
		}
		if _, err := fo.f.Seek(int64(m.R64(a)), 0); err != nil {
			return statusInvalidParam
		}
		return 0
	case 19, 20:
		return winToNTOK(e.setFileSize(fo, int64(m.R64(a)), class == 19))
	}
	return statusInvalidInfo
}

// winToNTOK is winToNT with success for 0.
func winToNTOK(code uint32) uint64 {
	if code == 0 {
		return 0
	}
	if code == 145 {
		return statusDirNotEmpty
	}
	return winToNT(code)
}

// unbindPort ends obj's association with a completion port.
func (e *Emu) unbindPort(obj any) {
	switch o := obj.(type) {
	case *npEnd:
		o.k().mu.Lock()
		o.port, o.key = nil, 0
		o.k().mu.Unlock()
	case *fileObj:
		fileRefMu.Lock()
		o.port, o.portKey = nil, 0
		fileRefMu.Unlock()
	default:
		e.unbindSockPort(obj)
	}
}

// setBasicInfo sets times and attributes (FILE_BASIC_INFO).
func (e *Emu) setBasicInfo(fo *fileObj, a uint64) uint32 {
	m := e.Mem
	st, err := os.Stat(fo.host)
	if err != nil {
		return winErr(err)
	}
	_, oldA, oldW := fileTimes(st)
	set := func(v uint64, old uint64) time.Time {
		if v == 0 || int64(v) < 0 { // unchanged; -1, -2: no automatic updates
			v = old
		}
		return filetimeToUnix(v)
	}
	at, mt := set(m.R64(a+8), oldA), set(m.R64(a+16), oldW)
	if m.R64(a+8) != 0 || m.R64(a+16) != 0 {
		if err := os.Chtimes(fo.host, at, mt); err != nil {
			return winErr(err)
		}
	}
	if attr := m.R32(a + 32); attr != 0 {
		if err := e.setAttrs(fo.host, attr); err != nil {
			return winErr(err)
		}
	}
	return 0
}

// renameTarget is the target of a rename or link by handle: an absolute
// path, one relative to the directory handle given, or a bare name, which
// stays in the file's directory for the NT call.
func (e *Emu) renameTarget(fo *fileObj, a uint64) string {
	name := e.Mem.WStrN(a+20, int(e.Mem.R32(a+16)/2))
	if root := e.Mem.R64(a + 8); root != 0 {
		if d := e.fileObj(root); d != nil {
			return strings.TrimRight(d.win, `\`) + `\` + name
		}
	}
	if !strings.ContainsAny(name, `\/:`) {
		return fo.win[:strings.LastIndexByte(fo.win, '\\')+1] + name
	}
	return name
}

func (e *Emu) renameByHandle(fo *fileObj, name string, replace bool) uint32 {
	dst := e.fs.toHost(name)
	if st, err := os.Lstat(dst); err == nil && !sameFile(fo.host, dst) {
		switch {
		case !replace:
			return errAlreadyExists
		case st.IsDir(), e.k.files.check(dst, accessDelete, fileShareAll):
			return errAccessDenied
		}
	}
	hostFdc.forget(dst)
	if err := os.Rename(fo.host, dst); err != nil {
		return winErrPath(err, dst)
	}
	if fo.fdc != nil { // parked descriptors are found by path
		fo.fdcHost = dst
	}
	fo.host, fo.win = dst, e.fs.full(name)
	return 0
}

// setDisposition marks a file for deletion when its handle is closed.
// flags: FILE_DISPOSITION_DELETE 1, POSIX_SEMANTICS 2, IGNORE_READONLY 0x10.
func (e *Emu) setDisposition(fo *fileObj, flags uint32) uint32 {
	if !newShareAccess(fo.access, 0).del {
		return errAccessDenied
	}
	if flags&1 == 0 {
		fo.delClose = false
		return 0
	}
	st, err := e.statObj(fo)
	if err != nil {
		return winErr(err)
	}
	if st.IsDir() && !fo.link {
		ents, err := os.ReadDir(fo.host)
		if err == nil && len(ents) > 0 {
			return errDirNotEmpty
		}
	}
	if flags&0x10 == 0 && fileAttrs(st, "")&attrReadonly != 0 && !st.IsDir() {
		return errAccessDenied
	}
	fo.delClose = true
	return 0
}

// setFileSize sets the end of file, or (alloc) the allocation, which only
// shortens the file when it is smaller.
func (e *Emu) setFileSize(fo *fileObj, n int64, alloc bool) uint32 {
	if fo.f == nil || fo.isDir || n < 0 {
		return errInvalidParameter
	}
	if alloc {
		if st, err := fo.f.Stat(); err != nil || st.Size() <= n {
			return 0
		}
	}
	if err := fo.f.Truncate(n); err != nil {
		if errors.Is(err, syscall.EINVAL) && !newShareAccess(fo.access, 0).write {
			return errAccessDenied
		}
		return winErr(err)
	}
	return 0
}

// ---------------------------------------------------------------------------
// volumes

// volumeInfo returns the information of FS_INFORMATION_CLASS class.
func (e *Emu) volumeInfo(h uint64, class uint32) (fileInfo, uint64) {
	fo, x := e.fileObj(h), e.npEndOf(h)
	if fo == nil && x == nil {
		return fileInfo{}, statusInvalidHandle
	}
	fixed := func(b []byte) (fileInfo, uint64) { return fileInfo{b, len(b)}, 0 }
	u32 := func(b []byte, vs ...uint32) []byte {
		for _, v := range vs {
			b = le.AppendUint32(b, v)
		}
		return b
	}
	if class == 4 { // FileFsDeviceInformation
		dev, chars := uint32(7), uint32(0x20) // FILE_DEVICE_DISK, FILE_DEVICE_IS_MOUNTED
		switch {
		case x != nil || fo.pipe != nil || fo.kind == filePipe:
			dev, chars = 0x11, 0
		case fo.nul:
			dev, chars = 0x15, 0
		case fo.kind == fileChar:
			dev, chars = 0x50, 0
		}
		return fixed(u32(nil, dev, chars))
	}
	if fo == nil || fo.kind != fileDisk || fo.host == "" {
		return fileInfo{}, statusInvalidDevReq
	}
	free, total := diskFree(filepath.Dir(fo.host))
	switch class {
	case 1: // FileFsVolumeInformation
		serial := uint32(0)
		if st, err := e.statObj(fo); err == nil {
			_, dev, _ := fileID(st)
			serial = uint32(dev)
		}
		b := le.AppendUint64(nil, 0)
		label := utf16.Encode([]rune("WINEMU"))
		b = u32(b, serial, uint32(2*len(label)))
		b = append(b, 1, 0)
		for _, c := range label {
			b = le.AppendUint16(b, c)
		}
		return fileInfo{b, 24}, 0
	case 3: // FileFsSizeInformation
		b := le.AppendUint64(nil, total/4096)
		b = le.AppendUint64(b, free/4096)
		return fixed(u32(b, 8, 512))
	case 5: // FileFsAttributeInformation
		name := utf16.Encode([]rune("NTFS"))
		// case preserved, Unicode, persistent ACLs, sparse files, reparse points, hard links
		b := u32(nil, 0x2|0x4|0x8|0x40|0x80|0x400000, 255, uint32(2*len(name)))
		for _, c := range name {
			b = le.AppendUint16(b, c)
		}
		return fileInfo{b, 16}, 0
	case 7: // FileFsFullSizeInformation
		b := le.AppendUint64(nil, total/4096)
		b = le.AppendUint64(b, free/4096)
		b = le.AppendUint64(b, free/4096)
		return fixed(u32(b, 8, 512))
	case 11: // FileFsSectorSizeInformation
		return fixed(u32(nil, 512, 4096, 4096, 4096, 3, 0, 0))
	}
	return fileInfo{}, statusInvalidInfo
}

// ---------------------------------------------------------------------------
// objects

// objectTypeName is the kernel type name of an object.
func objectTypeName(o any) string {
	switch o.(type) {
	case *fileObj, *npEnd, *sockObj:
		return "File"
	case *eventObj:
		return "Event"
	case *mutexObj:
		return "Mutant"
	case *semObj:
		return "Semaphore"
	case *timerObj:
		return "Timer"
	case *processObj:
		return "Process"
	case *threadObj:
		return "Thread"
	case *mappingObj:
		return "Section"
	case *iocpObj:
		return "IoCompletion"
	case *tokenObj:
		return "Token"
	case *jobObj:
		return "Job"
	case *regKeyObj:
		return "Key"
	}
	return ""
}

// objectPath is the name of an object in the NT namespace ("": unnamed).
func (e *Emu) objectPath(h uint64, o any) string {
	named := func(n string) string {
		if n == "" {
			return ""
		}
		if g, ok := strings.CutPrefix(n, `Global\`); ok {
			return `\BaseNamedObjects\` + g
		}
		return `\Sessions\1\BaseNamedObjects\` + objName(n)
	}
	switch o := o.(type) {
	case *npEnd:
		n, _ := e.fileName(h)
		return `\Device\NamedPipe` + n
	case *fileObj:
		switch {
		case o.pipe != nil:
			return `\Device\NamedPipe` + anonPipeName(o.pipe)
		case o.nul:
			return `\Device\Null`
		case o.console != 0 || o.host == "":
			return ""
		}
		return e.nativePath(o.win)
	case *eventObj:
		return named(o.name)
	case *mutexObj:
		return named(o.name)
	case *semObj:
		return named(o.name)
	case *mappingObj:
		return named(o.name)
	}
	return ""
}

// queryObject implements NtQueryObject.
func (e *Emu) queryObject(h uint64, class uint32, buf uint64, n uint32, ret uint64) uint64 {
	var o any
	switch h {
	case pseudoProcess:
		o = &processObj{self: true}
	case pseudoThread:
		o = &threadObj{t: e.Cur}
	default:
		o = e.handles.get(h)
	}
	if o == nil {
		return statusInvalidHandle
	}
	setLen := func(v int) {
		if ret != 0 {
			e.Mem.W32(ret, uint32(v))
		}
	}
	// ustr writes a UNICODE_STRING header at buf and the string behind hdr
	ustr := func(s string, hdr int) uint64 {
		u := utf16.Encode([]rune(s))
		need := hdr + 2*len(u)
		if s != "" {
			need += 2
		}
		setLen(need)
		if int(n) < need {
			return statusInfoLength
		}
		e.Mem.Fill(buf, 0, uint64(hdr))
		if s != "" {
			e.Mem.W16(buf, uint16(2*len(u)))
			e.Mem.W16(buf+2, uint16(2*len(u)+2))
			e.Mem.W64(buf+8, buf+uint64(hdr))
			e.Mem.WriteUnits(buf+uint64(hdr), append(u, 0))
		}
		return 0
	}
	switch class {
	case 0: // ObjectBasicInformation
		setLen(56)
		if n < 56 {
			return statusInfoLength
		}
		e.Mem.Fill(buf, 0, 56)
		if e.handles.inheritable(h) {
			e.Mem.W32(buf, 2) // OBJ_INHERIT
		}
		e.Mem.W32(buf+4, e.handleAccess(h))
		e.Mem.W32(buf+8, 1)
		e.Mem.W32(buf+12, 1)
		return 0
	case 1: // ObjectNameInformation
		return ustr(e.objectPath(h, o), 16)
	case 2: // ObjectTypeInformation
		return ustr(objectTypeName(o), 104)
	}
	return statusInvalidInfo
}

// ---------------------------------------------------------------------------
// named pipes by native calls

// ntOpenPipe handles the native opens of the pipe file system: its root
// directory, and the client end of a pipe opened relative to its server
// handle (how anonymous pipe pairs are made).
func (e *Emu) ntOpenPipe(hp uint64, access uint32, oa, iosb uint64, share, opts uint32) (uint64, bool) {
	name := e.ntName(e.Mem.R64(oa + 16))
	opened := func(h uint64) (uint64, bool) {
		e.handles.setInherit(h, e.Mem.R32(oa+24)&2 != 0)
		e.Mem.W64(hp, h)
		if iosb != 0 {
			e.Mem.W64(iosb, 0)
			e.Mem.W64(iosb+8, 1)
		}
		return 0, true
	}
	low := strings.ToLower(name)
	if low == `\device\namedpipe\` || low == `\device\namedpipe` || low == `\??\pipe\` {
		return opened(e.handles.add(&fileObj{kind: filePipe, ntRoot: `\\.\pipe\`, access: access, win: `\`}))
	}
	x := e.npEndOf(e.Mem.R64(oa + 8))
	if x == nil || name != "" {
		return 0, false
	}
	k := x.k()
	flags := uint32(0)
	if opts&0x30 == 0 {
		flags = fileFlagOverlapped
	}
	k.mu.Lock()
	in := x.inst
	var c *npEnd
	if x.server && in.state == npListening {
		c = &npEnd{inst: in, overlapped: flags != 0, access: access}
		in.state, in.cli = npConnected, c
	}
	k.mu.Unlock()
	if c == nil {
		return 0xC00000AE, true // STATUS_PIPE_BUSY
	}
	k.notify()
	return opened(e.handles.add(c))
}

// ntCreateNamedPipe implements NtCreateNamedPipeFile.
func (e *Emu) ntCreateNamedPipe() uint64 {
	// (h, access, oa, iosb, share, disposition, options, type, readmode,
	// completion, maxinst, inq, outq, timeout)
	hp, oa, iosb := e.Arg(0), e.Arg(2), e.Arg(3)
	share, disp, opts := e.Arg32(4), e.Arg32(5), e.Arg32(6)
	name := e.ntPath(oa)
	if e.Mem.R64(oa+8) != 0 && e.ntName(e.Mem.R64(oa+16)) == "" { // unnamed, below the pipe root
		e.k.mu.Lock()
		e.k.nextPipe++
		name = `\\.\pipe\winemu.unnamed.` + itoa(int64(e.k.nextPipe))
		e.k.mu.Unlock()
	}
	key, ok := npKey(name)
	if !ok {
		return statusNameInvalid
	}
	openMode := share & 3 // FILE_SHARE_READ: clients may read (outbound), WRITE: inbound
	switch share & 3 {
	case 1:
		openMode = pipeAccessOutbound
	case 2:
		openMode = pipeAccessInbound
	}
	if opts&0x30 == 0 {
		openMode |= fileFlagOverlapped
	}
	mode := uint32(0)
	if e.Arg32(7) != 0 {
		mode |= pipeTypeMessage
	}
	if e.Arg32(8) != 0 {
		mode |= pipeReadmodeMessage
	}
	if e.Arg32(9) != 0 {
		mode |= pipeNowait
	}
	maxInst := min(e.Arg32(10), pipeUnlimited)
	timeout := uint32(0)
	if p := e.Arg(13); p != 0 {
		if v := int64(e.Mem.R64(p)); v < 0 {
			timeout = uint32(-v / 10000)
		}
	}
	e.k.mu.Lock()
	_, exists := e.k.names[key].(*npPipe)
	e.k.mu.Unlock()
	switch {
	case disp == 1 && !exists: // FILE_OPEN
		return statusNameNotFound
	case disp == 2 && exists: // FILE_CREATE
		return statusAccessDenied
	}
	saved := e.LastError()
	h := e.createNamedPipe(name, openMode, mode, maxInst, e.Arg32(12), e.Arg32(11), timeout, 0)
	code := e.LastError()
	e.SetLastError(saved)
	if h == invalidHandle {
		return winToNT(code)
	}
	e.handles.setInherit(h, e.Mem.R32(oa+24)&2 != 0)
	e.Mem.W64(hp, h)
	if iosb != 0 {
		e.Mem.W64(iosb, 0)
		e.Mem.W64(iosb+8, 2)
	}
	return 0
}

// ---------------------------------------------------------------------------

// putInfo copies a query result into the caller's buffer.
func (e *Emu) putInfo(in fileInfo, buf uint64, n uint32) (st uint64, written int) {
	if int(n) < in.min {
		return statusInfoLength, 0
	}
	k := min(len(in.b), int(n))
	e.Mem.Write(buf, in.b[:k])
	if k < len(in.b) {
		return statusBufferOverflow, k
	}
	return 0, k
}

func init() {
	n := dNt
	query := func(f func(e *Emu, h uint64, class uint32) (fileInfo, uint64)) Fn {
		return func(e *Emu) uint64 {
			in, st := f(e, e.Arg(0), e.Arg32(4))
			if st != 0 {
				return st
			}
			st, k := e.putInfo(in, e.Arg(2), e.Arg32(3))
			if st == statusInfoLength {
				return st
			}
			e.Mem.W64(e.Arg(1), st)
			e.Mem.W64(e.Arg(1)+8, uint64(k))
			return st
		}
	}
	reg(n, "NtQueryInformationFile", query((*Emu).queryFile))
	reg(n, "NtQueryVolumeInformationFile", query((*Emu).volumeInfo))
	reg(n, "NtSetInformationFile", func(e *Emu) uint64 {
		st := e.setFile(e.Arg(0), e.Arg32(4), e.Arg(2), e.Arg32(3))
		if st == 0 {
			e.Mem.W64(e.Arg(1), 0)
			e.Mem.W64(e.Arg(1)+8, 0)
		}
		return st
	})
	attrs := func(e *Emu, full bool) uint64 {
		path := e.ntPath(e.Arg(0))
		h := e.fs.toHost(path)
		st, err := lstatWin(h)
		if err != nil {
			return winToNT(winErrPath(err, h))
		}
		b := e.networkOpenInfo(st, filepath.Base(h))
		if !full {
			b = e.basicInfo(st, filepath.Base(h))
		}
		e.Mem.Write(e.Arg(1), b)
		return 0
	}
	reg(n, "NtQueryAttributesFile", func(e *Emu) uint64 { return attrs(e, false) })
	reg(n, "NtQueryFullAttributesFile", func(e *Emu) uint64 { return attrs(e, true) })
	reg(n, "NtQueryObject", func(e *Emu) uint64 {
		return e.queryObject(e.Arg(0), e.Arg32(1), e.Arg(2), e.Arg32(3), e.Arg(4))
	})
	reg(n, "NtCreateNamedPipeFile", func(e *Emu) uint64 { return e.ntCreateNamedPipe() })
	// NtFsControlFile and NtDeviceIoControlFile
	// (h, event, apc, apcctx, iosb, code, in, inlen, out, outlen)
	control := func(e *Emu) uint64 {
		out, outN := e.Arg(8), e.Arg32(9)
		if out == 0 {
			outN = 0
		}
		b, c := e.fsControl(e.Arg(0), e.Arg32(5), e.ioctlInput(e.Arg(6), e.Arg32(7)), int(outN))
		if len(b) > 0 {
			e.Mem.Write(out, b)
		}
		st := winToNTOK(c)
		if c != 0 && c != errMoreData {
			return st
		}
		nt := &ntIO{iosb: e.Arg(4), event: e.Arg(1), apc: e.Arg(2), ctx: e.Arg(3)}
		var port *iocpObj
		var key uint64
		if fo := e.fileObj(e.Arg(0)); fo != nil && fo.overlapped {
			var skip bool
			if port, key, skip = fo.completionPort(); skip {
				port = nil
			}
		}
		e.ntCompleted(nt, e.Cur, uint32(st), len(b), port, key)
		return st
	}
	reg(n, "NtFsControlFile", control)
	reg(n, "NtDeviceIoControlFile", control)
	cancel := func(e *Emu, t *Thread, iosb, out uint64) uint64 {
		k, ok := e.cancelIo(e.Arg(0), t, iosb)
		switch {
		case !ok:
			return statusInvalidHandle
		case k == 0:
			return 0xC0000225 // STATUS_NOT_FOUND
		}
		e.Mem.W64(out, 0)
		e.Mem.W64(out+8, 0)
		return 0
	}
	reg(n, "NtCancelIoFile", func(e *Emu) uint64 { return cancel(e, e.Cur, 0, e.Arg(1)) })
	reg(n, "NtCancelIoFileEx", func(e *Emu) uint64 { return cancel(e, nil, e.Arg(1), e.Arg(2)) })
	reg(n, "NtFlushBuffersFile", func(e *Emu) uint64 {
		if fo := e.fileObj(e.Arg(0)); fo != nil {
			if fo.f != nil && fo.console == 0 {
				fo.f.Sync()
			}
		} else if e.npEndOf(e.Arg(0)) == nil {
			return statusInvalidHandle
		}
		e.Mem.W64(e.Arg(1), 0)
		e.Mem.W64(e.Arg(1)+8, 0)
		return 0
	})
	// NtLockFile(h, event, apc, apcctx, iosb, off, len, key, immediate, exclusive)
	reg(n, "NtLockFile", func(e *Emu) uint64 {
		fo := e.fileObj(e.Arg(0))
		if fo == nil || fo.fcb == nil {
			e.endWaitIf()
			return statusInvalidHandle
		}
		off := e.Mem.R64(e.Arg(5))
		end, ok := lockRange(off, e.Mem.R64(e.Arg(6)))
		if !ok {
			return 0xC00001A1 // STATUS_INVALID_LOCK_RANGE
		}
		excl := e.Arg32(9)&0xFF != 0
		if e.ioCancelled() {
			return statusCancelled
		}
		if !fo.tryLock(e.proc, off, end, excl, true) {
			if e.Arg32(8)&0xFF != 0 {
				return statusLockNotGranted
			}
			// also for overlapped handles: the call waits
			e.blockIO(fo, e.Arg(4), func() bool { return fo.tryLock(e.proc, off, end, excl, false) }, false)
			return 0
		}
		e.endWaitIf()
		e.Mem.W64(e.Arg(4), 0)
		e.Mem.W64(e.Arg(4)+8, 0)
		e.ntEvent(e.Arg(1))
		return 0
	})
	// NtUnlockFile(h, iosb, off, len, key)
	reg(n, "NtUnlockFile", func(e *Emu) uint64 {
		if code := e.unlockFile(e.Arg(0), e.Mem.R64(e.Arg(2)), e.Mem.R64(e.Arg(3))); code != 0 {
			return winToNT(code)
		}
		e.Mem.W64(e.Arg(1), 0)
		e.Mem.W64(e.Arg(1)+8, 0)
		return 0
	})

	// ---- kernel32 ----
	k := dK32
	// FILE_INFO_BY_HANDLE_CLASS -> NT class
	ntClass := map[uint32]uint32{0: 4, 1: 5, 2: 9, 7: 22, 8: 28, 9: 35, 17: 17, 18: 59}
	dirClass := map[uint32]uint32{10: 37, 11: 37, 14: 2, 15: 2, 19: 60, 20: 60}
	reg(k, "GetFileInformationByHandleEx", func(e *Emu) uint64 {
		h, class, a, n := e.Arg(0), e.Arg32(1), e.Arg(2), e.Arg32(3)
		fo := e.fileObj(h)
		if fo == nil && e.npEndOf(h) == nil {
			return e.fail(errInvalidHandle)
		}
		if nt, ok := ntClass[class]; ok {
			in, st := e.queryFile(h, nt)
			if st != 0 {
				return e.fail(ntToWin(uint32(st)))
			}
			if class == 7 && len(in.b) == 0 {
				return e.fail(errHandleEOF)
			}
			switch st, _ := e.putInfo(in, a, n); st {
			case statusInfoLength:
				return e.fail(errBadLength)
			case statusBufferOverflow:
				return e.fail(errMoreData)
			}
			return 1
		}
		if nt, ok := dirClass[class]; ok {
			if fo == nil || !fo.isDir || fo.link {
				return e.fail(errInvalidParameter)
			}
			if class == 11 || class == 15 || class == 20 {
				fo.dirPos, fo.dirEnts = 0, nil
			}
			if _, ok := e.fillDirInfo(fo, a, n, nt, false); !ok {
				if fo.dirPos >= len(e.dirListing(fo)) {
					return e.fail(errNoMoreFiles)
				}
				return e.fail(errMoreData)
			}
			return 1
		}
		switch class {
		case 12: // FileIoPriorityHintInfo
			if n < 4 {
				return e.fail(errBadLength)
			}
			e.Mem.W32(a, 2) // IoPriorityHintNormal
			return 1
		case 16: // FileStorageInfo
			if n < 28 {
				return e.fail(errBadLength)
			}
			for i, v := range []uint32{512, 4096, 4096, 4096, 3, 0, 0} {
				e.Mem.W32(a+4*uint64(i), v)
			}
			return 1
		}
		return e.fail(errInvalidParameter)
	})
	// FILE_INFO_BY_HANDLE_CLASS -> NT class to set
	setClass := map[uint32]uint32{0: 4, 4: 13, 5: 19, 6: 20, 21: 64}
	reg(k, "SetFileInformationByHandle", func(e *Emu) uint64 {
		h, class, a, n := e.Arg(0), e.Arg32(1), e.Arg(2), e.Arg32(3)
		fo := e.fileObj(h)
		if fo == nil {
			return e.fail(errInvalidHandle)
		}
		if nt, ok := setClass[class]; ok {
			switch st := e.setFile(h, nt, a, n); st {
			case 0:
				return 1
			case statusInfoLength:
				return e.fail(errBadLength)
			default:
				return e.fail(ntToWin(uint32(st)))
			}
		}
		switch class {
		case 3, 22: // FileRenameInfo(Ex): the name is a Win32 path
			if n < 20 {
				return e.fail(errBadLength)
			}
			if fo.host == "" {
				return e.fail(errInvalidParameter)
			}
			replace := e.Mem.R8(a) != 0
			if class == 22 {
				replace = e.Mem.R32(a)&1 != 0
			}
			name := e.Mem.WStrN(a+20, int(e.Mem.R32(a+16)/2))
			if d := e.fileObj(e.Mem.R64(a + 8)); d != nil && d.win != "" {
				name = strings.TrimRight(d.win, `\`) + `\` + name
			}
			if code := e.renameByHandle(fo, name, replace); code != 0 {
				return e.fail(code)
			}
			return 1
		case 12: // FileIoPriorityHintInfo: there is one priority
			if n < 4 || e.Mem.R32(a) > 2 {
				return e.fail(errInvalidParameter)
			}
			return 1
		}
		return e.fail(errInvalidParameter)
	})
}
