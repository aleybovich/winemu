package win

// Reparse points: symbolic links and junctions are host symbolic links.
//
// A link's target is translated between Windows and host form when the
// guest creates or reads it. A relative target stays relative unless it
// would climb above the root of its drive, where Windows stops; it is then
// stored as the absolute path Windows would resolve it to. A junction is a
// link with an absolute target that ends in "/." - which changes nothing
// for the host - so that reading it back says IO_REPARSE_TAG_MOUNT_POINT.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
)

const (
	tagMountPoint = 0xA0000003
	tagSymlink    = 0xA000000C

	errNotAReparsePoint   = 4390
	errInvalidReparseData = 4392
	errReparseTagInvalid  = 4393
	errReparseTagMismatch = 4394
	symlinkFlagRelative   = 1
	maxReparseData        = 16384
	junctionSuffix        = "/."
)

// openLink is CreateFile with FILE_FLAG_OPEN_REPARSE_POINT on a symbolic
// link: the handle refers to the link itself.
func (e *Emu) openLink(name, host string, st os.FileInfo, access, disp, flags uint32, sa shareAccess) uint64 {
	switch disp {
	case 1:
		return e.failH(errFileExists)
	case 2, 5: // a link is not overwritten
		return e.failH(errAccessDenied)
	}
	dir := linkIsDir(host)
	if dir && flags&0x02000000 == 0 {
		return e.failH(errAccessDenied)
	}
	fc, ok := e.k.files.open(st, sa)
	if !ok {
		return e.failH(errSharing)
	}
	e.SetLastError(0)
	if disp == 4 {
		e.SetLastError(errAlreadyExists)
	}
	return e.handles.add(&fileObj{host: host, win: e.fs.full(name), kind: fileDisk, link: true, isDir: dir, access: access,
		overlapped: flags&fileFlagOverlapped != 0, fcb: fc, share: sa, delClose: flags&fileFlagDeleteOnClose != 0})
}

// linkIsDir reports whether the link at host leads to a directory (a link
// to nothing counts as a file link).
func linkIsDir(host string) bool {
	st, err := os.Stat(host)
	return err == nil && st.IsDir()
}

// linkInfo is an os.FileInfo of a symbolic link as Windows shows it: a
// directory link has both the directory and the reparse attribute.
type linkInfo struct {
	os.FileInfo
	dir bool
}

func (l linkInfo) IsDir() bool { return l.dir }
func (l linkInfo) Size() int64 { return 0 }

// lstatWin is os.Lstat with linkInfo for links.
func lstatWin(host string) (os.FileInfo, error) {
	st, err := os.Lstat(host)
	if err != nil {
		return nil, err
	}
	return asLink(st, host), nil
}

func asLink(st os.FileInfo, host string) os.FileInfo {
	if st.Mode()&os.ModeSymlink != 0 {
		return linkInfo{st, linkIsDir(host)}
	}
	return st
}

// reparseTag is the tag of the file st describes at host (0: none).
func reparseTag(st os.FileInfo, host string) uint32 {
	if st.Mode()&os.ModeSymlink == 0 {
		return 0
	}
	if t, err := os.Readlink(host); err == nil && isJunctionTarget(t) {
		return tagMountPoint
	}
	return tagSymlink
}

func isJunctionTarget(t string) bool {
	return filepath.IsAbs(t) && strings.HasSuffix(t, junctionSuffix)
}

// hostLinkTarget converts the target of a link at the Windows path link
// (host path host) to what the host link holds.
func (e *Emu) hostLinkTarget(link, host, target string) string {
	t := strings.ReplaceAll(target, "/", `\`)
	if isAbsWin(t) {
		return e.fs.toHost(t)
	}
	full := e.fs.full(link)
	dir := full[:strings.LastIndexByte(full, '\\')+1]
	if strings.HasPrefix(t, `\`) { // relative to the drive
		return e.fs.toHost(full[:2] + t)
	}
	abs := e.fs.toHost(dir + t)
	rel := filepath.FromSlash(strings.ReplaceAll(t, `\`, "/"))
	if filepath.Join(filepath.Dir(host), rel) == abs {
		return rel
	}
	// climbs above the drive's root, or differs in case from what exists
	if climbs(dir[2:] + t) {
		return abs
	}
	if r, err := filepath.Rel(filepath.Dir(host), abs); err == nil {
		return r
	}
	return abs
}

// climbs reports whether a rooted path leaves its root through "..".
func climbs(p string) bool {
	depth := 0
	for _, c := range strings.Split(p, `\`) {
		switch c {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return false
}

// createSymlink implements CreateSymbolicLink.
func (e *Emu) createSymlink(link, target string, flags uint32) uint32 {
	if flags&^3 != 0 || link == "" || target == "" {
		return errInvalidParameter
	}
	host := e.fs.toHost(link)
	if err := os.Symlink(e.hostLinkTarget(link, host, target), host); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return errAlreadyExists
		}
		return winErrPath(err, host)
	}
	return 0
}

// reparseData returns the REPARSE_DATA_BUFFER of the link at host.
func (e *Emu) reparseData(host string) ([]byte, uint32) {
	t, err := os.Readlink(host)
	if err != nil {
		if errors.Is(err, syscall.EINVAL) {
			return nil, errNotAReparsePoint
		}
		return nil, winErrPath(err, host)
	}
	if isJunctionTarget(t) {
		p := e.fs.toWin(strings.TrimSuffix(t, junctionSuffix))
		return reparseBuffer(tagMountPoint, `\??\`+p, p, 0), 0
	}
	if filepath.IsAbs(t) {
		p := e.fs.toWin(t)
		return reparseBuffer(tagSymlink, `\??\`+p, p, 0), 0
	}
	p := strings.ReplaceAll(t, "/", `\`)
	return reparseBuffer(tagSymlink, p, p, symlinkFlagRelative), 0
}

func reparseBuffer(tag uint32, subst, print string, flags uint32) []byte {
	su, pu := utf16.Encode([]rune(subst)), utf16.Encode([]rune(print))
	b := make([]byte, 16)
	if tag == tagSymlink {
		b = make([]byte, 20)
		le.PutUint32(b[16:], flags)
	}
	hdr := len(b)
	put := func(u []uint16) (off, n int) {
		off = len(b) - hdr
		for _, c := range u {
			b = append(b, byte(c), byte(c>>8))
		}
		n = 2 * len(u)
		if tag == tagMountPoint { // NUL terminated
			b = append(b, 0, 0)
		}
		return
	}
	so, sn := put(su)
	po, pn := put(pu)
	le.PutUint32(b, tag)
	le.PutUint16(b[4:], uint16(len(b)-8))
	le.PutUint16(b[8:], uint16(so))
	le.PutUint16(b[10:], uint16(sn))
	le.PutUint16(b[12:], uint16(po))
	le.PutUint16(b[14:], uint16(pn))
	return b
}

// setReparse implements FSCTL_SET_REPARSE_POINT on an empty directory (a
// junction or directory link) or empty file (a file link).
func (e *Emu) setReparse(fo *fileObj, b []byte) uint32 {
	if fo.host == "" || fo.kind != fileDisk {
		return errInvalidFunction
	}
	if len(b) < 8 || len(b) > maxReparseData || int(le.Uint16(b[4:])) != len(b)-8 {
		return errInvalidReparseData
	}
	tag := le.Uint32(b)
	if tag != tagMountPoint && tag != tagSymlink {
		return errReparseTagInvalid
	}
	path, flags := 16, uint32(0)
	if tag == tagSymlink {
		path = 20
	}
	if len(b) < path {
		return errInvalidReparseData
	}
	if tag == tagSymlink {
		flags = le.Uint32(b[16:])
	}
	off, n := path+int(le.Uint16(b[8:])), int(le.Uint16(b[10:]))
	if n == 0 || off+n > len(b) || n%2 != 0 {
		return errInvalidReparseData
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = le.Uint16(b[off+2*i:])
	}
	subst := string(utf16.Decode(u))
	st, err := os.Lstat(fo.host)
	if err != nil {
		return winErr(err)
	}
	isLink := st.Mode()&os.ModeSymlink != 0
	switch {
	case isLink:
		if reparseTag(st, fo.host) != tag {
			return errReparseTagMismatch
		}
	case st.IsDir():
		ents, err := os.ReadDir(fo.host)
		if err != nil {
			return winErr(err)
		}
		if len(ents) != 0 {
			return errDirNotEmpty
		}
	case tag == tagMountPoint:
		return 267 // ERROR_DIRECTORY
	case st.Size() != 0:
		return errInvalidParameter
	}
	var target string
	switch {
	case flags&symlinkFlagRelative != 0:
		target = e.hostLinkTarget(fo.win, fo.host, subst)
	default:
		target = e.fs.toHost(subst)
	}
	if tag == tagMountPoint {
		if !isAbsWin(subst) {
			return errInvalidReparseData
		}
		target = strings.TrimSuffix(target, "/") + junctionSuffix
	}
	// made next to the directory and renamed over it, so that a failure
	// leaves the directory as it was
	tmp, err := tempLink(target, fo.host)
	if err != nil {
		return winErr(err)
	}
	hostFdc.forget(fo.host)
	if err := os.Remove(fo.host); err == nil {
		err = os.Rename(tmp, fo.host)
	}
	if err != nil {
		os.Remove(tmp)
		return winErr(err)
	}
	fo.link = true
	return 0
}

// tempLink creates a link to target with an unused name next to host.
func tempLink(target, host string) (string, error) {
	for i := 0; ; i++ {
		p := host + ".winemu-link" + itoa(int64(os.Getpid())) + "-" + itoa(int64(i))
		err := os.Symlink(target, p)
		if err == nil || !errors.Is(err, syscall.EEXIST) || i > 1000 {
			return p, err
		}
	}
}

// deleteReparse implements FSCTL_DELETE_REPARSE_POINT: the link becomes the
// empty directory or file it was made from.
func (e *Emu) deleteReparse(fo *fileObj, b []byte) uint32 {
	if len(b) < 8 || le.Uint16(b[4:]) != 0 {
		return errInvalidReparseData
	}
	st, err := os.Lstat(fo.host)
	if err != nil {
		return winErr(err)
	}
	tag := reparseTag(st, fo.host)
	switch {
	case tag == 0:
		return errNotAReparsePoint
	case tag != le.Uint32(b):
		return errReparseTagMismatch
	}
	dir := linkIsDir(fo.host) || tag == tagMountPoint
	if err := os.Remove(fo.host); err != nil {
		return winErr(err)
	}
	if dir {
		err = os.Mkdir(fo.host, 0o755)
	} else {
		err = os.WriteFile(fo.host, nil, 0o644)
	}
	if err != nil {
		return winErr(err)
	}
	return 0
}

// finalPath is the path GetFinalPathNameByHandle reports: links resolved,
// except for a handle to a link itself.
func (e *Emu) finalPath(fo *fileObj) string {
	if fo.link {
		dir, err := filepath.EvalSymlinks(filepath.Dir(fo.host))
		if err != nil {
			return e.fs.toWin(fo.host)
		}
		return e.fs.toWinReal(filepath.Join(dir, filepath.Base(fo.host)))
	}
	p, err := filepath.EvalSymlinks(fo.host)
	if err != nil {
		return e.fs.toWin(fo.host)
	}
	return e.fs.toWinReal(p)
}

// toWinReal is toWin for a host path without links: the prefix may itself
// be reached through one.
func (fs *FS) toWinReal(h string) string {
	if real, err := filepath.EvalSymlinks(fs.driveC); err == nil && real != fs.driveC {
		if rel, err := filepath.Rel(real, h); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return fs.toWin(filepath.Join(fs.driveC, rel))
		}
	}
	return fs.toWin(h)
}
