package win

// DeviceIoControl: the file system controls command-line programs use.
// Everything else fails with ERROR_INVALID_FUNCTION, as on a file system
// that does not support the request.

import (
	"io"
	"os"
)

const (
	fsctlGetCompression       = 0x9003C
	fsctlSetCompression       = 0x9C040
	fsctlSetReparsePoint      = 0x900A4
	fsctlGetReparsePoint      = 0x900A8
	fsctlDeleteReparsePoint   = 0x900AC
	fsctlSetSparse            = 0x900C4
	fsctlSetZeroData          = 0x980C8
	fsctlQueryAllocatedRanges = 0x940CF
)

// fsControl runs control code on handle h with input in (out: size of the
// output buffer). It returns the output and a Win32 error (ERROR_MORE_DATA
// with a truncated output).
func (e *Emu) fsControl(h uint64, code uint32, in []byte, outSize int) ([]byte, uint32) {
	obj := e.handles.get(h)
	if obj == nil {
		return nil, errInvalidHandle
	}
	fo := e.fileObj(h)
	if fo == nil || fo.host == "" || fo.kind != fileDisk {
		return nil, errInvalidFunction
	}
	canWrite := newShareAccess(fo.access, 0).write
	switch code {
	case fsctlGetReparsePoint:
		b, c := e.reparseData(fo.host)
		switch {
		case c != 0:
			return nil, c
		case !fo.link: // opened through the link
			return nil, errNotAReparsePoint
		case outSize < 8+8:
			return nil, errInsufficientBuf
		case len(b) > outSize:
			return b[:outSize], errMoreData
		}
		return b, 0
	case fsctlSetReparsePoint:
		if !canWrite && fo.access&0x100 == 0 { // FILE_WRITE_ATTRIBUTES
			return nil, errAccessDenied
		}
		return nil, e.setReparse(fo, in)
	case fsctlDeleteReparsePoint:
		if !canWrite && fo.access&0x100 == 0 {
			return nil, errAccessDenied
		}
		c := e.deleteReparse(fo, in)
		if c == 0 {
			fo.link = false
		}
		return nil, c
	case fsctlGetCompression:
		if outSize < 2 {
			return nil, errInvalidParameter
		}
		return []byte{0, 0}, 0 // COMPRESSION_FORMAT_NONE
	case fsctlSetCompression:
		switch {
		case len(in) < 2:
			return nil, errInvalidParameter
		case le.Uint16(in) != 0:
			return nil, errInvalidFunction
		}
		return nil, 0
	}
	if fo.f == nil || fo.isDir {
		return nil, errInvalidFunction
	}
	switch code {
	case fsctlSetSparse: // host files are sparse where nothing was written
		if !canWrite {
			return nil, errAccessDenied
		}
		return nil, 0
	case fsctlSetZeroData:
		if len(in) < 16 {
			return nil, errInvalidParameter
		}
		if !canWrite {
			return nil, errAccessDenied
		}
		return nil, zeroRange(fo.f, int64(le.Uint64(in)), int64(le.Uint64(in[8:])))
	case fsctlQueryAllocatedRanges:
		if len(in) < 16 {
			return nil, errInvalidParameter
		}
		st, err := fo.f.Stat()
		if err != nil {
			return nil, winErr(err)
		}
		off, n := int64(le.Uint64(in)), int64(le.Uint64(in[8:]))
		if off < 0 || n < 0 {
			return nil, errInvalidParameter
		}
		// holes are not looked for: the queried part of the file is one range
		end := min(off+n, st.Size())
		if off >= end {
			return nil, 0
		}
		if outSize < 16 {
			return nil, errMoreData
		}
		b := make([]byte, 16)
		le.PutUint64(b, uint64(off))
		le.PutUint64(b[8:], uint64(end-off))
		return b, 0
	}
	return nil, errInvalidFunction
}

// zeroRange writes zeros to [off, end) as far as the file goes.
func zeroRange(f *os.File, off, end int64) uint32 {
	if off < 0 || end < off {
		return errInvalidParameter
	}
	st, err := f.Stat()
	if err != nil {
		return winErr(err)
	}
	pos, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return winErr(err)
	}
	zero := make([]byte, 1<<16)
	for end = min(end, st.Size()); off < end; {
		n := min(end-off, int64(len(zero)))
		if _, err := f.WriteAt(zero[:n], off); err != nil {
			return winErr(err)
		}
		off += n
	}
	if _, err := f.Seek(pos, io.SeekStart); err != nil {
		return winErr(err)
	}
	return 0
}

// ioctlInput reads a control's input buffer.
func (e *Emu) ioctlInput(buf uint64, n uint32) []byte {
	if buf == 0 || n == 0 {
		return nil
	}
	return e.Mem.ReadBytes(buf, int(n))
}

func init() {
	reg(dK32, "DeviceIoControl", func(e *Emu) uint64 {
		h, code := e.Arg(0), e.Arg32(1)
		in, out, outN, ret, ov := e.ioctlInput(e.Arg(2), e.Arg32(3)), e.Arg(4), e.Arg32(5), e.Arg(6), e.Arg(7)
		if out == 0 {
			outN = 0
		}
		if ret != 0 {
			e.Mem.W32(ret, 0)
		}
		b, c := e.fsControl(h, code, in, int(outN))
		if len(b) > 0 {
			e.Mem.Write(out, b)
		}
		if c != 0 && c != errMoreData {
			return e.fail(c)
		}
		fo := e.fileObj(h)
		return e.ioDone(fo, ioCall{count: ret, ov: ov}, c, len(b))
	})
}
