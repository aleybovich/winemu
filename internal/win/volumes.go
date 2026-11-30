package win

// The volumes of the virtual machine: C: (the prefix) and Z: (the host's
// root), with the device and volume names the Windows APIs use for them.

import "strings"

type volume struct {
	drive  string // "C:"
	device string // NT device name
	guid   string // volume GUID path
}

var volumes = []volume{
	{"C:", `\Device\HarddiskVolume1`, `\\?\Volume{6b1f4c30-0000-0000-0000-000000000001}\`},
	{"Z:", `\Device\HarddiskVolume2`, `\\?\Volume{6b1f4c30-0000-0000-0000-000000000002}\`},
}

func volumeOfDrive(d string) (volume, bool) {
	for _, v := range volumes {
		if strings.EqualFold(v.drive, d) {
			return v, true
		}
	}
	return volume{}, false
}

// nativePath converts a drive path to its NT device form.
func (e *Emu) nativePath(p string) string {
	if len(p) >= 2 {
		if v, ok := volumeOfDrive(p[:2]); ok {
			return v.device + p[2:]
		}
	}
	return p
}

// findVolObj is a FindFirstVolume handle.
type findVolObj struct{ next int }

func init() {
	k := dK32
	regAW(k, "QueryDosDevice", func(e *Emu, w bool) uint64 {
		var names []string
		if e.Arg(0) == 0 { // every device
			for _, v := range volumes {
				names = append(names, v.drive)
			}
			names = append(names, "NUL", "CON", "CONIN$", "CONOUT$", "PIPE")
		} else {
			name := e.strArg(0, w)
			v, ok := volumeOfDrive(name)
			switch {
			case ok:
				names = []string{v.device}
			case strings.EqualFold(name, "NUL"):
				names = []string{`\Device\Null`}
			case strings.EqualFold(name, "PIPE"):
				names = []string{`\Device\NamedPipe`}
			default:
				return e.fail(errFileNotFound)
			}
		}
		n := uint32(1)
		for _, s := range names {
			n += strLen(s, w) + 1
		}
		if n > e.Arg32(2) {
			return e.fail(errInsufficientBuf)
		}
		a := e.Arg(1)
		for _, s := range append(names, "") {
			e.writeStr(w, a, s)
			a += uint64(charSize(w, strLen(s, w)+1))
		}
		e.SetLastError(0)
		return uint64(n)
	})
	findNext := func(e *Emu, o *findVolObj, w bool, buf uint64, n uint32) uint32 {
		if o.next >= len(volumes) {
			return errNoMoreFiles
		}
		s := volumes[o.next].guid
		if strLen(s, w) >= n {
			return 206 // ERROR_FILENAME_EXCED_RANGE
		}
		e.writeStr(w, buf, s)
		o.next++
		return 0
	}
	regAW(k, "FindFirstVolume", func(e *Emu, w bool) uint64 {
		o := &findVolObj{}
		if code := findNext(e, o, w, e.Arg(0), e.Arg32(1)); code != 0 {
			return e.failH(code)
		}
		return e.handles.add(o)
	})
	regAW(k, "FindNextVolume", func(e *Emu, w bool) uint64 {
		o, ok := e.handles.get(e.Arg(0)).(*findVolObj)
		if !ok {
			return e.fail(errInvalidHandle)
		}
		if code := findNext(e, o, w, e.Arg(1), e.Arg32(2)); code != 0 {
			return e.fail(code)
		}
		return 1
	})
	reg(k, "FindVolumeClose", func(e *Emu) uint64 {
		if _, ok := e.handles.get(e.Arg(0)).(*findVolObj); !ok {
			return e.fail(errInvalidHandle)
		}
		e.handles.close(e.Arg(0))
		return 1
	})
	regAW(k, "GetVolumeNameForVolumeMountPoint", func(e *Emu, w bool) uint64 {
		p := strings.ReplaceAll(e.strArg(0, w), "/", `\`)
		if !strings.HasSuffix(p, `\`) {
			return e.fail(errInvalidName)
		}
		v, ok := volumeOfDrive(strings.TrimSuffix(p, `\`))
		if !ok {
			return e.fail(errFileNotFound)
		}
		if strLen(v.guid, w) >= e.Arg32(2) {
			return e.fail(206)
		}
		e.writeStr(w, e.Arg(1), v.guid)
		return 1
	})
	regAW(k, "GetVolumePathNamesForVolumeName", func(e *Emu, w bool) uint64 {
		name, buf, n, ret := e.strArg(0, w), e.Arg(1), e.Arg32(2), e.Arg(3)
		for _, v := range volumes {
			if !strings.EqualFold(v.guid, name) {
				continue
			}
			need := strLen(v.drive, w) + 3 // "C:\" NUL NUL
			if ret != 0 {
				e.Mem.W32(ret, need)
			}
			if n < need {
				return e.fail(errMoreData)
			}
			e.writeStr(w, buf, v.drive+`\`)
			e.writeStr(w, buf+uint64(charSize(w, need-1)), "")
			return 1
		}
		return e.fail(errFileNotFound)
	})
}
