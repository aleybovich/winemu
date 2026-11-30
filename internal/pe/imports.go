package pe

import (
	"errors"
	"fmt"
)

// Import is one imported function (or, with an empty Name and ByOrdinal
// false, the DLL of an import descriptor without functions).
type Import struct {
	DLL       string
	Name      string
	Ordinal   uint16
	ByOrdinal bool
	Delay     bool // from the delay-load directory
}

// Func is the function's name, or "#n" for an import by ordinal.
func (i Import) Func() string {
	if i.ByOrdinal {
		return fmt.Sprintf("#%d", i.Ordinal)
	}
	return i.Name
}

var errTruncated = errors.New("truncated or corrupt image")

// image gives access to the raw file data of f by RVA.
type image struct {
	f    *File
	data []byte
}

// at returns the file data at rva (to the end of its section).
func (im image) at(rva uint32) []byte {
	for _, s := range im.f.Sections {
		if rva < s.VirtualAddress || rva-s.VirtualAddress >= s.RawSize {
			continue
		}
		off, end := uint64(s.RawOffset)+uint64(rva-s.VirtualAddress), uint64(s.RawOffset)+uint64(s.RawSize)
		if end = min(end, uint64(len(im.data))); off < end {
			return im.data[off:end]
		}
	}
	if rva < im.f.SizeOfHeaders && uint64(rva) < uint64(len(im.data)) {
		return im.data[rva:]
	}
	return nil
}

func (im image) u32(rva uint32) (uint32, bool) {
	b := im.at(rva)
	if len(b) < 4 {
		return 0, false
	}
	return le.Uint32(b), true
}

func (im image) str(rva uint32) (string, bool) {
	b := im.at(rva)
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), true
		}
	}
	return "", false
}

// Imports lists the imports of the image with the file contents data,
// delay-loaded ones last.
func (f *File) Imports(data []byte) ([]Import, error) {
	im := image{f, data}
	var out []Import
	if d := f.Dirs[DirImport]; d.Size != 0 {
		for p := d.VA; ; p += 20 {
			b := im.at(p)
			if len(b) < 20 {
				return nil, errTruncated
			}
			ilt, name, iat := le.Uint32(b), le.Uint32(b[12:]), le.Uint32(b[16:])
			if name == 0 && iat == 0 {
				break
			}
			if ilt == 0 {
				ilt = iat
			}
			var err error
			if out, err = im.thunks(out, name, ilt, false); err != nil {
				return nil, err
			}
		}
	}
	if d := f.Dirs[DirDelayImport]; d.Size != 0 {
		for p := d.VA; ; p += 32 {
			b := im.at(p)
			if len(b) < 32 {
				return nil, errTruncated
			}
			attrs, name, names := le.Uint32(b), le.Uint32(b[4:]), le.Uint32(b[16:])
			if name == 0 {
				break
			}
			if attrs&1 == 0 {
				return nil, errors.New("delay-load directory without RVAs is not supported")
			}
			var err error
			if out, err = im.thunks(out, name, names, true); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// thunks appends the functions of one import descriptor.
func (im image) thunks(out []Import, nameRVA, thunks uint32, delay bool) ([]Import, error) {
	dll, ok := im.str(nameRVA)
	if !ok {
		return nil, errTruncated
	}
	n := len(out)
	for p := thunks; ; p += 8 {
		b := im.at(p)
		if len(b) < 8 {
			return nil, errTruncated
		}
		v := le.Uint64(b)
		if v == 0 {
			break
		}
		i := Import{DLL: dll, Delay: delay}
		if v>>63 != 0 {
			i.Ordinal, i.ByOrdinal = uint16(v), true
		} else if i.Name, ok = im.str(uint32(v&0x7FFFFFFF) + 2); !ok {
			return nil, errTruncated
		}
		out = append(out, i)
	}
	if len(out) == n {
		out = append(out, Import{DLL: dll, Delay: delay})
	}
	return out, nil
}

// Exports returns the export names and ordinals of the image with the file
// contents data (forwarded exports included).
func (f *File) Exports(data []byte) (names map[string]bool, ords map[uint32]bool, err error) {
	im := image{f, data}
	names, ords = map[string]bool{}, map[uint32]bool{}
	d := f.Dirs[DirExport]
	if d.Size == 0 {
		return names, ords, nil
	}
	b := im.at(d.VA)
	if len(b) < 40 {
		return nil, nil, errTruncated
	}
	base, nf, nn := le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint32(b[24:])
	aof, aon := le.Uint32(b[28:]), le.Uint32(b[32:])
	for i := range nf {
		v, ok := im.u32(aof + 4*i)
		if !ok {
			return nil, nil, errTruncated
		}
		if v != 0 {
			ords[base+i] = true
		}
	}
	for i := range nn {
		v, ok := im.u32(aon + 4*i)
		if !ok {
			return nil, nil, errTruncated
		}
		s, ok := im.str(v)
		if !ok {
			return nil, nil, errTruncated
		}
		names[s] = true
	}
	return names, ords, nil
}
