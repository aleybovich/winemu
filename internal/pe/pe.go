// Package pe parses 64-bit Portable Executable images.
package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	DirExport      = 0
	DirImport      = 1
	DirResource    = 2
	DirException   = 3
	DirBaseReloc   = 5
	DirTLS         = 9
	DirLoadConfig  = 10
	DirIAT         = 12
	DirDelayImport = 13
	DirCLR         = 14

	MachineAMD64 = 0x8664
	MachineI386  = 0x14c
	MachineARM64 = 0xAA64
	MachineARMNT = 0x1C4

	CharDLL = 0x2000

	SubsystemGUI     = 2
	SubsystemConsole = 3
)

type DataDir struct {
	VA   uint32
	Size uint32
}

type Section struct {
	Name           string
	VirtualSize    uint32
	VirtualAddress uint32
	RawSize        uint32
	RawOffset      uint32
	Chars          uint32
}

// File is the parsed headers of an image; it keeps no reference to the
// image bytes (a loaded module's file can be tens of MB).
type File struct {
	Machine         uint16
	Characteristics uint16
	ImageBase       uint64
	SizeOfImage     uint32
	SizeOfHeaders   uint32
	Entry           uint32
	Subsystem       uint16
	DllChars        uint16
	StackReserve    uint64
	StackCommit     uint64
	Dirs            [16]DataDir
	Sections        []Section
}

var le = binary.LittleEndian

func Parse(data []byte) (*File, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, errors.New("not an MZ executable")
	}
	off := int(le.Uint32(data[0x3C:]))
	if off+24 > len(data) || string(data[off:off+4]) != "PE\x00\x00" {
		return nil, errors.New("missing PE signature (16-bit DOS program?)")
	}
	f := &File{}
	fh := data[off+4:]
	f.Machine = le.Uint16(fh[0:])
	nsec := int(le.Uint16(fh[2:]))
	optSize := int(le.Uint16(fh[16:]))
	f.Characteristics = le.Uint16(fh[18:])
	oh := data[off+24:]
	if len(oh) < optSize {
		return nil, errTruncated
	}
	oh = oh[:optSize]
	if f.Machine != MachineAMD64 {
		return nil, machineError(f.Machine, oh)
	}
	if optSize < 112 || le.Uint16(oh) != 0x20B {
		return nil, errors.New("not a PE32+ image")
	}
	f.Entry = le.Uint32(oh[16:])
	f.ImageBase = le.Uint64(oh[24:])
	f.SizeOfImage = le.Uint32(oh[56:])
	f.SizeOfHeaders = le.Uint32(oh[60:])
	f.Subsystem = le.Uint16(oh[68:])
	f.DllChars = le.Uint16(oh[70:])
	f.StackReserve = le.Uint64(oh[72:])
	f.StackCommit = le.Uint64(oh[80:])
	ndirs := int(le.Uint32(oh[108:]))
	ndirs = max(0, min(ndirs, 16, (optSize-112)/8))
	for i := 0; i < ndirs; i++ {
		f.Dirs[i] = DataDir{le.Uint32(oh[112+8*i:]), le.Uint32(oh[116+8*i:])}
	}
	sh := data[off+24+optSize:]
	for i := 0; i < nsec; i++ {
		s := sh[40*i:]
		if len(s) < 40 {
			return nil, errors.New("truncated section table")
		}
		name := s[:8]
		n := 0
		for n < 8 && name[n] != 0 {
			n++
		}
		f.Sections = append(f.Sections, Section{
			Name:           string(name[:n]),
			VirtualSize:    le.Uint32(s[8:]),
			VirtualAddress: le.Uint32(s[12:]),
			RawSize:        le.Uint32(s[16:]),
			RawOffset:      le.Uint32(s[20:]),
			Chars:          le.Uint32(s[36:]),
		})
	}
	if isARM64EC(f, data) {
		return nil, errors.New("ARM64EC Windows executables are not supported; only x64 programs")
	}
	return f, nil
}

// machineError says why an image that is not x64 cannot run. oh is its
// optional header. IL-only .NET assemblies built for "any CPU" carry the
// x86 machine type, so managed code is looked for first.
func machineError(machine uint16, oh []byte) error {
	dirs := 0
	if len(oh) >= 2 {
		switch le.Uint16(oh) {
		case 0x10B:
			dirs = 96
		case 0x20B:
			dirs = 112
		}
	}
	if at := dirs + 8*DirCLR; dirs != 0 && len(oh) >= at+8 && le.Uint32(oh[dirs-4:]) > DirCLR && le.Uint32(oh[at:]) != 0 {
		return ErrManaged
	}
	switch machine {
	case MachineI386:
		return errors.New("32-bit (x86) executables are not supported; only 64-bit x64 programs")
	case MachineARM64:
		return errors.New("ARM64 Windows executables are not supported; only x64 programs")
	case MachineARMNT:
		return errors.New("32-bit ARM Windows executables are not supported; only x64 programs")
	}
	return fmt.Errorf("unsupported machine type %#x", machine)
}

// ErrManaged is the error for .NET assemblies.
var ErrManaged = errors.New(".NET (managed) executables are not supported; only native x64 programs")

// isARM64EC reports an ARM64EC image: it has the x64 machine type, and a
// CHPEMetadataPointer in its load configuration.
func isARM64EC(f *File, data []byte) bool {
	const chpe = 0xC8
	d := f.Dirs[DirLoadConfig]
	if d.VA == 0 {
		return false
	}
	b := image{f, data}.at(d.VA)
	return len(b) >= chpe+8 && le.Uint32(b) >= chpe+8 && le.Uint64(b[chpe:]) != 0
}

func (f *File) IsDLL() bool { return f.Characteristics&CharDLL != 0 }
