package win

import (
	"encoding/binary"
	"sort"

	"winemu/internal/pe"
)

// testPE describes a minimal image for loader tests: one section, an entry
// point that returns 1 and exports that return their value.
type testPE struct {
	machine uint16 // 0: AMD64
	exe     bool
	managed bool
	exports map[string]uint32
	imports map[string][]string // DLL -> functions
	delay   map[string][]string
	code    []byte // entry point instead of "return 1"
}

func (p testPE) build() []byte {
	const va = 0x1000
	var sec []byte
	put := func(b []byte) uint32 { // appends b, returns its RVA
		for len(sec)%16 != 0 {
			sec = append(sec, 0)
		}
		at := uint32(va + len(sec))
		sec = append(sec, b...)
		return at
	}
	u32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	entry := p.code
	if entry == nil {
		entry = []byte{0xB8, 1, 0, 0, 0, 0xC3}
	}
	entryRVA := put(entry)
	var dirs [16][2]uint32
	if len(p.exports) != 0 {
		names := make([]string, 0, len(p.exports))
		for n := range p.exports {
			names = append(names, n)
		}
		sort.Strings(names)
		var aof, aon, aoo []byte
		for i, n := range names {
			fn := put(append(append([]byte{0xB8}, u32(p.exports[n])...), 0xC3))
			aof = append(aof, u32(fn)...)
			aon = append(aon, u32(put(append([]byte(n), 0)))...)
			aoo = binary.LittleEndian.AppendUint16(aoo, uint16(i))
		}
		ed := make([]byte, 40)
		le.PutUint32(ed[16:], 1)
		le.PutUint32(ed[20:], uint32(len(names)))
		le.PutUint32(ed[24:], uint32(len(names)))
		le.PutUint32(ed[28:], put(aof))
		le.PutUint32(ed[32:], put(aon))
		le.PutUint32(ed[36:], put(aoo))
		dirs[pe.DirExport] = [2]uint32{put(ed), 40}
	}
	thunks := func(fns []string) []byte {
		var t []byte
		for _, f := range fns {
			hint := append([]byte{0, 0}, f...)
			t = binary.LittleEndian.AppendUint64(t, uint64(put(append(hint, 0))))
		}
		return append(t, make([]byte, 8)...)
	}
	if len(p.imports) != 0 {
		var desc []byte
		for _, dll := range sortedKeys(p.imports) {
			t := thunks(p.imports[dll])
			d := make([]byte, 20)
			le.PutUint32(d, put(t))
			le.PutUint32(d[12:], put(append([]byte(dll), 0)))
			le.PutUint32(d[16:], put(t))
			desc = append(desc, d...)
		}
		desc = append(desc, make([]byte, 20)...)
		dirs[pe.DirImport] = [2]uint32{put(desc), uint32(len(desc))}
	}
	if len(p.delay) != 0 {
		var desc []byte
		for _, dll := range sortedKeys(p.delay) {
			t := thunks(p.delay[dll])
			d := make([]byte, 32)
			le.PutUint32(d, 1)
			le.PutUint32(d[4:], put(append([]byte(dll), 0)))
			le.PutUint32(d[12:], put(t))
			le.PutUint32(d[16:], put(t))
			desc = append(desc, d...)
		}
		desc = append(desc, make([]byte, 32)...)
		dirs[pe.DirDelayImport] = [2]uint32{put(desc), uint32(len(desc))}
	}
	if p.managed {
		clr := make([]byte, 72)
		le.PutUint32(clr, 72)
		le.PutUint32(clr[16:], 1) // COMIMAGE_FLAGS_ILONLY
		dirs[pe.DirCLR] = [2]uint32{put(clr), 72}
	}
	dirs[pe.DirBaseReloc] = [2]uint32{put(make([]byte, 16)), 8}
	machine, pe32 := p.machine, p.machine == pe.MachineI386
	if machine == 0 {
		machine = pe.MachineAMD64
	}
	hdr := make([]byte, 0x400)
	copy(hdr, "MZ")
	le.PutUint32(hdr[0x3C:], 0x80)
	copy(hdr[0x80:], "PE\x00\x00")
	fh := hdr[0x84:]
	le.PutUint16(fh, machine)
	le.PutUint16(fh[2:], 1)
	optSize, dirOff := 240, 112
	if pe32 {
		optSize, dirOff = 224, 96
	}
	le.PutUint16(fh[16:], uint16(optSize))
	chars := uint16(0x22)
	if !p.exe {
		chars |= pe.CharDLL
	}
	le.PutUint16(fh[18:], chars)
	oh := hdr[0x98:]
	magic := uint16(0x20B)
	if pe32 {
		magic = 0x10B
	}
	le.PutUint16(oh, magic)
	le.PutUint32(oh[16:], entryRVA)
	if !pe32 {
		le.PutUint64(oh[24:], 0x180000000)
	}
	size := uint32(va+len(sec)+0xFFF) &^ 0xFFF
	le.PutUint32(oh[32:], 0x1000)
	le.PutUint32(oh[36:], 0x200)
	le.PutUint32(oh[56:], size)
	le.PutUint32(oh[60:], 0x400)
	le.PutUint16(oh[68:], pe.SubsystemConsole)
	le.PutUint32(oh[dirOff-4:], 16)
	for i, d := range dirs {
		le.PutUint32(oh[dirOff+8*i:], d[0])
		le.PutUint32(oh[dirOff+8*i+4:], d[1])
	}
	sh := hdr[0x98+optSize:]
	copy(sh, ".text")
	le.PutUint32(sh[8:], uint32(len(sec)))
	le.PutUint32(sh[12:], va)
	le.PutUint32(sh[16:], uint32(len(sec)))
	le.PutUint32(sh[20:], 0x400)
	le.PutUint32(sh[36:], 0xE0000020)
	return append(hdr, sec...)
}
