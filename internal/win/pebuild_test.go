package win

import (
	"bytes"
	"encoding/binary"
	"sort"
	"unicode/utf16"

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
	code    []byte            // entry point instead of "return 1"
	forward map[string]string // export -> "dll.Function"
	res     []uint16          // IDs of (empty) resources of type 10
	rsrc    []testRes
	tls     uint64 // address of a TLS callback
}

// testRes is a resource; type and name are strings or ints.
type testRes struct {
	typ, name any
	lang      uint16
	data      []byte
}

// resDir builds the directory of resources (which are in order).
func resDir(rs []testRes, put func([]byte) uint32) []byte {
	const sub = 1 << 31
	dir := make([]byte, 0, 4096)
	str := func(b []byte, k any) ([]byte, uint32, bool) {
		if id, ok := k.(int); ok {
			return b, uint32(id), false
		}
		at := uint32(len(b))
		u := utf16.Encode([]rune(k.(string)))
		for _, c := range append([]uint16{uint16(len(u))}, u...) {
			b = le.AppendUint16(b, c)
		}
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b, sub | at, true
	}
	var level func(rs []testRes, depth int) uint32 // appends the directory of rs
	level = func(rs []testRes, depth int) uint32 {
		key := func(r testRes) any { return []any{r.typ, r.name, int(r.lang)}[depth] }
		var groups [][]testRes
		for _, r := range rs {
			if n := len(groups); n > 0 && key(groups[n-1][0]) == key(r) {
				groups[n-1] = append(groups[n-1], r)
			} else {
				groups = append(groups, []testRes{r})
			}
		}
		at := len(dir)
		dir = append(dir, make([]byte, 16+8*len(groups))...)
		for i, g := range groups {
			var id, off uint32
			var named bool
			dir, id, named = str(dir, key(g[0]))
			if n := at + 14 - 2*int(b2u(named)); true {
				le.PutUint16(dir[n:], le.Uint16(dir[n:])+1)
			}
			if depth < 2 {
				off = sub | level(g, depth+1)
			} else {
				off = uint32(len(dir))
				ent := make([]byte, 16)
				le.PutUint32(ent, put(g[0].data))
				le.PutUint32(ent[4:], uint32(len(g[0].data)))
				dir = append(dir, ent...)
			}
			le.PutUint32(dir[at+16+8*i:], id)
			le.PutUint32(dir[at+20+8*i:], off)
		}
		return uint32(at)
	}
	level(rs, 0)
	return dir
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
	if len(p.exports)+len(p.forward) != 0 {
		names := append(sortedKeys(p.exports), sortedKeys(p.forward)...)
		sort.Strings(names)
		var fwd []byte // the forwarder strings lie in the directory
		for _, n := range sortedKeys(p.forward) {
			fwd = append(append(fwd, p.forward[n]...), 0)
		}
		edRVA := put(make([]byte, 40+len(fwd)))
		var aof, aon, aoo []byte
		for i, n := range names {
			var fn uint32
			if f := p.forward[n]; f != "" {
				fn = edRVA + 40 + uint32(bytes.Index(fwd, append([]byte(f), 0)))
			} else {
				fn = put(append(append([]byte{0xB8}, u32(p.exports[n])...), 0xC3))
			}
			aof = append(aof, u32(fn)...)
			aon = append(aon, u32(put(append([]byte(n), 0)))...)
			aoo = binary.LittleEndian.AppendUint16(aoo, uint16(i))
		}
		ed := append(make([]byte, 40), fwd...)
		le.PutUint32(ed[16:], 1)
		le.PutUint32(ed[20:], uint32(len(names)))
		le.PutUint32(ed[24:], uint32(len(names)))
		le.PutUint32(ed[28:], put(aof))
		le.PutUint32(ed[32:], put(aon))
		le.PutUint32(ed[36:], put(aoo))
		copy(sec[edRVA-va:], ed)
		dirs[pe.DirExport] = [2]uint32{edRVA, uint32(len(ed))}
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
	if len(p.res) != 0 {
		dir := func(id uint16, sub uint32, n int) []byte { // a directory of n entries; its first one
			d := make([]byte, 16, 24)
			le.PutUint16(d[14:], uint16(n))
			return append(append(d, u32(uint32(id))...), u32(sub)...)
		}
		r := dir(10, 1<<31|24, 1)
		leaf := uint32(24 + 16 + 8*len(p.res)) // the leaf directories
		for i, id := range p.res {
			at := leaf + uint32(24*i)
			if i == 0 {
				r = append(r, dir(id, 1<<31|at, len(p.res))...)
			} else {
				r = append(append(r, u32(uint32(id))...), u32(1<<31|at)...)
			}
		}
		for range p.res {
			r = append(r, dir(1033, leaf+uint32(24*len(p.res)), 1)...)
		}
		r = append(r, make([]byte, 16)...) // the data entry
		dirs[pe.DirResource] = [2]uint32{put(r), uint32(len(r))}
	}
	if len(p.rsrc) != 0 {
		r := resDir(p.rsrc, put)
		dirs[pe.DirResource] = [2]uint32{put(r), uint32(len(r))}
	}
	if p.tls != 0 {
		const base = 0x180000000
		cbs := put(append(binary.LittleEndian.AppendUint64(nil, p.tls), make([]byte, 8)...))
		d := make([]byte, 40)
		le.PutUint64(d[16:], base+uint64(put(make([]byte, 8)))) // the index
		le.PutUint64(d[24:], base+uint64(cbs))
		dirs[pe.DirTLS] = [2]uint32{put(d), 40}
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
