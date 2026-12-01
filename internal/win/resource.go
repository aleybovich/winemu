package win

// Resources of modules and of data-file mappings: FindResource and relatives,
// strings, message tables and version information. The resource directory is
// walked by the functions in misc2.go.

import (
	"slices"
	"strings"
	"unicode/utf16"

	"winemu/internal/mem"
)

const (
	rtString       = 6
	rtMessageTable = 11
	rtVersion      = 16

	errBadPathname = 161
)

// resFault turns a fault in a broken resource directory into an error.
func resFault(code *uint32) {
	switch r := recover().(type) {
	case nil:
	case *mem.Fault:
		*code = errNoAccess
	default:
		panic(r)
	}
}

// resLangs is the search order for a resource in language lang; first: if
// none of these is there, the first one is taken.
func resLangs(lang uint16) (order []uint16, first bool) {
	const primary, sublang = 0x3FF, 10
	order = []uint16{lang, lang & primary, 0}
	if lang&primary != 0 {
		return order, false
	}
	// the thread's, the user's and the system's language
	return append(order, userLCID, userLCID&primary), true
}

// findRes returns the data entry of a resource, or 0 and an error.
func (e *Emu) findRes(hmod uint64, typ, name resKey, lang uint16) (entry uint64, code uint32) {
	defer resFault(&code)
	rs, code := e.resourceSection(hmod)
	if code != 0 {
		return 0, code
	}
	td, ok := e.resFind(rs, rs, typ)
	if !ok {
		return 0, errResTypeNotFound
	}
	nd, ok := e.resFind(rs, td, name)
	if !ok {
		return 0, errResNameNotFound
	}
	order, first := resLangs(lang)
	rank, best := len(order), uint64(0)
	e.resEntries(nd, func(id, off uint32) bool {
		if (id|off)&0x80000000 != 0 {
			return true
		}
		r := slices.Index(order, uint16(id))
		if r < 0 {
			r = len(order) // none of these
		}
		if r < rank || best == 0 && first {
			rank, best = r, rs+uint64(off)
		}
		return true
	})
	if best == 0 {
		return 0, errResLangNotFound
	}
	return best, 0
}

// findResource implements FindResource(Ex)A/W.
func (e *Emu) findResource(hmod, typ, name uint64, lang uint16, wide bool) uint64 {
	tk, nk, ok := e.resKeys(typ, name, wide)
	if !ok {
		return e.fail(errInvalidParameter)
	}
	entry, code := e.findRes(hmod, tk, nk, lang)
	if code != 0 {
		return e.fail(code)
	}
	return entry
}

// resData returns where the data of a resource is.
func (e *Emu) resData(hmod, entry uint64) (addr uint64, code uint32) {
	defer resFault(&code)
	m := e.resModule(hmod)
	if m == nil {
		return 0, errModNotFound
	}
	rva := e.Mem.R32(entry)
	if m.flat {
		var ok bool
		if rva, ok = m.PE.FileOffset(rva); !ok {
			return 0, errResDataNotFound
		}
	}
	return m.Base + uint64(rva), 0
}

// loadRes finds a resource with integer type and name and returns its data.
func (e *Emu) loadRes(hmod uint64, typ, name uint32, lang uint16) (addr uint64, size uint32, code uint32) {
	defer resFault(&code)
	entry, code := e.findRes(hmod, resKey{id: typ}, resKey{id: name}, lang)
	if code != 0 {
		return 0, 0, code
	}
	addr, code = e.resData(hmod, entry)
	return addr, e.Mem.R32(entry + 4), code
}

// loadString implements LoadStringA/W. Strings lie in blocks of 16, each
// one with its length.
func (e *Emu) loadString(hmod uint64, id uint16, buf uint64, n int32, wide bool) uint64 {
	if !wide && n == 0 {
		return 0xFFFFFFFF
	}
	if buf == 0 || n < 0 {
		return 0
	}
	p, u, code := e.resString(hmod, id)
	if code != 0 {
		e.SetLastError(code)
	}
	switch {
	case wide && n == 0: // the string itself is asked for
		if code == 0 {
			e.Mem.W64(buf, p)
		}
		return uint64(len(u))
	case wide:
		u = u[:min(len(u), int(n)-1)]
		e.Mem.WriteUnits(buf, append(u, 0))
		return uint64(len(u))
	}
	s := string(utf16.Decode(u))
	s = s[:runeCut(s, int(n)-1)]
	e.Mem.WriteCStr(buf, s)
	return uint64(len(s))
}

// resString finds a string resource.
func (e *Emu) resString(hmod uint64, id uint16) (p uint64, u []uint16, code uint32) {
	defer resFault(&code)
	p, _, code = e.loadRes(hmod, rtString, uint32(id>>4)+1, 0)
	if code != 0 {
		return 0, nil, code
	}
	for range id & 15 {
		p += 2 + 2*uint64(e.Mem.R16(p))
	}
	u = make([]uint16, e.Mem.R16(p))
	for i := range u {
		u[i] = e.Mem.R16(p + 2 + 2*uint64(i))
	}
	return p + 2, u, 0
}

// runeCut is the largest length up to n that does not cut a character of s.
func runeCut(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return n
}

// findMessage returns a text of the message table of a module. The emulated
// system DLLs have none; kernel32 has that of the system.
func (e *Emu) findMessage(hmod uint64, id, lang uint32) (text string, code uint32) {
	if m := e.resModule(hmod); m == nil || !m.Native {
		if m != nil && m.table == registry[dK32] {
			return systemMessage(id)
		}
		return "", errMrMidNotFound
	}
	defer resFault(&code)
	p, _, code := e.loadRes(hmod, rtMessageTable, 1, uint16(lang))
	if code != 0 {
		return "", code
	}
	m := e.Mem
	for i := range uint64(m.R32(p)) {
		b := p + 4 + 12*i // a block of consecutive ids
		lo, hi := m.R32(b), m.R32(b+4)
		if id < lo || id > hi {
			continue
		}
		ent := p + uint64(m.R32(b+8))
		for range id - lo {
			n := m.R16(ent)
			if n == 0 {
				return "", errMrMidNotFound
			}
			ent += uint64(n)
		}
		raw := m.ReadBytes(ent+4, max(int(m.R16(ent)), 4)-4)
		if m.R16(ent+2)&1 == 0 {
			s, _, _ := strings.Cut(string(raw), "\x00")
			return s, 0
		}
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = le.Uint16(raw[2*i:])
		}
		if i := slices.Index(u, 0); i >= 0 {
			u = u[:i]
		}
		return string(utf16.Decode(u)), 0
	}
	return "", errMrMidNotFound
}

// ---------------------------------------------------------------------------
// version information (version.dll)

// verRoom is the size of the buffer for size bytes of version information:
// behind it VerQueryValueA puts the strings it converts. A string of n units
// at p is at 3/2 p there, with room for 3 n bytes.
func verRoom(size uint32) uint32 { return size + 5 + (size+1)/2*3 }

const verSig = 0x58324546 // "FE2X": there is room

const maxVersion = 1 << 24 // of the size; a block has 64 KB at most

// versionRes calls use with the version resource of a file.
func (e *Emu) versionRes(file uint64, wide bool, use func(p uint64, size uint32)) uint64 {
	if file == 0 {
		return e.fail(errInvalidParameter)
	}
	name := e.CStr(file)
	if wide {
		name = e.WStr(file)
	}
	if name == "" {
		return e.fail(errBadPathname)
	}
	last := e.LastError()
	h := e.loadLibraryEx(name, loadLibraryAsDatafile|loadLibraryAsImageRes)
	if e.skipRet {
		return 0 // waits for the loader lock
	}
	if h == 0 {
		switch e.LastError() {
		case errModNotFound:
			e.SetLastError(errFileNotFound)
		case 193: // no image
			e.SetLastError(errResDataNotFound)
		}
		return 0
	}
	e.ldrHold()
	defer e.ldrLeave(e.Cur)
	defer e.freeModule(h)
	p, size, code := e.loadRes(h, rtVersion, 1, 0)
	if m := e.resModule(h); code == 0 && (m == nil || p < m.Base || uint64(size) > m.Size || p-m.Base > m.Size-uint64(size)) {
		code = errResDataNotFound // not in the file
	}
	if code == 0 && size < 6 || size > maxVersion {
		code = errInvalidData
	}
	if code != 0 {
		return e.fail(code)
	}
	e.SetLastError(last)
	use(p, size)
	return 1
}

// verNode is a block of version information: a key, a value and children.
// The value lies in the block.
type verNode struct {
	addr, end uint64
	key       string
	value     uint64
	valueLen  uint32 // in characters for a text
	text      bool
	children  uint64
}

// verNodeAt reads the block at p, which lies in front of end.
func (e *Emu) verNodeAt(p, end uint64) (n verNode, ok bool) {
	m := e.Mem
	if p+6 > end {
		return n, false
	}
	size := uint64(m.R16(p))
	if size < 6 || p+size > end {
		return n, false
	}
	n = verNode{addr: p, end: p + size, valueLen: uint32(m.R16(p + 2)), text: m.R16(p+4) == 1}
	var u []uint16
	q := p + 6
	for ; q+2 <= n.end && m.R16(q) != 0; q += 2 {
		u = append(u, m.R16(q))
	}
	n.key = string(utf16.Decode(u))
	n.value = min(p+(q+2-p+3)&^3, n.end)
	unit := uint64(1)
	if n.text {
		unit = 2
	}
	n.valueLen = uint32(min(uint64(n.valueLen), (n.end-n.value)/unit))
	n.children = p + (n.value+uint64(n.valueLen)*unit-p+3)&^3
	return n, true
}

// verQuery implements VerQueryValueA/W.
func (e *Emu) verQuery(block uint64, path string, out, outLen uint64, wide bool) uint64 {
	if block == 0 {
		return 0
	}
	m := e.Mem
	size := uint32(m.R16(block))
	n, ok := e.verNodeAt(block, block+uint64(size))
	for _, part := range strings.Split(path, `\`) {
		if part == "" || !ok {
			continue
		}
		p, end := n.children, n.end
		ok = false
		for !ok {
			c, more := e.verNodeAt(p, end)
			if !more {
				break
			}
			if ok = strings.EqualFold(c.key, part); ok {
				n = c
			}
			p += (c.end - p + 3) &^ 3
		}
	}
	if !ok {
		if outLen != 0 {
			m.W32(outLen, 0)
		}
		return e.fail(errResTypeNotFound)
	}
	v, l := n.value, n.valueLen
	if n.text && !wide {
		v, l = e.verStringA(block, size, v, l)
	}
	if out != 0 {
		m.W64(out, v)
	}
	if outLen != 0 {
		m.W32(outLen, l)
	}
	return 1
}

// verStringA converts the string value at v (n characters).
func (e *Emu) verStringA(block uint64, size uint32, v uint64, n uint32) (uint64, uint32) {
	u := make([]uint16, n)
	for i := range u {
		u[i] = e.Mem.R16(v + 2*uint64(i))
	}
	if i := slices.Index(u, 0); i >= 0 {
		u = u[:i]
	}
	s := string(utf16.Decode(u))
	sig := block + uint64(size)
	var a uint64
	if e.Mem.AccessibleLen(sig, 4) == 4 && e.Mem.R32(sig) == verSig {
		a = sig + 4 + (v-block)/2*3
	} else { // not from GetFileVersionInfo
		a = e.heapAllocRaw(uint64(len(s) + 1))
	}
	e.Mem.WriteCStr(a, s)
	return a, uint32(len(s) + 1)
}

func init() {
	k, u, v := dK32, dUser, "version.dll"
	regAW(k, "FindResource", func(e *Emu, w bool) uint64 { return e.findResource(e.Arg(0), e.Arg(2), e.Arg(1), 0, w) })
	regAW(k, "FindResourceEx", func(e *Emu, w bool) uint64 {
		return e.findResource(e.Arg(0), e.Arg(1), e.Arg(2), uint16(e.Arg(3)), w)
	})
	reg(k, "LoadResource", func(e *Emu) uint64 {
		if e.Arg(1) == 0 {
			return 0
		}
		a, code := e.resData(e.Arg(0), e.Arg(1))
		if code != 0 {
			return e.fail(code)
		}
		return a
	})
	reg(k, "LockResource", func(e *Emu) uint64 { return e.Arg(0) })
	reg(k, "SizeofResource", func(e *Emu) uint64 {
		if e.Arg(1) == 0 {
			return 0
		}
		return uint64(e.Mem.R32(e.Arg(1) + 4))
	})
	reg(k, "FreeResource", retZero) // FALSE: nothing left to free
	regAW(u, "LoadString", func(e *Emu, w bool) uint64 {
		return e.loadString(e.Arg(0), uint16(e.Arg(1)), e.Arg(2), int32(e.Arg32(3)), w)
	})

	sizeOf := func(e *Emu, file, handle uint64, w bool) (r uint64) {
		if handle != 0 {
			e.Mem.W32(handle, 0)
		}
		e.versionRes(file, w, func(p uint64, size uint32) { r = uint64(verRoom(size)) })
		return r
	}
	info := func(e *Emu, file uint64, n uint32, buf uint64, w bool) uint64 {
		if buf == 0 {
			return e.fail(errInvalidData)
		}
		return e.versionRes(file, w, func(p uint64, size uint32) {
			e.Mem.Move(buf, p, uint64(min(n, size)))
			if n < 2 {
				return
			}
			end, sig := uint32(e.Mem.R16(buf)), uint32(0) // not what happens to lie there
			if n >= verRoom(size) && end <= size {
				sig = verSig
			}
			if end+4 <= n {
				e.Mem.W32(buf+uint64(end), sig)
			}
		})
	}
	regAW(v, "GetFileVersionInfoSize", func(e *Emu, w bool) uint64 { return sizeOf(e, e.Arg(0), e.Arg(1), w) })
	regAW(v, "GetFileVersionInfoSizeEx", func(e *Emu, w bool) uint64 { return sizeOf(e, e.Arg(1), e.Arg(2), w) })
	regAW(v, "GetFileVersionInfo", func(e *Emu, w bool) uint64 { return info(e, e.Arg(0), e.Arg32(2), e.Arg(3), w) })
	regAW(v, "GetFileVersionInfoEx", func(e *Emu, w bool) uint64 { return info(e, e.Arg(1), e.Arg32(3), e.Arg(4), w) })
	regAW(v, "VerQueryValue", func(e *Emu, w bool) uint64 { return e.verQuery(e.Arg(0), e.strArg(1, w), e.Arg(2), e.Arg(3), w) })
}
