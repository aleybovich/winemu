package win

// oleaut32 (BSTR, VARIANT, SAFEARRAY, error info) and the small ole32
// string and PROPVARIANT functions. COM objects appear only as interface
// pointers the program passes in: AddRef and Release call their vtables.

import (
	"strings"
	"time"
)

const (
	vtBSTR     = 8
	vtDispatch = 9
	vtVariant  = 12
	vtUnknown  = 13
	vtRecord   = 36
	vtArray    = 0x2000
	vtByRef    = 0x4000

	dispEBadVarType   = 0x80020008
	dispEBadIndex     = 0x8002000B
	dispEArrayLocked  = 0x8002000D
	eOutOfMemory      = 0x8007000E
	coEClassString    = 0x800401F3
	sizeofVariant     = 24
	fadfAuto          = 0x1
	fadfHaveVarType   = 0x80
	fadfBSTR          = 0x100
	fadfUnknown       = 0x200
	fadfDispatch      = 0x400
	fadfVariant       = 0x800
	safeArrayMaxBound = 0x7FFFFFFF
)

// variantSize is the size of a value of the simple type vt (0: not one).
func variantSize(vt uint32) uint64 {
	switch vt {
	case 16, 17: // I1, UI1
		return 1
	case 2, 18, 11: // I2, UI2, BOOL
		return 2
	case 3, 19, 4, 22, 23, 10: // I4, UI4, R4, INT, UINT, ERROR
		return 4
	case 20, 21, 5, 6, 7, vtBSTR, vtDispatch, vtUnknown: // I8, UI8, R8, CY, DATE
		return 8
	case 14: // DECIMAL
		return 16
	case vtVariant:
		return sizeofVariant
	}
	return 0
}

// comCall calls method slot of the interface pointer p.
func (e *Emu) comCall(p uint64, slot uint64) uint64 {
	return e.CallGuest(e.Mem.R64(e.Mem.R64(p)+8*slot), p)
}

func (e *Emu) comAddRef(p uint64) {
	if p != 0 {
		e.comCall(p, 1)
	}
}

func (e *Emu) comRelease(p uint64) {
	if p != 0 {
		e.comCall(p, 2)
	}
}

func (e *Emu) bstrFree(p uint64) {
	if p != 0 {
		e.heap.freeBlock(p - 4)
	}
}

// bstrBytes allocates a BSTR of n bytes, copied from src unless it is 0.
func (e *Emu) bstrBytes(src, n uint64) uint64 {
	a := e.heapAlloc(n+6, true)
	if a == 0 {
		return 0
	}
	e.Mem.W32(a, uint32(n))
	if src != 0 && n != 0 {
		e.Mem.Move(a+4, src, n)
	}
	return a + 4
}

func (e *Emu) bstrCopy(p uint64) uint64 {
	if p == 0 {
		return 0
	}
	return e.bstrBytes(p, uint64(e.Mem.R32(p-4)))
}

// variantClear is VariantClear.
func (e *Emu) variantClear(a uint64) uint64 {
	vt := uint32(e.Mem.R16(a))
	base := vt &^ (vtArray | vtByRef)
	if vt&vtByRef == 0 {
		v := e.Mem.R64(a + 8)
		switch {
		case vt&vtArray != 0:
			if v != 0 {
				if r := e.safeArrayDestroy(v); r != sOK {
					return r
				}
			}
		case base == vtBSTR:
			e.bstrFree(v)
		case base == vtDispatch || base == vtUnknown:
			e.comRelease(v)
		case base == vtRecord, base > 23 && base != 14:
			return dispEBadVarType
		}
	}
	e.Mem.W16(a, 0)
	return sOK
}

// variantCopy is VariantCopy.
func (e *Emu) variantCopy(dst, src uint64) uint64 {
	if dst == src {
		return sOK
	}
	vt := uint32(e.Mem.R16(src))
	base := vt &^ (vtArray | vtByRef)
	if base == vtRecord || base > 23 {
		return dispEBadVarType
	}
	if r := e.variantClear(dst); r != sOK {
		return r
	}
	e.Mem.Move(dst, src, sizeofVariant)
	if vt&vtByRef != 0 {
		return sOK
	}
	v := e.Mem.R64(src + 8)
	switch {
	case vt&vtArray != 0:
		if v != 0 {
			c, r := e.safeArrayCopy(v)
			if r != sOK {
				e.Mem.W16(dst, 0)
				return r
			}
			e.Mem.W64(dst+8, c)
		}
	case base == vtBSTR:
		e.Mem.W64(dst+8, e.bstrCopy(v))
	case base == vtDispatch || base == vtUnknown:
		e.comAddRef(v)
	}
	return sOK
}

// variantCopyInd is VariantCopyInd: the value behind a VT_BYREF.
func (e *Emu) variantCopyInd(dst, src uint64) uint64 {
	vt := uint32(e.Mem.R16(src))
	if vt&vtByRef == 0 {
		return e.variantCopy(dst, src)
	}
	base, p := vt&^vtByRef, e.Mem.R64(src+8)
	if base == vtVariant {
		if uint32(e.Mem.R16(p))&vtByRef != 0 && uint32(e.Mem.R16(p))&^vtByRef == vtVariant {
			return eInvalidArg
		}
		return e.variantCopyInd(dst, p)
	}
	tmp := e.heapAlloc(sizeofVariant, true)
	defer e.heap.freeBlock(tmp)
	size := variantSize(base)
	if base&vtArray != 0 {
		size = 8
	}
	if size == 0 {
		return dispEBadVarType
	}
	if base == 14 { // DECIMAL overlays the whole VARIANT, its first word is the type
		e.Mem.Move(tmp, p, 16)
	} else {
		e.Mem.Move(tmp+8, p, size)
	}
	e.Mem.W16(tmp, uint16(base))
	return e.variantCopy(dst, tmp)
}

// ---------------------------------------------------------------------------
// SAFEARRAY: cDims u16, fFeatures u16, cbElements u32, cLocks u32, pvData at
// 16, bounds {cElements, lLbound} from 24 with the last dimension first. The
// VARTYPE is kept in the hidden dword before the descriptor.

const saHidden = 16

func (e *Emu) saBounds(sa uint64) (bounds [][2]uint32) { // first dimension first
	n := uint64(e.Mem.R16(sa))
	for i := range n {
		b := sa + 24 + 8*(n-1-i)
		bounds = append(bounds, [2]uint32{e.Mem.R32(b), e.Mem.R32(b + 4)})
	}
	return
}

func (e *Emu) saCount(sa uint64) uint64 {
	n := uint64(1)
	for _, b := range e.saBounds(sa) {
		n *= uint64(b[0])
	}
	return n
}

// safeArrayNew creates an array; bounds are first dimension first.
func (e *Emu) safeArrayNew(vt uint32, bounds [][2]uint32) uint64 {
	size := variantSize(vt)
	if size == 0 || len(bounds) == 0 || len(bounds) > 65535 {
		return 0
	}
	total := size
	for _, b := range bounds {
		if total *= uint64(b[0]); total > safeArrayMaxBound {
			return 0
		}
	}
	d := uint64(len(bounds))
	blk := e.heapAlloc(saHidden+24+8*d, true)
	if blk == 0 {
		return 0
	}
	sa := blk + saHidden
	feat := uint32(fadfHaveVarType)
	switch vt {
	case vtBSTR:
		feat = fadfBSTR
	case vtUnknown:
		feat = fadfUnknown
	case vtDispatch:
		feat = fadfDispatch
	case vtVariant:
		feat = fadfVariant
	}
	e.Mem.W32(sa-4, vt)
	e.Mem.W16(sa, uint16(d))
	e.Mem.W16(sa+2, uint16(feat))
	e.Mem.W32(sa+4, uint32(size))
	for i, b := range bounds {
		p := sa + 24 + 8*(d-1-uint64(i))
		e.Mem.W32(p, b[0])
		e.Mem.W32(p+4, b[1])
	}
	data := e.heapAlloc(max(total, 1), true)
	if data == 0 {
		e.heap.freeBlock(blk)
		return 0
	}
	e.Mem.W64(sa+16, data)
	return sa
}

// saElemVT is the element type if the elements need care, else 0.
func (e *Emu) saElemVT(sa uint64) uint32 {
	switch f := uint32(e.Mem.R16(sa + 2)); {
	case f&fadfBSTR != 0:
		return vtBSTR
	case f&fadfUnknown != 0, f&fadfDispatch != 0:
		return vtUnknown
	case f&fadfVariant != 0:
		return vtVariant
	}
	return 0
}

func (e *Emu) saFreeElem(vt uint32, p uint64) {
	switch vt {
	case vtBSTR:
		e.bstrFree(e.Mem.R64(p))
	case vtUnknown:
		e.comRelease(e.Mem.R64(p))
	case vtVariant:
		e.variantClear(p)
	}
}

// saCopyElem copies an element over uninitialised memory at dst.
func (e *Emu) saCopyElem(vt uint32, dst, src, size uint64) {
	switch vt {
	case vtBSTR:
		e.Mem.W64(dst, e.bstrCopy(e.Mem.R64(src)))
	case vtUnknown:
		p := e.Mem.R64(src)
		e.comAddRef(p)
		e.Mem.W64(dst, p)
	case vtVariant:
		e.Mem.Fill(dst, 0, sizeofVariant)
		e.variantCopy(dst, src)
	default:
		e.Mem.Move(dst, src, size)
	}
}

func (e *Emu) safeArrayDestroy(sa uint64) uint64 {
	if sa == 0 {
		return sOK
	}
	if e.Mem.R32(sa+8) != 0 {
		return dispEArrayLocked
	}
	data, size := e.Mem.R64(sa+16), uint64(e.Mem.R32(sa+4))
	if vt := e.saElemVT(sa); vt != 0 && data != 0 {
		for i := range e.saCount(sa) {
			e.saFreeElem(vt, data+i*size)
		}
	}
	if e.Mem.R16(sa+2)&fadfAuto == 0 {
		if data != 0 {
			e.heap.freeBlock(data)
		}
		e.heap.freeBlock(sa - saHidden)
	}
	return sOK
}

func (e *Emu) safeArrayCopy(sa uint64) (uint64, uint64) {
	vt := e.Mem.R32(sa - 4)
	c := e.safeArrayNew(vt, e.saBounds(sa))
	if c == 0 {
		return 0, eOutOfMemory
	}
	size, ev := uint64(e.Mem.R32(sa+4)), e.saElemVT(sa)
	from, to := e.Mem.R64(sa+16), e.Mem.R64(c+16)
	for i := range e.saCount(sa) {
		e.saCopyElem(ev, to+i*size, from+i*size, size)
	}
	return c, sOK
}

// saElem returns the address of the element with the indices at idx (first
// dimension first), or 0.
func (e *Emu) saElem(sa, idx uint64) uint64 {
	at, stride := uint64(0), uint64(1)
	// the first dimension varies fastest
	for i, b := range e.saBounds(sa) {
		v := int64(int32(e.Mem.R32(idx+4*uint64(i)))) - int64(int32(b[1]))
		if v < 0 || v >= int64(b[0]) {
			return 0
		}
		at += uint64(v) * stride
		stride *= uint64(b[0])
	}
	return e.Mem.R64(sa+16) + at*uint64(e.Mem.R32(sa+4))
}

// parseGUID parses {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} (braces) or the
// form without braces.
func parseGUID(s string, braces bool) ([]byte, bool) {
	if braces {
		if len(s) != 38 || s[0] != '{' || s[37] != '}' {
			return nil, false
		}
		s = s[1:37]
	}
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, false
	}
	hex := strings.ReplaceAll(s, "-", "")
	if len(hex) != 32 {
		return nil, false
	}
	var b [16]byte
	for i := range b {
		for _, c := range []byte(hex[2*i : 2*i+2]) {
			d := strings.IndexByte("0123456789abcdef", c)
			if c >= 'A' && c <= 'F' {
				d = int(c-'A') + 10
			}
			if d < 0 {
				return nil, false
			}
			b[i] = b[i]<<4 | byte(d)
		}
	}
	// the first three fields are little-endian
	b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
	b[4], b[5], b[6], b[7] = b[5], b[4], b[7], b[6]
	return b[:], true
}

// propVariantClear is PropVariantClear for the types without storages.
func (e *Emu) propVariantClear(a uint64) uint64 {
	vt := uint32(e.Mem.R16(a))
	v, p := e.Mem.R64(a+8), e.Mem.R64(a+16)
	free := func(q uint64) {
		if q != 0 {
			e.heap.freeBlock(q)
		}
	}
	elem := func(base uint32, v uint64) bool {
		switch base {
		case vtBSTR:
			e.bstrFree(v)
		case 30, 31, 72: // LPSTR, LPWSTR, CLSID
			free(v)
		case vtDispatch, vtUnknown, 66, 67, 68, 69: // streams and storages
			e.comRelease(v)
		default:
			return false
		}
		return true
	}
	switch base := vt & 0xFFF; {
	case vt&vtByRef != 0:
	case vt&vtArray != 0:
		if r := e.safeArrayDestroy(v); r != sOK {
			return r
		}
	case vt&0x1000 != 0: // VT_VECTOR: count, pointer
		for i := range uint64(uint32(v)) {
			elem(base, e.Mem.R64(p+8*i))
		}
		free(p)
	case base == 65 || base == 70: // BLOB, BLOB_OBJECT: size, pointer
		free(p)
	case base <= 7, base == 10, base == 11, base == 14, base >= 16 && base <= 23, base == 64:
	case !elem(base, v):
		return dispEBadVarType
	}
	e.Mem.Fill(a, 0, sizeofVariant)
	return sOK
}

func init() {
	o := "oleaut32.dll"
	reg(o, "SysAllocStringByteLen", func(e *Emu) uint64 { return e.bstrBytes(e.Arg(0), uint64(e.Arg32(1))) })
	realloc := func(e *Emu, src, n uint64) uint64 {
		pp := e.Arg(0)
		old := e.Mem.R64(pp)
		s := e.bstrBytes(src, n)
		if s == 0 {
			return 0
		}
		e.Mem.W64(pp, s)
		e.bstrFree(old)
		return 1
	}
	reg(o, "SysReAllocString", func(e *Emu) uint64 {
		if e.Arg(1) == 0 {
			e.bstrFree(e.Mem.R64(e.Arg(0)))
			e.Mem.W64(e.Arg(0), 0)
			return 1
		}
		return realloc(e, e.Arg(1), 2*e.wlen(e.Arg(1)))
	})
	reg(o, "SysReAllocStringLen", func(e *Emu) uint64 { return realloc(e, e.Arg(1), 2*uint64(e.Arg32(2))) })
	reg(o, "VariantInit", func(e *Emu) uint64 { e.Mem.Fill(e.Arg(0), 0, sizeofVariant); return 0 })
	reg(o, "VariantClear", func(e *Emu) uint64 { return e.variantClear(e.Arg(0)) })
	reg(o, "VariantCopy", func(e *Emu) uint64 { return e.variantCopy(e.Arg(0), e.Arg(1)) })
	reg(o, "VariantCopyInd", func(e *Emu) uint64 { return e.variantCopyInd(e.Arg(0), e.Arg(1)) })

	reg(o, "SafeArrayCreate", func(e *Emu) uint64 {
		n := e.Arg32(1)
		if n == 0 || n > 64 {
			return 0
		}
		var b [][2]uint32
		for i := range uint64(n) {
			p := e.Arg(2) + 8*i
			b = append(b, [2]uint32{e.Mem.R32(p), e.Mem.R32(p + 4)})
		}
		return e.safeArrayNew(e.Arg32(0)&0xFFFF, b)
	})
	reg(o, "SafeArrayCreateVector", func(e *Emu) uint64 {
		return e.safeArrayNew(e.Arg32(0)&0xFFFF, [][2]uint32{{e.Arg32(2), e.Arg32(1)}})
	})
	reg(o, "SafeArrayDestroy", func(e *Emu) uint64 { return e.safeArrayDestroy(e.Arg(0)) })
	reg(o, "SafeArrayCopy", func(e *Emu) uint64 {
		if e.Arg(0) == 0 || e.Arg(1) == 0 {
			return eInvalidArg
		}
		c, r := e.safeArrayCopy(e.Arg(0))
		e.Mem.W64(e.Arg(1), c)
		return r
	})
	reg(o, "SafeArrayGetDim", func(e *Emu) uint64 {
		if e.Arg(0) == 0 {
			return 0
		}
		return uint64(e.Mem.R16(e.Arg(0)))
	})
	reg(o, "SafeArrayGetElemsize", func(e *Emu) uint64 {
		if e.Arg(0) == 0 {
			return 0
		}
		return uint64(e.Mem.R32(e.Arg(0) + 4))
	})
	bound := func(name string, f func(b [2]uint32) uint32) {
		reg(o, name, func(e *Emu) uint64 {
			sa, dim, out := e.Arg(0), e.Arg32(1), e.Arg(2)
			if sa == 0 || out == 0 {
				return eInvalidArg
			}
			b := e.saBounds(sa)
			if dim == 0 || int(dim) > len(b) {
				return dispEBadIndex
			}
			e.Mem.W32(out, f(b[dim-1]))
			return sOK
		})
	}
	bound("SafeArrayGetLBound", func(b [2]uint32) uint32 { return b[1] })
	bound("SafeArrayGetUBound", func(b [2]uint32) uint32 { return b[1] + b[0] - 1 })
	lock := func(e *Emu, sa uint64, d int32) uint64 {
		if sa == 0 {
			return eInvalidArg
		}
		n := int32(e.Mem.R32(sa+8)) + d
		if n < 0 {
			return 0x8000FFFF // E_UNEXPECTED
		}
		e.Mem.W32(sa+8, uint32(n))
		return sOK
	}
	reg(o, "SafeArrayLock", func(e *Emu) uint64 { return lock(e, e.Arg(0), 1) })
	reg(o, "SafeArrayUnlock", func(e *Emu) uint64 { return lock(e, e.Arg(0), -1) })
	reg(o, "SafeArrayAccessData", func(e *Emu) uint64 {
		r := lock(e, e.Arg(0), 1)
		if r == sOK {
			e.Mem.W64(e.Arg(1), e.Mem.R64(e.Arg(0)+16))
		}
		return r
	})
	reg(o, "SafeArrayUnaccessData", func(e *Emu) uint64 { return lock(e, e.Arg(0), -1) })
	reg(o, "SafeArrayPtrOfIndex", func(e *Emu) uint64 {
		p := e.saElem(e.Arg(0), e.Arg(1))
		if p == 0 {
			return dispEBadIndex
		}
		e.Mem.W64(e.Arg(2), p)
		return sOK
	})
	reg(o, "SafeArrayGetElement", func(e *Emu) uint64 {
		sa := e.Arg(0)
		p := e.saElem(sa, e.Arg(1))
		if p == 0 {
			return dispEBadIndex
		}
		e.saCopyElem(e.saElemVT(sa), e.Arg(2), p, uint64(e.Mem.R32(sa+4)))
		return sOK
	})
	reg(o, "SafeArrayPutElement", func(e *Emu) uint64 {
		sa, v := e.Arg(0), e.Arg(2)
		p := e.saElem(sa, e.Arg(1))
		if p == 0 {
			return dispEBadIndex
		}
		vt := e.saElemVT(sa)
		old := e.heapAlloc(sizeofVariant, true)
		e.Mem.Move(old, p, uint64(e.Mem.R32(sa+4)))
		switch vt {
		case vtBSTR: // the value itself is the pointer
			e.Mem.W64(p, e.bstrCopy(v))
		case vtUnknown:
			e.comAddRef(v)
			e.Mem.W64(p, v)
		default:
			e.saCopyElem(vt, p, v, uint64(e.Mem.R32(sa+4)))
		}
		e.saFreeElem(vt, old)
		e.heap.freeBlock(old)
		return sOK
	})
	reg(o, "SafeArrayGetVartype", func(e *Emu) uint64 {
		if e.Arg(0) == 0 || e.Arg(1) == 0 {
			return eInvalidArg
		}
		e.Mem.W16(e.Arg(1), uint16(e.Mem.R32(e.Arg(0)-4)))
		return sOK
	})

	// the error object of the thread
	reg(o, "SetErrorInfo", func(e *Emu) uint64 {
		t, p := e.Cur, e.Arg(1)
		if e.Arg32(0) != 0 {
			return eInvalidArg
		}
		old := t.errInfo
		e.comAddRef(p)
		t.errInfo = p
		e.comRelease(old)
		return sOK
	})
	reg(o, "GetErrorInfo", func(e *Emu) uint64 {
		t := e.Cur
		if e.Arg32(0) != 0 || e.Arg(1) == 0 {
			return eInvalidArg
		}
		p := t.errInfo
		t.errInfo = 0
		e.Mem.W64(e.Arg(1), p)
		if p == 0 {
			return sFalse
		}
		return sOK
	})

	for ord, name := range map[uint32]string{
		2: "SysAllocString", 3: "SysReAllocString", 4: "SysAllocStringLen", 5: "SysReAllocStringLen", 6: "SysFreeString",
		7: "SysStringLen", 8: "VariantInit", 9: "VariantClear", 10: "VariantCopy", 11: "VariantCopyInd",
		15: "SafeArrayCreate", 16: "SafeArrayDestroy", 17: "SafeArrayGetDim", 18: "SafeArrayGetElemsize",
		19: "SafeArrayGetUBound", 20: "SafeArrayGetLBound", 21: "SafeArrayLock", 22: "SafeArrayUnlock",
		23: "SafeArrayAccessData", 24: "SafeArrayUnaccessData", 25: "SafeArrayGetElement", 26: "SafeArrayPutElement",
		27: "SafeArrayCopy", 77: "SafeArrayGetVartype", 148: "SafeArrayPtrOfIndex", 149: "SysStringByteLen",
		150: "SysAllocStringByteLen", 200: "GetErrorInfo", 201: "SetErrorInfo", 411: "SafeArrayCreateVector",
	} {
		regOrd(o, ord, name)
	}

	// ---- ole32 ----
	l := "ole32.dll"
	guidArg := func(e *Emu, bad uint64) uint64 {
		if e.Arg(1) == 0 {
			return eInvalidArg
		}
		if e.Arg(0) == 0 {
			e.Mem.Fill(e.Arg(1), 0, 16)
			return sOK
		}
		g, ok := parseGUID(e.WStr(e.Arg(0)), true)
		if !ok {
			e.Mem.Fill(e.Arg(1), 0, 16)
			return bad
		}
		e.Mem.Write(e.Arg(1), g)
		return sOK
	}
	reg(l, "CLSIDFromString", func(e *Emu) uint64 { return guidArg(e, coEClassString) })
	reg(l, "IIDFromString", func(e *Emu) uint64 { return guidArg(e, eInvalidArg) })
	fromGUID := func(e *Emu) uint64 {
		e.Mem.W64(e.Arg(1), e.allocWStr(guidString(e.Mem.ReadBytes(e.Arg(0), 16))))
		return sOK
	}
	reg(l, "StringFromCLSID", fromGUID)
	reg(l, "StringFromIID", fromGUID)
	reg(l, "PropVariantClear", func(e *Emu) uint64 {
		if e.Arg(0) == 0 {
			return sOK
		}
		return e.propVariantClear(e.Arg(0))
	})

	// ---- rpcrt4 UUIDs ----
	r := "rpcrt4.dll"
	reg(r, "UuidCreate", func(e *Emu) uint64 { return e.callAPI("ole32.dll", "CoCreateGuid") })
	reg(r, "UuidCreateNil", func(e *Emu) uint64 { e.Mem.Fill(e.Arg(0), 0, 16); return 0 })
	reg(r, "UuidCreateSequential", func(e *Emu) uint64 {
		g := randomBytes(16)
		t := (unixToFiletime(time.Now()) + 0x146BF33E42C000) &^ (0xF << 60) // 100 ns since 1582-10-15
		le.PutUint32(g, uint32(t))
		le.PutUint16(g[4:], uint16(t>>32))
		le.PutUint16(g[6:], uint16(t>>48)&0x0FFF|0x1000)
		g[8] = g[8]&0x3F | 0x80
		g[10] |= 1 // no network address: a random node with the multicast bit
		e.Mem.Write(e.Arg(0), g)
		return 1824 // RPC_S_UUID_LOCAL_ONLY
	})
	regAW(r, "UuidToString", func(e *Emu, w bool) uint64 {
		s := strings.ToLower(strings.Trim(guidString(e.Mem.ReadBytes(e.Arg(0), 16)), "{}"))
		a := e.heapAlloc(uint64(charSize(w, uint32(len(s)+1))), true)
		e.writeStr(w, a, s)
		e.Mem.W64(e.Arg(1), a)
		return 0
	})
	regAW(r, "UuidFromString", func(e *Emu, w bool) uint64 {
		if e.Arg(0) == 0 {
			e.Mem.Fill(e.Arg(1), 0, 16)
			return 0
		}
		g, ok := parseGUID(e.strArg(0, w), false)
		if !ok {
			return 1705 // RPC_S_INVALID_STRING_UUID
		}
		e.Mem.Write(e.Arg(1), g)
		return 0
	})
	regAW(r, "RpcStringFree", func(e *Emu, w bool) uint64 {
		p := e.Mem.R64(e.Arg(0))
		if p != 0 {
			e.heap.freeBlock(p)
		}
		e.Mem.W64(e.Arg(0), 0)
		return 0
	})
	uuidArg := func(e *Emu, i int) string {
		if e.Arg(i) == 0 {
			return string(make([]byte, 16))
		}
		return string(e.Mem.ReadBytes(e.Arg(i), 16))
	}
	setStatus := func(e *Emu, i int) {
		if e.Arg(i) != 0 {
			e.Mem.W32(e.Arg(i), 0)
		}
	}
	reg(r, "UuidEqual", func(e *Emu) uint64 { setStatus(e, 2); return b2u(uuidArg(e, 0) == uuidArg(e, 1)) })
	reg(r, "UuidIsNil", func(e *Emu) uint64 { setStatus(e, 1); return b2u(uuidArg(e, 0) == string(make([]byte, 16))) })
	reg(r, "UuidCompare", func(e *Emu) uint64 {
		setStatus(e, 2)
		a, b := []byte(uuidArg(e, 0)), []byte(uuidArg(e, 1))
		key := func(g []byte) string { // fields in numeric order
			return string([]byte{g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6]}) + string(g[8:])
		}
		return uint64(uint32(strings.Compare(key(a), key(b))))
	})
}
