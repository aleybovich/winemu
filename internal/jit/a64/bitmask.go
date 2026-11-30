package a64

import "math/bits"

// LogicalImm encodes v as an arm64 bitmask immediate for a 32-bit (is64 =
// false) or 64-bit logical instruction. It returns the 13-bit field N:immr:imms
// and ok=false when v is not encodable (0, all ones, a pattern that is not a
// rotated run of ones replicated over a power-of-two element, or, for 32 bits,
// a value with bits above 31 set).
func LogicalImm(v uint64, is64 bool) (enc uint32, ok bool) {
	if !is64 {
		if v>>32 != 0 {
			return 0, false
		}
		v |= v << 32
	}
	if v == 0 || v == ^uint64(0) {
		return 0, false
	}
	// Smallest element size whose replication gives v.
	size := uint(64)
	for size > 2 {
		half := size / 2
		mask := uint64(1)<<half - 1
		if v&mask != (v>>half)&mask {
			break
		}
		size = half
	}
	mask := ^uint64(0) >> (64 - size)
	v &= mask
	var rot, ones uint // rotation (right) and run length within the element
	if isShiftedMask(v) {
		rot = uint(bits.TrailingZeros64(v))
		ones = uint(bits.TrailingZeros64(^(v >> rot)))
	} else {
		// The run wraps around: its complement within the element is a
		// contiguous run.
		v |= ^mask
		if !isShiftedMask(^v) {
			return 0, false
		}
		clo := uint(bits.LeadingZeros64(^v))
		rot = 64 - clo
		ones = clo + uint(bits.TrailingZeros64(^v)) - (64 - size)
	}
	immr := (size - rot) & (size - 1)
	nimms := (^(uint64(size) - 1) << 1) | uint64(ones-1)
	n := uint32((nimms>>6)&1) ^ 1
	return n<<12 | uint32(immr)<<6 | uint32(nimms&0x3f), true
}

func isShiftedMask(v uint64) bool {
	if v == 0 {
		return false
	}
	f := v | (v - 1) // fill trailing zeros
	return f&(f+1) == 0
}

// decodeBitmask is the architectural DecodeBitMasks (immediate form): it
// returns the value of N:immr:imms for the given size, or ok=false for a
// reserved encoding.
func decodeBitmask(enc uint32, is64 bool) (uint64, bool) {
	n := enc >> 12 & 1
	immr := uint(enc >> 6 & 0x3f)
	imms := uint(enc & 0x3f)
	if !is64 && n != 0 {
		return 0, false
	}
	l := bits.Len32(n<<6|(^uint32(imms)&0x3f)) - 1
	if l < 1 {
		return 0, false
	}
	levels := uint(1)<<l - 1
	if imms&levels == levels {
		return 0, false
	}
	s, r := imms&levels, immr&levels
	esize := uint(1) << l
	welem := uint64(1)<<(s+1) - 1
	emask := ^uint64(0) >> (64 - esize)
	elem := (welem>>r | welem<<(esize-r)) & emask
	if r == 0 {
		elem = welem
	}
	v := elem
	for sz := esize; sz < 64; sz *= 2 {
		v |= v << sz
	}
	if !is64 {
		v &= 0xffffffff
	}
	return v, true
}
