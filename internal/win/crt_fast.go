package win

import (
	"bytes"
	"encoding/binary"
	"math"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"winemu/internal/mem"
)

// Bounded scans of guest strings. The CRT string builtins used to copy the
// whole NUL-terminated string out of guest memory on every call, which is
// quadratic when a program walks a long buffer with strtol/strstr. These
// helpers read small blocks and stop as soon as the answer is known. A block
// never crosses a memory chunk boundary, so they fault (like a native scan)
// only if the string itself runs into unmapped memory.

const scanMaxBlock = 4096

// readBlock copies up to len(buf) guest bytes at a, stopping at the end of
// a's chunk, and returns the filled part.
func readBlock(m *mem.Memory, a uint64, buf []byte) []byte {
	room := mem.ChunkSize - a&(mem.ChunkSize-1)
	b := buf[:min(uint64(len(buf)), room)]
	m.Read(a, b)
	return b
}

// cstrScanner yields consecutive blocks of a NUL-terminated guest string
// (terminator excluded). Blocks start small and grow, so short strings cost
// one small read. Keep it on the caller's stack: no callbacks, no allocation.
type cstrScanner struct {
	m    *mem.Memory
	a    uint64 // string start
	off  uint64 // offset of the next block
	k    int    // next block size
	done bool
	buf  [scanMaxBlock]byte
}

func newCStrScanner(m *mem.Memory, a uint64) cstrScanner { return cstrScanner{m: m, a: a, k: 64} }

// next returns the next non-empty block and its string offset; ok is false
// once the terminator has been reached.
func (s *cstrScanner) next() (off uint64, b []byte, ok bool) {
	if s.done {
		return 0, nil, false
	}
	b = readBlock(s.m, s.a+s.off, s.buf[:s.k])
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b, s.done = b[:i], true
	}
	off = s.off
	s.off += uint64(len(b))
	s.k = min(2*s.k, scanMaxBlock)
	return off, b, len(b) > 0
}

// cstrLen is strlen on guest memory.
func cstrLen(m *mem.Memory, a uint64) uint64 {
	s := newCStrScanner(m, a)
	for {
		if _, _, ok := s.next(); !ok {
			return s.off
		}
	}
}

// cstrLenN is strnlen on guest memory: the length of the string at a, at
// most n. It reads no byte at or beyond a+n.
func cstrLenN(m *mem.Memory, a, n uint64) uint64 {
	var buf [256]byte
	for off := uint64(0); off < n; {
		b := readBlock(m, a+off, buf[:min(n-off, uint64(len(buf)))])
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return off + uint64(i)
		}
		off += uint64(len(b))
	}
	return n
}

// The compares and searches below follow one rule: they access no byte that
// the plain C loop (one element of a, then the same element of b, stop at the
// first difference, terminator or bound) does not access. Whether a load
// faults is decided per chunk, so a block that stays inside the chunk of its
// first byte in every operand faults exactly when the loop does, at the same
// address. The guest bodies (guestcrt.go) behave the same.

// pairBlock returns how many bytes of a and b, at most n and limit, can be
// read as one block each: neither block crosses a chunk boundary.
func pairBlock(a, b, n, limit uint64) uint64 {
	return min(n, limit, mem.ChunkSize-a&(mem.ChunkSize-1), mem.ChunkSize-b&(mem.ChunkSize-1))
}

// cstrCmp compares the strings at a and b, each cut at its terminator and
// at n bytes: the sign of the first differing byte (unsigned), else of the
// length difference, as bytes.Compare.
func cstrCmp(m *mem.Memory, a, b, n uint64) uint64 {
	var x, y [256]byte
	for n > 0 {
		k := pairBlock(a, b, n, uint64(len(x)))
		m.Read(a, x[:k])
		m.Read(b, y[:k])
		end := bytes.IndexByte(x[:k], 0)
		if end >= 0 {
			k = uint64(end) + 1
		}
		if c := bytes.Compare(x[:k], y[:k]); c != 0 {
			return sign(c)
		}
		if end >= 0 {
			return 0
		}
		a, b, n = a+k, b+k, n-k
	}
	return 0
}

// foldRune decodes the UTF-8 character at a (at most n > 0 bytes) in lower
// case, reading no byte behind it. An invalid byte is RuneError, size 1.
func foldRune(m *mem.Memory, a, n uint64) (rune, uint64) {
	var buf [utf8.UTFMax]byte
	i := 0
	for i < len(buf) && uint64(i) < n {
		buf[i] = m.R8(a + uint64(i))
		i++
		if utf8.FullRune(buf[:i]) {
			break
		}
	}
	r, size := utf8.DecodeRune(buf[:i])
	return unicode.ToLower(r), uint64(size)
}

// cstrCmpFold compares n bytes at a and b, or with str set the strings there
// cut at their terminators and at n bytes, after mapping both to lower case:
// bytes.Compare of their bytes.ToLower. Characters are taken one at a time
// from a, then b (UTF-8 encodings compare like the characters), each read as
// a whole.
func cstrCmpFold(m *mem.Memory, a, b, n uint64, str bool) uint64 {
	var x, y [256]byte
	na, nb := n, n
	for na > 0 && nb > 0 {
		k := pairBlock(a, b, min(na, nb), uint64(len(x)))
		m.Read(a, x[:k])
		m.Read(b, y[:k])
		i := uint64(0)
		for ; i < k && x[i]|y[i] < utf8.RuneSelf; i++ {
			if p, q := lowerB(x[i]), lowerB(y[i]); p != q {
				return sign(int(p) - int(q))
			}
			if str && x[i] == 0 {
				return 0
			}
		}
		a, b, na, nb = a+i, b+i, na-i, nb-i
		if i == k {
			continue
		}
		// a run of character pairs that are not both ASCII
		for na > 0 && nb > 0 {
			p, pn := foldRune(m, a, na)
			q, qn := foldRune(m, b, nb)
			if p != q {
				return sign(int(p) - int(q))
			}
			if str && p == 0 {
				return 0
			}
			a, b, na, nb = a+pn, b+qn, na-pn, nb-qn
			if p < utf8.RuneSelf {
				break
			}
		}
	}
	// at least one operand is used up; its encoding may have been the shorter one
	switch {
	case na > 0 && !(str && m.R8(a) == 0):
		return 1
	case nb > 0 && !(str && m.R8(b) == 0):
		return ^uint64(0)
	}
	return 0
}

// wstrCmp is wcscmp/wcsncmp (fold: without regard to case) on guest memory,
// over at most n units.
func wstrCmp(m *mem.Memory, a, b, n uint64, fold bool) uint64 {
	for i := uint64(0); i < n; i++ {
		x, y := m.R16(a+2*i), m.R16(b+2*i)
		if x != y {
			if fold {
				x, y = lowerW(x), lowerW(y)
			}
			if x != y {
				return sign(int(x) - int(y))
			}
		}
		if x == 0 {
			return 0
		}
	}
	return 0
}

// utf16Char decodes the UTF-16 character at a; a surrogate without its pair
// is RuneError, size 1 (unit).
func utf16Char(m *mem.Memory, a uint64) (rune, uint64) {
	r := rune(m.R16(a))
	if r < 0xD800 || r > 0xDFFF {
		return r, 1
	}
	if r < 0xDC00 {
		if d := utf16.DecodeRune(r, rune(m.R16(a+2))); d != utf8.RuneError {
			return d, 2
		}
	}
	return utf8.RuneError, 1
}

// wstrCmpChars compares the UTF-16 strings at a and b by code points (fold:
// in lower case).
func wstrCmpChars(m *mem.Memory, a, b uint64, fold bool) uint64 {
	for {
		x, xn := utf16Char(m, a)
		y, yn := utf16Char(m, b)
		if fold {
			x, y = unicode.ToLower(x), unicode.ToLower(y)
		}
		if x != y {
			return sign(int(x) - int(y))
		}
		if x == 0 {
			return 0
		}
		a, b = a+2*xn, b+2*yn
	}
}

// cstrChr is strchr: the address of the first ch in the string at a, the
// terminator's address for ch == 0, or 0.
func cstrChr(m *mem.Memory, a uint64, ch byte) uint64 {
	if ch == 0 {
		return a + cstrLen(m, a)
	}
	s := newCStrScanner(m, a)
	for {
		off, b, ok := s.next()
		if !ok {
			return 0
		}
		if i := bytes.IndexByte(b, ch); i >= 0 {
			return a + off + uint64(i)
		}
	}
}

// cstrMapped returns the string at a, appended to s; ok is false if it runs
// into unmapped memory behind its first byte and before its terminator.
func cstrMapped(m *mem.Memory, a uint64, s []byte) (_ []byte, ok bool) {
	for {
		c := m.R8(a)
		if c == 0 {
			return s, true
		}
		s = append(s, c)
		if a++; a&(mem.ChunkSize-1) == 0 && !m.CanAccess(a, 1) {
			return nil, false
		}
	}
}

// cstrStr is strstr: the address of the first occurrence of the string at
// sub in the string at a, or 0. The loop it stands for reads sub lazily, only
// as far as some position of a matches it.
func cstrStr(m *mem.Memory, a, sub uint64) uint64 {
	var stack [64]byte
	needle, ok := cstrMapped(m, sub, stack[:0])
	if !ok {
		return cstrStrWalk(m, a, sub)
	}
	if len(needle) == 0 {
		return a
	}
	// window keeps the last len(needle)-1 bytes of the previous blocks so a
	// match straddling two blocks is found.
	var window []byte
	base := uint64(0) // string offset of window[0]
	s := newCStrScanner(m, a)
	for {
		_, b, ok := s.next()
		if !ok {
			return 0
		}
		window = append(window, b...)
		if i := bytes.Index(window, needle); i >= 0 {
			return a + base + uint64(i)
		}
		if keep := len(needle) - 1; len(window) > keep {
			drop := len(window) - keep
			base += uint64(drop)
			window = append(window[:0], window[drop:]...)
		}
	}
}

// cstrStrWalk is the plain strstr loop, for a string at sub that is not
// mapped up to its terminator.
func cstrStrWalk(m *mem.Memory, a, sub uint64) uint64 {
	first := m.R8(sub)
	for ; ; a++ {
		c := m.R8(a)
		if c == 0 {
			return 0
		}
		if c != first {
			continue
		}
		for i := uint64(1); ; i++ {
			w := m.R8(sub + i)
			if w == 0 {
				return a
			}
			if m.R8(a+i) != w {
				break
			}
		}
	}
}

// wstrStr is wcsstr: the address of the first occurrence of the string at
// sub in the string at a, or 0.
func wstrStr(m *mem.Memory, a, sub uint64) uint64 {
	first := m.R16(sub)
	if first == 0 {
		return a
	}
	for ; ; a += 2 {
		c := m.R16(a)
		if c == 0 {
			return 0
		}
		if c != first {
			continue
		}
		for i := uint64(2); ; i += 2 {
			w := m.R16(sub + i)
			if w == 0 {
				return a
			}
			if m.R16(a+i) != w {
				break
			}
		}
	}
}

// cstrSpan returns the length of the prefix of the string at a that consists
// of bytes in set (in true: strspn) or not in set (in false: strcspn), and
// whether a byte of the string ended it (not the terminator).
func cstrSpan(m *mem.Memory, a uint64, set []byte, in bool) (n uint64, stopped bool) {
	var buf [256]byte
	for {
		b := readBlock(m, a+n, buf[:])
		for _, c := range b {
			if c == 0 {
				return n, false
			}
			if (bytes.IndexByte(set, c) >= 0) != in {
				return n, true
			}
			n++
		}
	}
}

// wstrHas reports whether the string at set contains the unit x (not 0).
func wstrHas(m *mem.Memory, set uint64, x uint16) bool {
	for ; ; set += 2 {
		switch m.R16(set) {
		case 0:
			return false
		case x:
			return true
		}
	}
}

// wstrSpan is cstrSpan for UTF-16 strings, in units; the string at set is
// read only as far as each unit needs.
func wstrSpan(m *mem.Memory, a, set uint64, in bool) (n uint64, stopped bool) {
	for ; ; n++ {
		c := m.R16(a + 2*n)
		if c == 0 {
			return n, false
		}
		if wstrHas(m, set, c) != in {
			return n, true
		}
	}
}

// wstrUnitsN returns the units of the string at a, at most n.
func wstrUnitsN(m *mem.Memory, a, n uint64) []uint16 {
	var out []uint16
	for i := uint64(0); i < n; i++ {
		v := m.R16(a + 2*i)
		if v == 0 {
			break
		}
		out = append(out, v)
	}
	return out
}

// isNumTokenByte reports whether b can occur in a number accepted by
// strtol/strtoul/strtod (digits and letters of any base, sign, radix point,
// the "nan(...)" parentheses and the '_' of its n-char-sequence).
func isNumTokenByte(b byte) bool {
	switch {
	case b >= '0' && b <= '9', b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z':
		return true
	}
	return b == '+' || b == '-' || b == '.' || b == '(' || b == ')' || b == '_'
}

func isCSpace(b byte) bool { return b == ' ' || b >= 9 && b <= 13 }

// numToken returns the part of the guest string at p that a numeric
// conversion can examine: the leading white space and the following run of
// isNumTokenByte characters. The parsers stop at the first other byte just as
// at the terminator, so parsing the token is the same as parsing the whole
// string, and the token is bounded by the number's own length. For a wide
// string every UTF-16 unit maps to one byte (non-ASCII units to 0xFF, which
// no parser accepts), keeping offsets in units. dst is the initial buffer.
func numToken(m *mem.Memory, p uint64, wide bool, dst []byte) []byte {
	out := dst[:0]
	leading := true
	accept := func(c byte) bool {
		switch {
		case leading && isCSpace(c):
		case isNumTokenByte(c):
			leading = false
		default:
			return false
		}
		out = append(out, c)
		return true
	}
	if !wide {
		s := newCStrScanner(m, p)
		for {
			_, b, ok := s.next()
			if !ok {
				return out
			}
			for _, c := range b {
				if !accept(c) {
					return out
				}
			}
		}
	}
	var buf [256]byte
	for a := p; ; {
		var b []byte
		if mem.ChunkSize-a&(mem.ChunkSize-1) < 2 { // unit straddles two chunks
			binary.LittleEndian.PutUint16(buf[:2], m.R16(a))
			b = buf[:2]
		} else {
			b = readBlock(m, a, buf[:])
			b = b[:len(b)&^1]
		}
		for i := 0; i < len(b); i += 2 {
			u := binary.LittleEndian.Uint16(b[i:])
			c := byte(0xFF)
			if u < 0x80 {
				c = byte(u)
			}
			if u == 0 || !accept(c) {
				return out
			}
		}
		a += uint64(len(b))
	}
}

// strtoXAt implements strtol/strtoul/strtoll/strtoull and their wide forms
// for the string at p, storing the end pointer through ep (if non-zero).
func (e *Emu) strtoXAt(p, ep uint64, base int, unsigned, b64, wide bool) uint64 {
	if ep != 0 {
		e.Mem.W64(ep, p)
	}
	if p == 0 || base != 0 && (base < 2 || base > 36) {
		e.invalidParameter()
		return 0
	}
	var stack [64]byte
	v, n, ovf := strtoint(numToken(e.Mem, p, wide, stack[:]), base, unsigned, b64)
	if ovf {
		e.crt.setErrno(erange)
	}
	if ep != 0 && n > 0 {
		e.Mem.W64(ep, p+uint64(n)*uint64(1+boolInt(wide)))
	}
	return v
}

// atoX implements atoi/atol/atoll/_atoi64 and their wide forms: strtol in
// base 10 without an end pointer (errno is still set on overflow).
func (e *Emu) atoX(b64, wide bool) uint64 {
	return e.strtoXAt(e.Arg(0), 0, 10, false, b64, wide)
}

// strtodAt implements strtod/strtof and their wide forms for the string at p.
// errno is ERANGE only when a finite number overflows the result type.
func (e *Emu) strtodAt(p, ep uint64, f32, wide bool) uint64 {
	if p == 0 {
		if ep != 0 {
			e.Mem.W64(ep, 0)
		}
		e.invalidParameter()
		return e.RetF(0)
	}
	var stack [64]byte
	tok := numToken(e.Mem, p, wide, stack[:])
	v, n, ok := strtod(tok)
	if !ok {
		n = 0
	}
	if ep != 0 {
		e.Mem.W64(ep, p+uint64(n)*uint64(1+boolInt(wide)))
	}
	// ERANGE (as UCRT): a finite literal that overflows to infinity, or a
	// non-zero one that underflows to zero, in the result type. Denormal
	// results are not an error.
	finite := ok && !isInfLiteral(tok)
	if f32 && finite {
		v, _ = parseCFloatBits(string(bytes.TrimLeft(tok[:n], " \t\n\v\f\r")), 32)
	}
	if finite && (math.IsInf(v, 0) || v == 0 && hasNonzeroMantissa(tok[:n])) {
		e.crt.setErrno(erange)
	}
	if f32 {
		return e.RetF32(float32(v))
	}
	return e.RetF(v)
}

// hasNonzeroMantissa reports whether the decimal or hex floating literal in
// tok (as consumed by strtod) has a non-zero digit before its exponent.
func hasNonzeroMantissa(tok []byte) bool {
	s := bytes.TrimLeft(tok, " \t\n\v\f\r+-")
	exp := byte('e')
	if len(s) > 1 && s[0] == '0' && s[1]|0x20 == 'x' {
		s, exp = s[2:], 'p'
	}
	for _, c := range s {
		switch {
		case c|0x20 == exp:
			return false
		case c != '0' && c != '.':
			return true
		}
	}
	return false
}

// isInfLiteral reports whether the number in tok is spelled "inf"/"infinity".
func isInfLiteral(tok []byte) bool {
	s := bytes.TrimLeft(tok, " \t\n\v\f\r")
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	return len(s) > 0 && s[0]|0x20 == 'i'
}

// invalidParameter is the CRT's invalid-parameter path for a builtin given a
// bad argument: errno is EINVAL and the handler installed with
// _set_invalid_parameter_handler runs, after which the caller returns its
// failure value; with no handler the process ends with
// STATUS_INVALID_CRT_PARAMETER, as in _invalid_parameter_noinfo.
func (e *Emu) invalidParameter() {
	e.crt.setErrno(einval)
	if h := e.crt.invalidParamHandler; h != 0 {
		e.CallGuest(h, 0, 0, 0, 0, 0)
		return
	}
	e.crt.invalidParameterExit()
}

// smallMove is the buffer size up to which memmove copies through the stack
// instead of mem.Move's heap buffer.
const smallMove = 512

// memMove is memmove on guest memory (overlap-safe).
func memMove(m *mem.Memory, dst, src, n uint64) {
	if n > smallMove || n == 0 || dst == src {
		m.Move(dst, src, n)
		return
	}
	var buf [smallMove]byte
	m.Read(src, buf[:n])
	m.Write(dst, buf[:n])
}

// memCmp is memcmp on guest memory: the sign of the first differing byte.
func memCmp(m *mem.Memory, a, b, n uint64) uint64 {
	var x, y [256]byte
	for off := uint64(0); off < n; {
		k := pairBlock(a+off, b+off, n-off, uint64(len(x)))
		m.Read(a+off, x[:k])
		m.Read(b+off, y[:k])
		if c := bytes.Compare(x[:k], y[:k]); c != 0 {
			return sign(c)
		}
		off += k
	}
	return 0
}

// memChr is memchr on guest memory.
func memChr(m *mem.Memory, p uint64, ch byte, n uint64) uint64 {
	var buf [256]byte
	for off := uint64(0); off < n; {
		b := readBlock(m, p+off, buf[:min(n-off, uint64(len(buf)))])
		if i := bytes.IndexByte(b, ch); i >= 0 {
			return p + off + uint64(i)
		}
		off += uint64(len(b))
	}
	return 0
}
