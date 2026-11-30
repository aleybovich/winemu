package win

// Console input records, and the translation of what a terminal sends for a
// key into them (the US keyboard layout gives virtual key and scan codes).

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// inRec is an INPUT_RECORD.
type inRec [20]byte

const (
	keyEvent    = 1
	resizeEvent = 4
	focusEvent  = 0x10
)

// dwControlKeyState
const (
	leftAltPressed  = 0x2
	leftCtrlPressed = 0x8
	shiftPressed    = 0x10
	enhancedKey     = 0x100
)

const (
	vkBack    = 0x08
	vkTab     = 0x09
	vkReturn  = 0x0D
	vkEscape  = 0x1B
	vkSpace   = 0x20
	vkF1      = 0x70
	scanF1    = 0x3B
	scanF11   = 0x57
	scanTab   = 0x0F
	scanSpace = 0x39
)

func (r *inRec) kind() uint16  { return binary.LittleEndian.Uint16(r[0:]) }
func (r *inRec) down() bool    { return binary.LittleEndian.Uint32(r[4:]) != 0 }
func (r *inRec) scan() uint16  { return binary.LittleEndian.Uint16(r[12:]) }
func (r *inRec) char() uint16  { return binary.LittleEndian.Uint16(r[14:]) }
func (r *inRec) state() uint32 { return binary.LittleEndian.Uint32(r[16:]) }

// conKey is a key with the character it produces (0: none).
type conKey struct {
	vk, scan uint16
	ch       rune
	state    uint32
}

func keyRec(k conKey, ch uint16, down bool) (r inRec) {
	binary.LittleEndian.PutUint16(r[0:], keyEvent)
	binary.LittleEndian.PutUint32(r[4:], uint32(b2u(down)))
	binary.LittleEndian.PutUint16(r[8:], 1)
	binary.LittleEndian.PutUint16(r[10:], k.vk)
	binary.LittleEndian.PutUint16(r[12:], k.scan)
	binary.LittleEndian.PutUint16(r[14:], ch)
	binary.LittleEndian.PutUint32(r[16:], k.state)
	return r
}

// press returns the records of k being pressed and released; a character
// outside the BMP is two keys, one per UTF-16 unit.
func (k conKey) press() []inRec {
	if k.ch >= 0x10000 {
		hi, lo := utf16.EncodeRune(k.ch)
		return []inRec{keyRec(k, uint16(hi), true), keyRec(k, uint16(hi), false), keyRec(k, uint16(lo), true), keyRec(k, uint16(lo), false)}
	}
	return []inRec{keyRec(k, uint16(k.ch), true), keyRec(k, uint16(k.ch), false)}
}

func resizeRec(w, h int) (r inRec) {
	binary.LittleEndian.PutUint16(r[0:], resizeEvent)
	binary.LittleEndian.PutUint16(r[4:], uint16(w))
	binary.LittleEndian.PutUint16(r[6:], uint16(h))
	return r
}

func focusRec(on bool) (r inRec) {
	binary.LittleEndian.PutUint16(r[0:], focusEvent)
	binary.LittleEndian.PutUint32(r[4:], uint32(b2u(on)))
	return r
}

// usKeys maps the characters of the US layout to their keys.
var usKeys = func() map[rune]conKey {
	m := map[rune]conKey{}
	row := func(scan uint16, plain, shifted string, vks ...uint16) {
		for i, c := range plain {
			vk := uint16(strings.ToUpper(string(c))[0])
			if vks != nil {
				vk = vks[i]
			}
			m[c] = conKey{vk: vk, scan: scan + uint16(i), ch: c}
			s := rune(shifted[i])
			m[s] = conKey{vk: vk, scan: scan + uint16(i), ch: s, state: shiftPressed}
		}
	}
	row(0x02, "1234567890", "!@#$%^&*()")
	row(0x0C, "-=", "_+", 0xBD, 0xBB)
	row(0x10, "qwertyuiop", "QWERTYUIOP")
	row(0x1A, "[]", "{}", 0xDB, 0xDD)
	row(0x1E, "asdfghjkl", "ASDFGHJKL")
	row(0x27, ";'`", `:"~`, 0xBA, 0xDE, 0xC0)
	row(0x2B, `\`, "|", 0xDC)
	row(0x2C, "zxcvbnm", "ZXCVBNM")
	row(0x33, ",./", "<>?", 0xBC, 0xBE, 0xBF)
	return m
}()

// charKey returns the key that produces the character r a terminal sent.
func charKey(r rune) conKey {
	switch r {
	case '\r', '\n': // a newline typed before the terminal was switched to raw mode is Enter
		return conKey{vk: vkReturn, scan: 0x1C, ch: '\r'}
	case 0x7F, '\b':
		return conKey{vk: vkBack, scan: 0x0E, ch: '\b'}
	case '\t':
		return conKey{vk: vkTab, scan: scanTab, ch: '\t'}
	case 0x1B:
		return conKey{vk: vkEscape, scan: 0x01, ch: 0x1B}
	case ' ':
		return conKey{vk: vkSpace, scan: scanSpace, ch: ' '}
	case 0:
		return conKey{vk: vkSpace, scan: scanSpace, ch: ' ', state: leftCtrlPressed}
	}
	if r < 0x20 { // Ctrl+A .. Ctrl+Z, Ctrl+\ ] ^ _
		base := r + 0x40
		if r <= 26 {
			base = r + 0x60
		}
		k := usKeys[base]
		k.ch, k.state = r, k.state|leftCtrlPressed
		return k
	}
	if k, ok := usKeys[r]; ok {
		return k
	}
	return conKey{ch: r} // not on the keyboard: no key codes
}

var (
	keyUp     = conKey{vk: 0x26, scan: 0x48, state: enhancedKey}
	keyDown   = conKey{vk: 0x28, scan: 0x50, state: enhancedKey}
	keyRight  = conKey{vk: 0x27, scan: 0x4D, state: enhancedKey}
	keyLeft   = conKey{vk: 0x25, scan: 0x4B, state: enhancedKey}
	keyHome   = conKey{vk: 0x24, scan: 0x47, state: enhancedKey}
	keyEnd    = conKey{vk: 0x23, scan: 0x4F, state: enhancedKey}
	keyPgUp   = conKey{vk: 0x21, scan: 0x49, state: enhancedKey}
	keyPgDn   = conKey{vk: 0x22, scan: 0x51, state: enhancedKey}
	keyInsert = conKey{vk: 0x2D, scan: 0x52, state: enhancedKey}
	keyDelete = conKey{vk: 0x2E, scan: 0x53, state: enhancedKey}
	keyClear  = conKey{vk: 0x0C, scan: 0x4C}
)

func fKey(n int) conKey { // F1..F12
	scan := uint16(scanF1 + n - 1)
	if n > 10 {
		scan = uint16(scanF11 + n - 11)
	}
	return conKey{vk: uint16(vkF1 + n - 1), scan: scan}
}

// csiLetters and csiNumbers are the keys of "ESC [ <letter>" (and "ESC O
// <letter>") and "ESC [ <number> ~".
var csiLetters = map[byte]conKey{
	'A': keyUp, 'B': keyDown, 'C': keyRight, 'D': keyLeft, 'E': keyClear, 'F': keyEnd, 'H': keyHome,
	'P': fKey(1), 'Q': fKey(2), 'R': fKey(3), 'S': fKey(4),
}

var csiNumbers = map[int]conKey{
	1: keyHome, 2: keyInsert, 3: keyDelete, 4: keyEnd, 5: keyPgUp, 6: keyPgDn, 7: keyHome, 8: keyEnd,
	11: fKey(1), 12: fKey(2), 13: fKey(3), 14: fKey(4), 15: fKey(5), 17: fKey(6), 18: fKey(7), 19: fKey(8),
	20: fKey(9), 21: fKey(10), 23: fKey(11), 24: fKey(12),
}

// modState is the control key state of an xterm modifier parameter.
func modState(m int) (st uint32) {
	m--
	if m&1 != 0 {
		st |= shiftPressed
	}
	if m&2 != 0 || m&8 != 0 { // Alt, Meta
		st |= leftAltPressed
	}
	if m&4 != 0 {
		st |= leftCtrlPressed
	}
	return st
}

const maxCSI = 32

// decodeKey decodes the first key in what a terminal sent into input
// records and returns how many bytes it took: 0 if b may be the beginning of
// a longer sequence (never with flush, which says that nothing follows). vt
// is ENABLE_VIRTUAL_TERMINAL_INPUT: escape sequences stay characters.
func decodeKey(b []byte, flush, vt bool) ([]inRec, int) {
	if len(b) == 0 {
		return nil, 0
	}
	if b[0] == 0x1B && !vt {
		return decodeEsc(b, flush)
	}
	k, n := decodeChar(b, flush)
	if n == 0 {
		return nil, 0
	}
	return k.press(), n
}

func decodeChar(b []byte, flush bool) (conKey, int) {
	if !flush && !utf8.FullRune(b) {
		return conKey{}, 0
	}
	r, n := utf8.DecodeRune(b)
	return charKey(r), n
}

func decodeEsc(b []byte, flush bool) ([]inRec, int) {
	esc := charKey(0x1B)
	if len(b) == 1 {
		if flush {
			return esc.press(), 1
		}
		return nil, 0
	}
	switch b[1] {
	case '[':
		recs, n, partial := decodeCSI(b)
		if n > 0 {
			return recs, n
		}
		if partial && !flush {
			return nil, 0
		}
		if len(b) > 2 { // not a key: its bytes are characters
			return esc.press(), 1
		}
	case 'O':
		if len(b) == 2 && !flush {
			return nil, 0
		}
		if len(b) > 2 {
			if k, ok := csiLetters[b[2]]; ok {
				return k.press(), 3
			}
		}
	case 0x1B:
		return esc.press(), 1
	}
	k, n := decodeChar(b[1:], flush) // Alt+key
	if n == 0 {
		return nil, 0
	}
	k.state |= leftAltPressed
	return k.press(), 1 + n
}

// decodeCSI decodes an "ESC [" sequence; partial reports that b ends inside
// it, n == 0 otherwise that it is not a key.
func decodeCSI(b []byte) (recs []inRec, n int, partial bool) {
	i := 2
	if i < len(b) && b[i] == '[' { // Linux console: ESC [ [ A..E
		if len(b) == 3 {
			return nil, 0, true
		}
		if c := b[3]; c >= 'A' && c <= 'E' {
			return fKey(int(c-'A') + 1).press(), 4, false
		}
		return nil, 0, false
	}
	params := []int{0}
	for i < len(b) && i < maxCSI && b[i] >= 0x20 && b[i] < 0x40 {
		switch c := b[i]; {
		case c >= '0' && c <= '9':
			p := &params[len(params)-1]
			*p = min(*p*10+int(c-'0'), 1<<20)
		case c == ';':
			params = append(params, 0)
		default:
			params[0] = -1 // a private sequence
		}
		i++
	}
	if i >= len(b) {
		return nil, 0, i < maxCSI
	}
	mod := 1
	if len(params) == 2 {
		mod = max(params[1], 1)
	}
	if params[0] < 0 || len(params) > 2 || mod > 16 {
		return nil, 0, false
	}
	var k conKey
	ok := false
	switch c := b[i]; {
	case c == '~':
		k, ok = csiNumbers[params[0]]
	case c == 'Z' && len(params) == 1: // back tab
		k, ok = charKey('\t'), true
		k.state |= shiftPressed
	case (c == 'I' || c == 'O') && i == 2:
		return []inRec{focusRec(c == 'I')}, 3, false
	case params[0] <= 1:
		k, ok = csiLetters[c]
	}
	if !ok {
		return nil, 0, false
	}
	k.state |= modState(mod)
	return k.press(), i + 1, false
}

// getchCodes are the two codes _getch returns for a key without a character:
// plain, shifted, with Ctrl, with Alt. The first code is 0xE0 for the keys
// of the extended block, else 0.
var getchCodes = map[uint16][4][2]byte{
	0x47: {{0xE0, 71}, {0xE0, 71}, {0xE0, 119}, {0, 151}},      // Home
	0x48: {{0xE0, 72}, {0xE0, 72}, {0xE0, 141}, {0, 152}},      // Up
	0x49: {{0xE0, 73}, {0xE0, 73}, {0xE0, 132}, {0, 153}},      // Page Up
	0x4B: {{0xE0, 75}, {0xE0, 75}, {0xE0, 115}, {0, 155}},      // Left
	0x4D: {{0xE0, 77}, {0xE0, 77}, {0xE0, 116}, {0, 157}},      // Right
	0x4F: {{0xE0, 79}, {0xE0, 79}, {0xE0, 117}, {0, 159}},      // End
	0x50: {{0xE0, 80}, {0xE0, 80}, {0xE0, 145}, {0, 160}},      // Down
	0x51: {{0xE0, 81}, {0xE0, 81}, {0xE0, 118}, {0, 161}},      // Page Down
	0x52: {{0xE0, 82}, {0xE0, 82}, {0xE0, 146}, {0, 162}},      // Insert
	0x53: {{0xE0, 83}, {0xE0, 83}, {0xE0, 147}, {0, 163}},      // Delete
	0x57: {{0xE0, 133}, {0xE0, 135}, {0xE0, 137}, {0xE0, 139}}, // F11
	0x58: {{0xE0, 134}, {0xE0, 136}, {0xE0, 138}, {0xE0, 140}}, // F12
}

// getchCode returns what _getch reports for a key record: a character, or
// two codes; ok is false for a record it ignores.
func getchCode(r *inRec) (ch uint16, codes [2]byte, ok bool) {
	if r.kind() != keyEvent || !r.down() {
		return 0, codes, false
	}
	st, scan := r.state(), r.scan()
	col := 0
	switch {
	case st&3 != 0: // Alt
		col = 3
	case st&0xC != 0: // Ctrl
		col = 2
	case st&shiftPressed != 0:
		col = 1
	}
	if c := r.char(); c != 0 {
		if col == 3 && scan > 0 && scan != scanSpace { // Alt+key: the scan code (the digits have their own)
			if scan >= 0x02 && scan <= 0x0D {
				scan += 118
			}
			return 0, [2]byte{0, byte(scan)}, true
		}
		return c, codes, true
	}
	if scan >= scanF1 && scan < scanF1+10 {
		return 0, [2]byte{0, byte([4]uint16{59, 84, 94, 104}[col] + scan - scanF1)}, true
	}
	t, ok := getchCodes[scan]
	return 0, t[col], ok
}
