package win

import (
	"fmt"
	"strings"
	"testing"
)

// describe renders records compactly: d/u for key down/up, then vk, scan,
// character and state.
func describe(recs []inRec) string {
	var out []string
	for _, r := range recs {
		switch r.kind() {
		case keyEvent:
			k := "u"
			if r.down() {
				k = "d"
			}
			out = append(out, fmt.Sprintf("%s%02x/%02x/%04x/%x", k, uint16(r[10])|uint16(r[11])<<8, r.scan(), r.char(), r.state()))
		case focusEvent:
			out = append(out, fmt.Sprintf("focus%d", r[4]))
		case resizeEvent:
			out = append(out, fmt.Sprintf("size%dx%d", uint16(r[4])|uint16(r[5])<<8, uint16(r[6])|uint16(r[7])<<8))
		}
	}
	return strings.Join(out, " ")
}

// TestDecodeKey checks the first key of each input: the key down record (the
// key up record is the same) and the number of bytes taken.
func TestDecodeKey(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
	}{
		{"a", "41/1e/0061/0"}, {"A", "41/1e/0041/10"}, {"1", "31/02/0031/0"}, {"!", "31/02/0021/10"},
		{"0", "30/0b/0030/0"}, {")", "30/0b/0029/10"}, {"=", "bb/0d/003d/0"}, {"_", "bd/0c/005f/10"},
		{";", "ba/27/003b/0"}, {`"`, "de/28/0022/10"}, {"~", "c0/29/007e/10"}, {`\`, "dc/2b/005c/0"}, {"?", "bf/35/003f/10"},
		{" ", "20/39/0020/0"}, {"\t", "09/0f/0009/0"}, {"\r", "0d/1c/000d/0"}, {"\n", "0d/1c/000d/0"},
		{"\x7f", "08/0e/0008/0"}, {"\x03", "43/2e/0003/8"}, {"\x1a", "5a/2c/001a/8"}, {"\x1c", "dc/2b/001c/8"}, {"\x00", "20/39/0020/8"},
		{"\x1b[A", "26/48/0000/100"}, {"\x1b[B", "28/50/0000/100"}, {"\x1b[C", "27/4d/0000/100"}, {"\x1b[D", "25/4b/0000/100"},
		{"\x1bOA", "26/48/0000/100"}, {"\x1b[H", "24/47/0000/100"}, {"\x1b[F", "23/4f/0000/100"},
		{"\x1b[1~", "24/47/0000/100"}, {"\x1b[4~", "23/4f/0000/100"}, {"\x1b[5~", "21/49/0000/100"}, {"\x1b[6~", "22/51/0000/100"},
		{"\x1b[2~", "2d/52/0000/100"}, {"\x1b[3~", "2e/53/0000/100"},
		{"\x1bOP", "70/3b/0000/0"}, {"\x1bOS", "73/3e/0000/0"}, {"\x1b[11~", "70/3b/0000/0"}, {"\x1b[[A", "70/3b/0000/0"}, {"\x1b[[E", "74/3f/0000/0"},
		{"\x1b[15~", "74/3f/0000/0"}, {"\x1b[17~", "75/40/0000/0"}, {"\x1b[21~", "79/44/0000/0"}, {"\x1b[23~", "7a/57/0000/0"}, {"\x1b[24~", "7b/58/0000/0"},
		{"\x1b[1;2A", "26/48/0000/110"}, {"\x1b[1;5C", "27/4d/0000/108"}, {"\x1b[1;3D", "25/4b/0000/102"}, {"\x1b[1;8H", "24/47/0000/11a"},
		{"\x1b[3;5~", "2e/53/0000/108"}, {"\x1b[1;2P", "70/3b/0000/10"}, {"\x1b[24;6~", "7b/58/0000/18"}, {"\x1b[Z", "09/0f/0009/10"},
		{"\x1bx", "58/2d/0078/2"}, {"\x1bX", "58/2d/0058/12"}, {"\x1b\r", "0d/1c/000d/2"}, {"\x1b\x7f", "08/0e/0008/2"},
		{"é", "00/00/00e9/0"}, {"€", "00/00/20ac/0"}, {"\x1bé", "00/00/00e9/2"},
	} {
		recs, n := decodeKey([]byte(c.in+"z"), false, false)
		if got := describe(recs); n != len(c.in) || got != "d"+c.want+" u"+c.want {
			t.Errorf("%q: %d bytes, %s; want %s", c.in, n, got, c.want)
		}
		// a sequence that arrives byte by byte is not decided early
		for i := 1; i < len(c.in); i++ {
			if recs, n := decodeKey([]byte(c.in[:i]), false, false); n != 0 {
				t.Errorf("%q: prefix %q decoded to %s", c.in, c.in[:i], describe(recs))
			}
		}
	}
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"\x1b", 1, "d1b/01/001b/0 u1b/01/001b/0"},                                  // the key itself
		{"\x1b[", 2, "ddb/1a/005b/2 udb/1a/005b/2"},                                 // Alt+[
		{"\x1bO", 2, "d4f/18/004f/12 u4f/18/004f/12"},                               // Alt+Shift+O
		{"\x1b\x1b[A", 1, "d1b/01/001b/0 u1b/01/001b/0"},                            // Esc, then a key
		{"\x1b[12;40R", 1, "d1b/01/001b/0 u1b/01/001b/0"},                           // a report is no key: characters
		{"\x1b[?1;2c", 1, "d1b/01/001b/0 u1b/01/001b/0"},                            //
		{"\x1b[1;5", 1, "d1b/01/001b/0 u1b/01/001b/0"},                              // cut off
		{"\x1b[I", 3, "focus1"},                                                     //
		{"\x1b[O", 3, "focus0"},                                                     //
		{"😀", 4, "d00/00/d83d/0 u00/00/d83d/0 d00/00/de00/0 u00/00/de00/0"},         //
		{"\xff", 1, "d00/00/fffd/0 u00/00/fffd/0"},                                  //
		{"\xe2\x82", 1, "d00/00/fffd/0 u00/00/fffd/0"},                              //
		{"\x1b[" + strings.Repeat("1", 40) + "A", 1, "d1b/01/001b/0 u1b/01/001b/0"}, // too long
		{"\x1b[99~", 1, "d1b/01/001b/0 u1b/01/001b/0"},                              // unknown
	} {
		recs, n := decodeKey([]byte(c.in), true, false)
		if got := describe(recs); n != c.n || got != c.want {
			t.Errorf("%q at the end: %d bytes, %s; want %d, %s", c.in, n, got, c.n, c.want)
		}
	}
	// ENABLE_VIRTUAL_TERMINAL_INPUT: characters
	if recs, n := decodeKey([]byte("\x1b[A"), false, true); n != 1 || recs[0].char() != 0x1B {
		t.Errorf("virtual terminal input: %d, %s", n, describe(recs))
	}
}

func TestGetchCode(t *testing.T) {
	for in, want := range map[string]string{
		"a": "61", "\x1b[A": "e0 48", "\x1b[1;5C": "e0 74", "\x1b[3~": "e0 53", "\x1bOP": "0 3b", "\x1b[1;2P": "0 54", "\x1b[11;5~": "0 5e",
		"\x1b[23~": "e0 85", "\x1b[24;2~": "e0 88", "\x1ba": "0 1e", "\x1b1": "0 78", "\x03": "3", "\x1b[5;5~": "e0 84",
	} {
		recs, _ := decodeKey([]byte(in), true, false)
		ch, codes, ok := getchCode(&recs[0])
		got := fmt.Sprintf("%x", ch)
		if ch == 0 {
			got = fmt.Sprintf("%x %x", codes[0], codes[1])
		}
		if _, _, up := getchCode(&recs[1]); !ok || got != want || up {
			t.Errorf("%q: %s (%v), want %s; key up %v", in, got, ok, want, up)
		}
	}
}
