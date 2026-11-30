package win

// shlwapi Path* and Str* functions, and the PathCch* family of
// api-ms-win-core-path. The path functions work on strings only; those that
// look at the file system say so.

import (
	"math"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

const maxPath = 260

// ---------------------------------------------------------------------------
// path strings (backslash only, as shlwapi)

// pathRootLen returns the length of p's root: "C:\" "C:" "\" "\\srv\share"
// (with a following backslash not included), 0 for a relative path.
func pathRootLen(p string) int {
	switch {
	case strings.HasPrefix(p, `\\`):
		rest := p[2:]
		i := strings.IndexByte(rest, '\\')
		if i < 0 {
			return len(p)
		}
		j := strings.IndexByte(rest[i+1:], '\\')
		if j < 0 {
			return len(p)
		}
		return 2 + i + 1 + j
	case strings.HasPrefix(p, `\`):
		return 1
	case len(p) >= 2 && p[1] == ':' && isLetter(p[0]):
		if len(p) >= 3 && p[2] == '\\' {
			return 3
		}
		return 2
	}
	return 0
}

func pathIsRoot(p string) bool {
	switch {
	case p == `\`:
		return true
	case len(p) == 3 && isLetter(p[0]) && p[1:] == `:\`:
		return true
	case strings.HasPrefix(p, `\\`):
		// "\\", "\\server", "\\server\share"
		return !strings.HasSuffix(p[2:], `\`) && strings.Count(p[2:], `\`) <= 1 || p == `\\`
	}
	return false
}

// pathCanonicalize resolves "." and ".." components (PathCanonicalize).
func pathCanonicalize(p string) string {
	if p == "" {
		return `\`
	}
	root := pathRootLen(p)
	head, rest := p[:root], p[root:]
	lead := ""
	if strings.HasPrefix(rest, `\`) && strings.HasPrefix(head, `\\`) {
		lead, rest = `\`, rest[1:]
	}
	var out []string
	for _, c := range strings.Split(rest, `\`) {
		switch c {
		case ".", "":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, c)
		}
	}
	s := strings.Join(out, `\`)
	if s != "" && strings.HasSuffix(rest, `\`) {
		s += `\`
	}
	r := head + lead + s
	if r == "" {
		return `\`
	}
	if len(r) == 2 && r[1] == ':' {
		r += `\`
	}
	return r
}

// pathCombine is PathCombine without its length limit.
func pathCombine(dir, file string) string {
	switch {
	case file == "":
		return pathCanonicalize(dir)
	case dir == "" || pathRootLen(file) > 1 && !strings.HasPrefix(file, `\`) || strings.HasPrefix(file, `\\`):
		return pathCanonicalize(file)
	case strings.HasPrefix(file, `\`): // rooted: the root of dir
		r := dir[:pathRootLen(dir)]
		return pathCanonicalize(strings.TrimRight(r, `\`) + file)
	}
	return pathCanonicalize(addBackslash(dir) + file)
}

func addBackslash(p string) string {
	if p == "" || strings.HasSuffix(p, `\`) {
		return p
	}
	return p + `\`
}

// pathFileNameAt is the offset PathFindFileName returns: after the last
// separator that is not the last character.
func pathFileNameAt(p string) int {
	at := 0
	for i := 0; i+1 < len(p); i++ {
		if (p[i] == '\\' || p[i] == ':' || p[i] == '/') && p[i+1] != '\\' && p[i+1] != '/' {
			at = i + 1
		}
	}
	return at
}

// pathExtAt is the offset PathFindExtension returns (len(p) if none): the
// last dot after the last backslash and not followed by a space.
func pathExtAt(p string) int {
	at := len(p)
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\', ' ':
			at = len(p)
		case '.':
			at = i
		}
	}
	return at
}

// pathRemoveFileSpec removes the trailing file name; ok reports whether
// anything was removed.
func pathRemoveFileSpec(p string) (string, bool) {
	root := pathRootLen(p)
	i := strings.LastIndexByte(p, '\\')
	if i < root {
		return p[:root], root < len(p)
	}
	r := p[:i]
	return r, r != p
}

func pathQuote(p string) string {
	if strings.Contains(p, " ") {
		return `"` + p + `"`
	}
	return p
}

func pathUnquote(p string) (string, bool) {
	if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
		return p[1 : len(p)-1], true
	}
	return p, false
}

// pathMatchSpec matches a file name against wildcards (* and ?), several
// separated by semicolons.
func pathMatchSpec(p, spec string) bool {
	if spec == "*.*" {
		return true
	}
	for _, s := range strings.Split(spec, ";") {
		if globMatch(strings.ToLower(strings.TrimLeft(s, " ")), strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func globMatch(pat, s string) bool {
	p, r := []rune(pat), []rune(s)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(r) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == r[si]):
			pi++
			si++
		case star >= 0:
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// argsAt is the offset PathGetArgs returns: after the first space outside
// quotes.
func argsAt(p string) int {
	q := false
	for i := 0; i < len(p); i++ {
		switch {
		case p[i] == '"':
			q = !q
		case p[i] == ' ' && !q:
			for i < len(p) && p[i] == ' ' {
				i++
			}
			return i
		}
	}
	return len(p)
}

// pathRelativeTo is PathRelativePathTo.
func pathRelativeTo(from string, fromDir bool, to string, toDir bool) (string, bool) {
	if !fromDir {
		from, _ = pathRemoveFileSpec(from)
	}
	a, b := strings.Split(strings.TrimRight(from, `\`), `\`), strings.Split(strings.TrimRight(to, `\`), `\`)
	n := 0
	for n < len(a) && n < len(b) && strings.EqualFold(a[n], b[n]) {
		n++
	}
	if n == 0 {
		return "", false
	}
	var out []string
	if n == len(a) {
		out = append(out, ".")
	}
	for range len(a) - n {
		out = append(out, "..")
	}
	out = append(out, b[n:]...)
	return strings.Join(out, `\`), true
}

// ---------------------------------------------------------------------------
// registration helpers

// shAW registers an A and a W form; f gets an accessor for the string type.
func shAW(name string, f func(e *Emu, w bool) uint64) { regAW("shlwapi.dll", name, f) }

// strAddr returns the address of character (byte of the UTF-8 form) off of
// the string s at a.
func (e *Emu) strAddr(w bool, a uint64, s string, off int) uint64 {
	if w {
		return a + 2*uint64(len(utf16.Encode([]rune(s[:off]))))
	}
	return a + uint64(off)
}

// setPath writes s over the path buffer at a (MAX_PATH characters).
func (e *Emu) setPath(w bool, a uint64, s string) bool {
	if strLen(s, w) >= maxPath {
		return false
	}
	e.writeStr(w, a, s)
	return true
}

// strUnits returns the string at a as UTF-16 (w) or bytes widened to
// uint16, for functions that count characters.
func (e *Emu) strUnits(w bool, a uint64) []uint16 {
	if w {
		return e.Mem.WStrUnits(a)
	}
	b := e.Mem.CStrBytes(a)
	u := make([]uint16, len(b))
	for i, c := range b {
		u[i] = uint16(c)
	}
	return u
}

func unitAddr(w bool, a uint64, i int) uint64 { return a + uint64(charSize(w, uint32(i))) }

func foldUnit(w bool, c uint16) uint16 {
	if w || c < 0x80 {
		return uint16(unicode.ToLower(rune(c)))
	}
	return c
}

func cmpUnits(a, b []uint16, n int, fold bool, w bool) int {
	for i := 0; n < 0 || i < n; i++ {
		var x, y uint16
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if fold {
			x, y = foldUnit(w, x), foldUnit(w, y)
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
		if x == 0 {
			return 0
		}
	}
	return 0
}

// parseStrToInt is StrToIntEx: decimal, or with hex also 0x...
func parseStrToInt(s string, hex bool) (int64, bool) {
	s = strings.TrimLeft(s, " \t\r\n\v\f")
	neg := false
	if strings.HasPrefix(s, "-") {
		neg, s = true, s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	if hex && len(s) > 1 && s[0] == '0' && s[1]|0x20 == 'x' {
		var v uint64
		n := 0
		for _, c := range []byte(s[2:]) {
			d := strings.IndexByte("0123456789abcdef", c|0x20)
			if c >= '0' && c <= '9' {
				d = int(c - '0')
			}
			if d < 0 {
				break
			}
			v = v<<4 | uint64(d)
			n++
		}
		return int64(v), n > 0 // the sign is ignored for hexadecimal
	}
	var v int64
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + int64(c-'0')
		n++
	}
	if neg {
		v = -v
	}
	return v, n > 0
}

// formatByteSize is StrFormatByteSize: "532 bytes", "1.29 KB", ...
func formatByteSize(n uint64) string {
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " bytes"
	}
	units := []string{"KB", "MB", "GB", "TB", "PB", "EB"}
	v := float64(n)
	i := -1
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if v >= 1000 && i < len(units)-1 { // three significant digits
		v /= 1024
		i++
	}
	prec := 2
	if v >= 100 {
		prec = 0
	} else if v >= 10 {
		prec = 1
	}
	p := math.Pow10(prec)
	return strconv.FormatFloat(math.Trunc(v*p)/p, 'f', prec, 64) + " " + units[i]
}

// ---------------------------------------------------------------------------
// PathCch

const (
	sOK                 = 0
	sFalse              = 1
	eInsufficientBuffer = 0x8007007A
	ePathTooLong        = 0x800700CE
	pathAllowLong       = 0x1
)

// cchSkipRoot returns the length of p's root including its backslash, or -1.
func cchSkipRoot(p string) int {
	up := strings.ToUpper(p)
	switch {
	case strings.HasPrefix(up, `\\?\UNC\`):
		return uncRoot(p, 8)
	case strings.HasPrefix(p, `\\?\`) && len(p) >= 6 && p[5] == ':':
		if len(p) >= 7 && p[6] == '\\' {
			return 7
		}
		return 6
	case strings.HasPrefix(up, `\\?\VOLUME{`):
		i := strings.IndexByte(p, '}')
		if i < 0 {
			return -1
		}
		if i+1 < len(p) && p[i+1] == '\\' {
			i++
		}
		return i + 1
	case strings.HasPrefix(p, `\\`):
		return uncRoot(p, 2)
	case strings.HasPrefix(p, `\`):
		return 1
	case len(p) >= 2 && p[1] == ':' && isLetter(p[0]):
		if len(p) >= 3 && p[2] == '\\' {
			return 3
		}
		return 2
	}
	return -1
}

func uncRoot(p string, at int) int {
	for range 2 {
		i := strings.IndexByte(p[at:], '\\')
		if i < 0 {
			return len(p)
		}
		at += i + 1
	}
	return at
}

func cchCanonicalize(p string) string {
	if p == "" {
		return `\`
	}
	// \\?\C:\x -> C:\x and \\?\UNC\a\b -> \\a\b when the result is short
	if strings.HasPrefix(p, `\\?\`) && len(p) < maxPath {
		if len(p) >= 6 && p[5] == ':' {
			p = p[4:]
		} else if strings.HasPrefix(strings.ToUpper(p), `\\?\UNC\`) {
			p = `\\` + p[8:]
		}
	}
	n := max(cchSkipRoot(p), 0)
	head, rest := p[:n], p[n:]
	var out []string
	parts := strings.Split(rest, `\`)
	for i, c := range parts {
		last := i == len(parts)-1
		switch {
		case c == ".":
		case c == "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case c == "" && last:
			if len(out) > 0 && i > 0 && parts[i-1] != "." && parts[i-1] != ".." {
				out = append(out, "")
			}
		default:
			// trailing dots are removed, unless after an asterisk
			if last {
				for strings.HasSuffix(c, ".") && !strings.HasSuffix(c, "*.") {
					c = strings.TrimSuffix(c, ".")
				}
			}
			out = append(out, c)
		}
	}
	r := head + strings.Join(out, `\`)
	if r == "" {
		return `\`
	}
	if len(r) == 2 && r[1] == ':' {
		r += `\`
	}
	return r
}

func cchCombine(dir, file string) string {
	switch {
	case file == "":
		return cchCanonicalize(dir)
	case dir == "", strings.HasPrefix(file, `\\`), len(file) >= 2 && file[1] == ':':
		return cchCanonicalize(file)
	case strings.HasPrefix(file, `\`):
		n := max(cchSkipRoot(dir), 0)
		return cchCanonicalize(strings.TrimSuffix(dir[:n], `\`) + file)
	}
	return cchCanonicalize(addBackslash(dir) + file)
}

// cchPut stores the result of a PathCch function in a buffer of n characters.
func (e *Emu) cchPut(buf, n uint64, s string, flags uint32) uint64 {
	if buf == 0 || n == 0 || n > 0x8000 {
		return eInvalidArg
	}
	l := uint64(strLen(s, true))
	if flags&pathAllowLong == 0 && l >= maxPath {
		e.Mem.W16(buf, 0)
		return ePathTooLong
	}
	if l >= n {
		e.Mem.W16(buf, 0)
		return eInsufficientBuffer
	}
	e.Mem.WriteWStr(buf, s)
	return sOK
}

func init() {
	// ---- Path* ----
	sh := "shlwapi.dll"
	shAW("PathCombine", func(e *Emu, w bool) uint64 {
		out := e.Arg(0)
		if e.Arg(1) == 0 && e.Arg(2) == 0 {
			if out != 0 {
				e.writeStr(w, out, "")
			}
			return 0
		}
		if !e.setPath(w, out, pathCombine(e.strArg(1, w), e.strArg(2, w))) {
			e.writeStr(w, out, "")
			return 0
		}
		return out
	})
	shAW("PathAppend", func(e *Emu, w bool) uint64 {
		more := e.strArg(1, w)
		if !strings.HasPrefix(more, `\\`) {
			more = strings.TrimLeft(more, `\`) // appended, not rooted
		}
		return b2u(e.setPath(w, e.Arg(0), pathCombine(e.strArg(0, w), more)))
	})
	shAW("PathCanonicalize", func(e *Emu, w bool) uint64 {
		out := e.Arg(0)
		if out == 0 || e.Arg(1) == 0 {
			return e.fail(errInvalidParameter)
		}
		if !e.setPath(w, out, pathCanonicalize(e.strArg(1, w))) {
			e.writeStr(w, out, "")
			return e.fail(206)
		}
		return 1
	})
	shAW("PathAddBackslash", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		r := addBackslash(s)
		if !e.setPath(w, e.Arg(0), r) {
			return 0
		}
		return e.strAddr(w, e.Arg(0), r, len(r))
	})
	shAW("PathRemoveBackslash", func(e *Emu, w bool) uint64 {
		a, s := e.Arg(0), e.strArg(0, w)
		if strings.HasSuffix(s, `\`) && !pathIsRoot(s) {
			r := s[:len(s)-1]
			e.writeStr(w, a, r)
			return e.strAddr(w, a, r, len(r))
		}
		return e.strAddr(w, a, s, max(len(s)-1, 0))
	})
	shAW("PathRemoveFileSpec", func(e *Emu, w bool) uint64 {
		r, ok := pathRemoveFileSpec(e.strArg(0, w))
		if ok {
			e.writeStr(w, e.Arg(0), r)
		}
		return b2u(ok)
	})
	shAW("PathFindFileName", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return e.strAddr(w, e.Arg(0), s, pathFileNameAt(s))
	})
	shAW("PathFindExtension", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return e.strAddr(w, e.Arg(0), s, pathExtAt(s))
	})
	shAW("PathStripPath", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		e.writeStr(w, e.Arg(0), s[pathFileNameAt(s):])
		return 0
	})
	shAW("PathRemoveExtension", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		e.writeStr(w, e.Arg(0), s[:pathExtAt(s)])
		return 0
	})
	shAW("PathRenameExtension", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return b2u(e.setPath(w, e.Arg(0), s[:pathExtAt(s)]+e.strArg(1, w)))
	})
	shAW("PathAddExtension", func(e *Emu, w bool) uint64 {
		s, ext := e.strArg(0, w), ".exe"
		if e.Arg(1) != 0 {
			ext = e.strArg(1, w)
		}
		if pathExtAt(s) < len(s) {
			return 0
		}
		return b2u(e.setPath(w, e.Arg(0), s+ext))
	})
	shAW("PathIsRoot", func(e *Emu, w bool) uint64 { return b2u(pathIsRoot(e.strArg(0, w))) })
	shAW("PathStripToRoot", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		n := pathRootLen(s)
		e.writeStr(w, e.Arg(0), s[:n])
		return b2u(n > 0)
	})
	shAW("PathSkipRoot", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		n := pathRootLen(s)
		if n == 0 || n == 1 && !strings.HasPrefix(s, `\\`) {
			return 0
		}
		if n < len(s) && s[n] == '\\' {
			n++
		}
		return e.strAddr(w, e.Arg(0), s, n)
	})
	shAW("PathIsUNC", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return b2u(strings.HasPrefix(s, `\\`) && !strings.HasPrefix(s, `\\?\`))
	})
	shAW("PathIsRelative", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return b2u(!(strings.HasPrefix(s, `\`) || len(s) > 1 && s[1] == ':'))
	})
	shAW("PathIsFileSpec", func(e *Emu, w bool) uint64 { return b2u(!strings.ContainsAny(e.strArg(0, w), `\:`)) })
	shAW("PathIsPrefix", func(e *Emu, w bool) uint64 {
		pre, s := strings.TrimRight(e.strArg(0, w), `\`), e.strArg(1, w)
		return b2u(len(s) >= len(pre) && strings.EqualFold(s[:len(pre)], pre) && (len(s) == len(pre) || s[len(pre)] == '\\'))
	})
	shAW("PathFileExists", func(e *Emu, w bool) uint64 {
		h := e.fs.toHost(e.strArg(0, w))
		if _, err := os.Stat(h); err != nil || e.Arg(0) == 0 {
			return e.fail(winErrPath(err, h))
		}
		return 1
	})
	shAW("PathIsDirectory", func(e *Emu, w bool) uint64 {
		st, err := os.Stat(e.fs.toHost(e.strArg(0, w)))
		if err != nil || !st.IsDir() || e.Arg(0) == 0 {
			return 0
		}
		return attrDirectory
	})
	shAW("PathIsDirectoryEmpty", func(e *Emu, w bool) uint64 {
		ents, err := os.ReadDir(e.fs.toHost(e.strArg(0, w)))
		return b2u(err == nil && len(ents) == 0)
	})
	shAW("PathQuoteSpaces", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		r := pathQuote(s)
		return b2u(r != s && e.setPath(w, e.Arg(0), r))
	})
	shAW("PathUnquoteSpaces", func(e *Emu, w bool) uint64 {
		r, ok := pathUnquote(e.strArg(0, w))
		if ok {
			e.writeStr(w, e.Arg(0), r)
		}
		return b2u(ok)
	})
	shAW("PathRemoveBlanks", func(e *Emu, w bool) uint64 {
		e.writeStr(w, e.Arg(0), strings.Trim(e.strArg(0, w), " "))
		return 0
	})
	shAW("PathGetArgs", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		return e.strAddr(w, e.Arg(0), s, argsAt(s))
	})
	shAW("PathRemoveArgs", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		e.writeStr(w, e.Arg(0), strings.TrimRight(s[:argsAt(s)], " "))
		return 0
	})
	shAW("PathMatchSpec", func(e *Emu, w bool) uint64 { return b2u(pathMatchSpec(e.strArg(0, w), e.strArg(1, w))) })
	shAW("PathFindNextComponent", func(e *Emu, w bool) uint64 {
		s := e.strArg(0, w)
		if s == "" {
			return 0
		}
		i := strings.IndexByte(s, '\\')
		switch {
		case i < 0:
			i = len(s)
		case i+1 < len(s) && s[i+1] == '\\':
			i += 2
		default:
			i++
		}
		return e.strAddr(w, e.Arg(0), s, i)
	})
	shAW("PathGetDriveNumber", func(e *Emu, w bool) uint64 {
		s := strings.TrimPrefix(e.strArg(0, w), `\\?\`)
		if len(s) > 1 && s[1] == ':' && isLetter(s[0]) {
			return uint64(s[0]|0x20) - 'a'
		}
		return 0xFFFFFFFF
	})
	shAW("PathRelativePathTo", func(e *Emu, w bool) uint64 {
		r, ok := pathRelativeTo(e.strArg(1, w), e.Arg32(2)&attrDirectory != 0, e.strArg(3, w), e.Arg32(4)&attrDirectory != 0)
		return b2u(ok && e.setPath(w, e.Arg(0), r))
	})

	// ---- Str* ----
	search := func(name string, fold, reverse bool) {
		shAW(name, func(e *Emu, w bool) uint64 {
			a := e.Arg(0)
			endP, subArg := uint64(0), 1
			if reverse { // StrRStrI(source, last, search)
				endP, subArg = e.Arg(1), 2
			}
			if a == 0 || e.Arg(subArg) == 0 {
				return 0
			}
			s, sub := e.strUnits(w, a), e.strUnits(w, e.Arg(subArg))
			if len(sub) == 0 {
				return 0
			}
			limit := len(s)
			if endP > a { // matches start before last
				limit = min(limit, int((endP-a)/uint64(charSize(w, 1))))
			}
			at := -1
			for i := 0; i < limit && i+len(sub) <= len(s); i++ {
				if cmpUnits(s[i:], sub, len(sub), fold, w) == 0 {
					at = i
					if !reverse {
						break
					}
				}
			}
			if at < 0 {
				return 0
			}
			return unitAddr(w, a, at)
		})
	}
	search("StrStr", false, false)
	search("StrStrI", true, false)
	search("StrRStrI", true, true)
	for name, fold := range map[string]bool{"StrStrN": false, "StrStrNI": true} {
		reg(sh, name+"W", func(e *Emu) uint64 {
			a := e.Arg(0)
			if a == 0 || e.Arg(1) == 0 {
				return 0
			}
			s, sub := e.strUnits(true, a), e.strUnits(true, e.Arg(1))
			n := min(len(s), int(e.Arg32(2)))
			for i := 0; len(sub) > 0 && i+len(sub) <= n; i++ {
				if cmpUnits(s[i:], sub, len(sub), fold, true) == 0 {
					return unitAddr(true, a, i)
				}
			}
			return 0
		})
	}
	chr := func(name string, fold, reverse bool) {
		shAW(name, func(e *Emu, w bool) uint64 {
			a, c := e.Arg(0), uint16(e.Arg(1))
			var end uint64
			if reverse { // StrRChr(start, end, ch)
				end, c = e.Arg(1), uint16(e.Arg(2))
			}
			if a == 0 {
				return 0
			}
			if !w {
				c &= 0xFF
			}
			if fold {
				c = foldUnit(w, c)
			}
			s := e.strUnits(w, a)
			if end > a {
				s = s[:min(len(s), int((end-a)/uint64(charSize(w, 1))))]
			}
			at := -1
			for i, u := range s {
				if fold {
					u = foldUnit(w, u)
				}
				if u == c {
					at = i
					if !reverse {
						break
					}
				}
			}
			if at < 0 {
				return 0
			}
			return unitAddr(w, a, at)
		})
	}
	chr("StrChr", false, false)
	chr("StrChrI", true, false)
	chr("StrRChr", false, true)
	chr("StrRChrI", true, true)
	compare := func(name string, fold, counted bool) {
		f := func(e *Emu, w bool) uint64 {
			n := -1
			if counted {
				n = int(int32(e.Arg32(2)))
			}
			return uint64(uint32(cmpUnits(e.strUnits(w, e.Arg(0)), e.strUnits(w, e.Arg(1)), n, fold, w)))
		}
		if name == "StrCmp" || name == "StrCmpI" { // W only
			reg(sh, name+"W", func(e *Emu) uint64 { return f(e, true) })
			return
		}
		shAW(name, f)
	}
	compare("StrCmp", false, false)
	compare("StrCmpI", true, false)
	compare("StrCmpN", false, true)
	compare("StrCmpNI", true, true)
	compare("StrCmpC", false, false)
	compare("StrCmpIC", true, false)
	compare("StrCmpNC", false, true)
	compare("StrCmpNIC", true, true)
	span := func(name string, want bool) {
		shAW(name, func(e *Emu, w bool) uint64 {
			s, set := e.strUnits(w, e.Arg(0)), e.strUnits(w, e.Arg(1))
			for i, c := range s {
				in := false
				for _, x := range set {
					in = in || x == c
				}
				if in != want {
					return uint64(i)
				}
			}
			return uint64(len(s))
		})
	}
	span("StrSpn", true)
	span("StrCSpn", false)
	shAW("StrPBrk", func(e *Emu, w bool) uint64 {
		a := e.Arg(0)
		set := e.strUnits(w, e.Arg(1))
		for i, c := range e.strUnits(w, a) {
			for _, x := range set {
				if x == c {
					return unitAddr(w, a, i)
				}
			}
		}
		return 0
	})
	shAW("StrTrim", func(e *Emu, w bool) uint64 {
		s, set := e.strArg(0, w), e.strArg(1, w)
		r := strings.Trim(s, set)
		if r == s || set == "" {
			return 0
		}
		e.writeStr(w, e.Arg(0), r)
		return 1
	})
	shAW("StrDup", func(e *Emu, w bool) uint64 { // freed with LocalFree
		if e.Arg(0) == 0 {
			return 0
		}
		s := e.strArg(0, w)
		a := e.heapAlloc(uint64(charSize(w, strLen(s, w)+1)), false)
		e.writeStr(w, a, s)
		return a
	})
	shAW("StrToInt", func(e *Emu, w bool) uint64 {
		v, _ := parseStrToInt(e.strArg(0, w), false)
		return uint64(uint32(v))
	})
	shAW("StrToIntEx", func(e *Emu, w bool) uint64 {
		v, ok := parseStrToInt(e.strArg(0, w), e.Arg32(1)&1 != 0)
		if e.Arg(2) != 0 {
			e.Mem.W32(e.Arg(2), uint32(v))
		}
		return b2u(ok)
	})
	shAW("StrToInt64Ex", func(e *Emu, w bool) uint64 {
		v, ok := parseStrToInt(e.strArg(0, w), e.Arg32(1)&1 != 0)
		if e.Arg(2) != 0 {
			e.Mem.W64(e.Arg(2), uint64(v))
		}
		return b2u(ok)
	})
	byteSize := func(e *Emu, w bool, v, buf uint64, n uint32) uint64 {
		if buf == 0 || n == 0 {
			return 0
		}
		s := formatByteSize(v)
		e.putFixed(w, buf, int(n), s)
		return buf
	}
	reg(sh, "StrFormatByteSizeW", func(e *Emu) uint64 { return byteSize(e, true, e.Arg(0), e.Arg(1), e.Arg32(2)) })
	reg(sh, "StrFormatByteSize64A", func(e *Emu) uint64 { return byteSize(e, false, e.Arg(0), e.Arg(1), e.Arg32(2)) })
	reg(sh, "StrFormatByteSizeA", func(e *Emu) uint64 {
		return byteSize(e, false, uint64(e.Arg32(0)), e.Arg(1), e.Arg32(2))
	})

	// ---- PathCch* (api-ms-win-core-path) ----
	k := dK32
	canonicalize := func(e *Emu, flags uint32) uint64 {
		if e.Arg(2) == 0 {
			return eInvalidArg
		}
		return e.cchPut(e.Arg(0), e.Arg(1), cchCanonicalize(e.WStr(e.Arg(2))), flags)
	}
	reg(k, "PathCchCanonicalize", func(e *Emu) uint64 { return canonicalize(e, 0) })
	reg(k, "PathCchCanonicalizeEx", func(e *Emu) uint64 { return canonicalize(e, e.Arg32(3)) })
	combine := func(e *Emu, flags uint32) uint64 {
		if e.Arg(2) == 0 && e.Arg(3) == 0 {
			return eInvalidArg
		}
		return e.cchPut(e.Arg(0), e.Arg(1), cchCombine(e.strArg(2, true), e.strArg(3, true)), flags)
	}
	reg(k, "PathCchCombine", func(e *Emu) uint64 { return combine(e, 0) })
	reg(k, "PathCchCombineEx", func(e *Emu) uint64 { return combine(e, e.Arg32(4)) })
	appendPath := func(e *Emu, flags uint32) uint64 {
		if e.Arg(0) == 0 {
			return eInvalidArg
		}
		more := e.strArg(2, true)
		if !strings.HasPrefix(more, `\\`) {
			more = strings.TrimPrefix(more, `\`)
		}
		s := cchCombine(e.strArg(0, true), more)
		if uint64(strLen(s, true)) >= e.Arg(1) {
			return eInsufficientBuffer
		}
		return e.cchPut(e.Arg(0), e.Arg(1), s, flags)
	}
	reg(k, "PathCchAppend", func(e *Emu) uint64 { return appendPath(e, 0) })
	reg(k, "PathCchAppendEx", func(e *Emu) uint64 { return appendPath(e, e.Arg32(3)) })
	reg(k, "PathCchSkipRoot", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		n := cchSkipRoot(p)
		if n < 0 || e.Arg(0) == 0 || e.Arg(1) == 0 {
			return eInvalidArg
		}
		e.Mem.W64(e.Arg(1), e.strAddr(true, e.Arg(0), p, n))
		return sOK
	})
	reg(k, "PathCchIsRoot", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		n := cchSkipRoot(p)
		return b2u(n == len(p) && n > 0 && !(len(p) == 2 && p[1] == ':'))
	})
	reg(k, "PathCchRemoveFileSpec", func(e *Emu) uint64 {
		if e.Arg(0) == 0 || e.Arg(1) == 0 {
			return eInvalidArg
		}
		p := e.strArg(0, true)
		root := max(cchSkipRoot(p), 0)
		i := strings.LastIndexByte(p, '\\')
		r := p[:root]
		if i >= root {
			r = p[:i]
		}
		if r == p {
			return sFalse
		}
		e.Mem.WriteWStr(e.Arg(0), r)
		return sOK
	})
	reg(k, "PathCchStripToRoot", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		n := cchSkipRoot(p)
		if n < 0 {
			return eInvalidArg
		}
		if n == len(p) {
			return sFalse
		}
		e.Mem.WriteWStr(e.Arg(0), p[:n])
		return sOK
	})
	reg(k, "PathCchAddBackslash", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		if strings.HasSuffix(p, `\`) {
			return sFalse
		}
		if uint64(strLen(p, true))+2 > e.Arg(1) {
			return eInsufficientBuffer
		}
		e.Mem.WriteWStr(e.Arg(0), p+`\`)
		return sOK
	})
	reg(k, "PathCchRemoveBackslash", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		if !strings.HasSuffix(p, `\`) || cchSkipRoot(p) == len(p) {
			return sFalse
		}
		e.Mem.WriteWStr(e.Arg(0), p[:len(p)-1])
		return sOK
	})
	cchExt := func(p string) int {
		i := strings.LastIndexAny(p, `.\ `)
		if i < 0 || p[i] != '.' {
			return len(p)
		}
		return i
	}
	reg(k, "PathCchFindExtension", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		if e.Arg(0) == 0 || e.Arg(2) == 0 || uint64(strLen(p, true)) >= e.Arg(1) {
			return eInvalidArg
		}
		e.Mem.W64(e.Arg(2), e.strAddr(true, e.Arg(0), p, cchExt(p)))
		return sOK
	})
	reg(k, "PathCchRemoveExtension", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		i := cchExt(p)
		if i == len(p) {
			return sFalse
		}
		e.Mem.WriteWStr(e.Arg(0), p[:i])
		return sOK
	})
	setExt := func(e *Emu, replace bool) uint64 {
		p, ext := e.strArg(0, true), e.strArg(2, true)
		if strings.ContainsAny(strings.TrimPrefix(ext, "."), `.\ `) {
			return eInvalidArg
		}
		if ext != "" && !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		i := cchExt(p)
		if i < len(p) && !replace {
			return sFalse
		}
		r := p[:i] + ext
		if uint64(strLen(r, true)) >= e.Arg(1) {
			return eInsufficientBuffer
		}
		e.Mem.WriteWStr(e.Arg(0), r)
		return sOK
	}
	reg(k, "PathCchAddExtension", func(e *Emu) uint64 { return setExt(e, false) })
	reg(k, "PathCchRenameExtension", func(e *Emu) uint64 { return setExt(e, true) })
}
