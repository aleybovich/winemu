package win

// CRT and lstr* functions next to unmapped memory: they must touch exactly the
// bytes a plain loop touches. Every call is compared with a reference loop
// written over single byte loads (result, or address of the first unmapped
// byte loaded), on every engine, with and without the guest bodies.

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf16"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// edgeEach runs f on a fresh Emu for every engine, with and without bodies.
func edgeEach(t *testing.T, f func(t *testing.T, h *testEmu)) {
	for _, mode := range []string{"0", "1"} {
		for _, eng := range gcEngines(t) {
			t.Run("guestcrt="+mode+"/"+eng.name, func(t *testing.T) {
				t.Setenv("WINEMU_GUESTCRT", mode)
				f(t, gcEmu(t, eng.eng))
			})
		}
	}
}

// edgeCall calls dll!name; fault is the data address of the read access
// violation it raised, or 0.
func (h *testEmu) edgeCall(t *testing.T, dll, name string, args ...uint64) (ret, fault uint64) {
	t.Helper()
	m, err := h.E.LoadDLL(dll)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := h.E.GetExport(m, name, 0, false)
	if !ok {
		t.Fatalf("%s!%s is not exported", dll, name)
	}
	if f := gcFaultRun(t, h, fn, args...); f != nil {
		if f.code != cpu.ExcAccessViolation || len(f.params) != 2 || f.params[0] != 0 || h.E.Mem.Valid(f.params[1]) {
			t.Fatalf("%s%#x: exception %#x, params %#x; want a read access violation at an unmapped address", name, args, f.code, f.params)
		}
		return 0, f.params[1]
	}
	return h.call(dll, name, args...), 0
}

// edgeMem is the reference's view of guest memory: byte loads that stop the
// reference at the first unmapped address.
type edgeMem struct{ m *mem.Memory }

type edgeFault uint64

func (r edgeMem) b(a uint64) int {
	if !r.m.Valid(a) {
		panic(edgeFault(a))
	}
	return int(r.m.R8(a))
}
func (r edgeMem) w(a uint64) int { lo := r.b(a); return lo | r.b(a+1)<<8 }

// el loads the element (byte or unit) i of the string at a.
func (r edgeMem) el(a, i uint64, wide bool) int {
	if wide {
		return r.w(a + 2*i)
	}
	return r.b(a + i)
}

// cmp is the comparison loop; str: a NUL ends it.
func (r edgeMem) cmp(a, b, n uint64, wide, str, fold bool) uint64 {
	for i := uint64(0); i < n; i++ {
		x, y := r.el(a, i, wide), r.el(b, i, wide)
		if fold {
			x, y = int(lowerW(uint16(x))), int(lowerW(uint16(y)))
		}
		if x != y {
			return sign(x - y)
		}
		if str && x == 0 {
			return 0
		}
	}
	return 0
}

func (r edgeMem) str(a, b uint64, wide bool) uint64 {
	w := uint64(1 + boolInt(wide))
	if r.el(b, 0, wide) == 0 {
		return a
	}
	for ; r.el(a, 0, wide) != 0; a += w {
		for i := uint64(0); ; i++ {
			y := r.el(b, i, wide)
			if y == 0 {
				return a
			}
			if r.el(a, i, wide) != y {
				break
			}
		}
	}
	return 0
}

// span: strspn (in) / strcspn (!in) / strpbrk (pbrk). The narrow ones read
// the whole set first, the wide ones search it anew for every unit.
func (r edgeMem) span(a, set uint64, wide, in, pbrk bool) uint64 {
	if !wide {
		for i := uint64(0); r.b(set+i) != 0; i++ {
		}
	}
	for n := uint64(0); ; n++ {
		c := r.el(a, n, wide)
		if c == 0 {
			if pbrk {
				return 0
			}
			return n
		}
		has := false
		for i := uint64(0); !has; i++ {
			s := r.el(set, i, wide)
			if s == 0 {
				break
			}
			has = s == c
		}
		if has != in {
			if pbrk {
				return a + n*uint64(1+boolInt(wide))
			}
			return n
		}
	}
}

func (r edgeMem) chr(p, ch, n uint64) uint64 {
	for i := uint64(0); i < n; i++ {
		if r.b(p+i) == int(ch) {
			return p + i
		}
	}
	return 0
}

type edgeFn struct {
	dll, name string
	wide, n   bool // UTF-16 operands; takes a bound
	ref       func(r edgeMem, a, b, n uint64) uint64
}

func edgeFns() []edgeFn {
	all := ^uint64(0)
	var fns []edgeFn
	cmp := func(dll string, wide, str, fold, bound bool, names ...string) {
		for _, nm := range names {
			fns = append(fns, edgeFn{dll, nm, wide, bound, func(r edgeMem, a, b, n uint64) uint64 {
				if !bound {
					n = all
				}
				return r.cmp(a, b, n, wide, str, fold)
			}})
		}
	}
	cmp(dUcrt, false, true, false, false, "strcmp", "strcoll", "_strcoll_l")
	cmp(dUcrt, false, true, false, true, "strncmp", "_strncoll")
	cmp(dUcrt, false, true, true, false, "_stricmp", "_stricoll_l")
	cmp(dUcrt, false, true, true, true, "_strnicmp", "_strnicoll")
	cmp(dUcrt, false, false, false, true, "memcmp")
	cmp(dVc, false, false, false, true, "memcmp")
	cmp(dUcrt, false, false, true, true, "_memicmp")
	cmp(dUcrt, true, false, false, true, "wmemcmp")
	cmp(dUcrt, true, true, false, false, "wcscmp", "wcscoll", "_wcscoll_l")
	cmp(dUcrt, true, true, true, false, "_wcsicmp", "_wcsicoll")
	cmp(dUcrt, true, true, false, true, "wcsncmp", "_wcsncoll")
	cmp(dUcrt, true, true, true, true, "_wcsnicmp", "_wcsnicoll")
	cmp(dK32, false, true, false, false, "lstrcmpA")
	cmp(dK32, false, true, true, false, "lstrcmpiA")
	cmp(dK32, true, true, false, false, "lstrcmpW")
	cmp(dK32, true, true, true, false, "lstrcmpiW")
	fns = append(fns,
		edgeFn{dUcrt, "strstr", false, false, func(r edgeMem, a, b, n uint64) uint64 { return r.str(a, b, false) }},
		edgeFn{dUcrt, "wcsstr", true, false, func(r edgeMem, a, b, n uint64) uint64 { return r.str(a, b, true) }},
		edgeFn{dUcrt, "memchr", false, true, func(r edgeMem, a, b, n uint64) uint64 { return r.chr(a, b&0xFF, n) }},
		edgeFn{dNt, "RtlCompareMemory", false, true, func(r edgeMem, a, b, n uint64) uint64 {
			for i := uint64(0); i < n; i++ {
				if r.b(a+i) != r.b(b+i) {
					return i
				}
			}
			return n
		}})
	for i, nm := range []string{"strspn", "strcspn", "strpbrk"} {
		for _, wide := range []bool{false, true} {
			if wide {
				nm = "wcs" + nm[3:]
			}
			fns = append(fns, edgeFn{dUcrt, nm, wide, false, func(r edgeMem, a, b, n uint64) uint64 {
				return r.span(a, b, wide, i == 0, i == 2)
			}})
		}
	}
	return fns
}

func TestCRTUnmappedEdge(t *testing.T) {
	edgeEach(t, func(t *testing.T, h *testEmu) {
		a, b := h.arena(0), h.arena(1)
		ref := edgeMem{h.E.Mem}
		rng := rand.New(rand.NewSource(11))
		lens := []uint64{0, 1, 2, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 31, 32, 33, 40}
		faults, rets := 0, 0
		check := func(fn edgeFn, pa, pb, n uint64) {
			args := []uint64{pa, pb, n}
			if fn.name == "memchr" {
				args[1] = 'b'
			}
			if !fn.n {
				args = args[:2]
			}
			want, wantFault := func() (v, f uint64) {
				defer func() {
					if r := recover(); r != nil {
						f = uint64(r.(edgeFault))
					}
				}()
				return fn.ref(ref, pa, args[1], n), 0
			}()
			if got, fault := h.edgeCall(t, fn.dll, fn.name, args...); got != want || fault != wantFault {
				t.Errorf("%s!%s%#x (%q, %q): %#x, fault %#x; want %#x, fault %#x", fn.dll, fn.name, args,
					edgePeek(h, pa), edgePeek(h, pb), got, fault, want, wantFault)
			}
			if wantFault != 0 {
				faults++
			} else {
				rets++
			}
		}
		rounds := 40
		if testing.Short() {
			rounds = 12
		}
		for _, fn := range edgeFns() {
			w := uint64(1 + boolInt(fn.wide))
			for i := range rounds {
				// Strings over a small alphabet, equal up to some position;
				// b's comes in another case now and then.
				la, lb := lens[rng.Intn(len(lens))], lens[rng.Intn(len(lens))]
				if i%4 == 0 {
					lb = la
				}
				sa, sb := edgeText(rng, la), []byte(nil)
				sb = append(append(sb, sa[:min(la, lb)]...), edgeText(rng, lb-min(la, lb))...)
				if lb > 0 && i%3 != 0 {
					copy(sb[rng.Intn(int(lb)):], []byte{"abB\x00"[rng.Intn(4)]})
				}
				if i%5 == 0 {
					sb = bytes.ToUpper(sb)
				}
				if fn.name != "memcmp" && strings.Contains(fn.name, "spn") && lb > 2 {
					sb = sb[:2]
				}
				// a ends at the end of its mapping (flush), b there, in the
				// interior (NUL behind it), or across the chunk boundary inside
				put := func(ar gcArena, s []byte, where int) uint64 {
					ws := s
					if fn.wide {
						ws = nil
						for _, c := range s {
							ws = append(ws, c, 0)
						}
					}
					p := ar.hi - uint64(len(ws))
					switch where {
					case 1:
						p = ar.lo + 0x100 + uint64(i)
						ws = append(ws, 0, 0)
					case 2:
						p = ar.lo + mem.ChunkSize - uint64(len(ws)/2)
						ws = append(ws, 0, 0)
					case 3: // a byte early: a wide unit is torn by the edge
						p++
						ws = ws[:max(len(ws), 1)-1]
					}
					h.write(p, ws)
					return p
				}
				wa, wb := 0, i%4
				if i%8 >= 4 {
					wa, wb = wb, wa
				}
				pa, pb := put(a, sa, wa), put(b, sb, wb)
				if i%10 == 9 {
					pa = a.lo - w // unmapped, followed by mapped memory
				}
				for _, n := range []uint64{0, 1, la, la + 1, 100, 300} {
					if !fn.n && n != 0 {
						break
					}
					check(fn, pa, pb, n)
				}
			}
		}
		if faults < 100 || rets < 100 {
			t.Errorf("%d faulting and %d returning calls", faults, rets)
		}
	})
}

// edgeText returns n characters of a small alphabet.
func edgeText(rng *rand.Rand, n uint64) []byte {
	s := make([]byte, n)
	for i := range s {
		s[i] = "aaaaaAbB"[rng.Intn(8)]
	}
	return s
}

// edgePeek returns up to 16 mapped bytes at a.
func edgePeek(h *testEmu, a uint64) []byte {
	n := uint64(0)
	for n < 16 && h.E.Mem.Valid(a+n) {
		n++
	}
	return h.read(a, int(n))
}

// Bounded copies of a wide string that has no terminator, the bound being its
// length: nothing behind it is read. And two more lazy readers.
func TestWcsBoundedUnmappedEdge(t *testing.T) {
	edgeEach(t, func(t *testing.T, h *testEmu) {
		a := h.arena(0)
		src := a.hi - 8 // "wxyz", no NUL
		units := utf16.Encode([]rune("wxyz"))
		h.E.Mem.WriteUnits(src, units)
		dst := h.alloc(64)
		for _, c := range []struct {
			dll, name string
			args      func(n uint64) []uint64 // n: units to copy
			ret       uint64
		}{
			{dUcrt, "wcsncpy", func(n uint64) []uint64 { return []uint64{dst, src, n} }, dst},
			{dUcrt, "wcsncat", func(n uint64) []uint64 { return []uint64{dst, src, n} }, dst},
			{dUcrt, "wcsncpy_s", func(n uint64) []uint64 { return []uint64{dst, 20, src, n} }, 0},
			{dUcrt, "wcsncat_s", func(n uint64) []uint64 { return []uint64{dst, 20, src, n} }, 0},
			{dK32, "lstrcpynW", func(n uint64) []uint64 { return []uint64{dst, src, n + 1} }, dst},
		} {
			for _, n := range []uint64{2, 4} {
				h.write(dst, make([]byte, 64))
				if got, fault := h.edgeCall(t, c.dll, c.name, c.args(n)...); got != c.ret || fault != 0 || !strings.HasPrefix(h.readWStr(dst), "wxyz"[:n]) {
					t.Errorf("%s of %d units = %#x, fault %#x, %q", c.name, n, got, fault, h.readWStr(dst))
				}
			}
			h.write(dst, make([]byte, 64))
			if _, fault := h.edgeCall(t, c.dll, c.name, c.args(5)...); fault != a.hi {
				t.Errorf("%s past the end: fault %#x, want %#x", c.name, fault, a.hi)
			}
		}
		// _strnset stops at n
		h.write(a.hi-4, []byte("wxyz"))
		if got, fault := h.edgeCall(t, dUcrt, "_strnset", a.hi-4, 'q', 4); got != a.hi-4 || fault != 0 || string(h.read(a.hi-4, 4)) != "qqqq" {
			t.Errorf("_strnset = %#x, fault %#x, %q", got, fault, h.read(a.hi-4, 4))
		}
		if _, fault := h.edgeCall(t, dUcrt, "_strnset", a.hi-4, 'q', 5); fault != a.hi {
			t.Errorf("_strnset past the end: fault %#x", fault)
		}
		// wcstok_s searches the delimiters only as far as it needs
		ctx, delim := h.alloc(8), a.hi-2
		h.w16(delim, ',')
		for _, name := range []string{"wcstok_s", "wcstok"} {
			if got, fault := h.edgeCall(t, dUcrt, name, h.wstr(",,"), delim, ctx); got != 0 || fault != 0 {
				t.Errorf("%s = %#x, fault %#x", name, got, fault)
			}
			if _, fault := h.edgeCall(t, dUcrt, name, h.wstr(",a"), delim, ctx); fault != a.hi {
				t.Errorf("%s past the end of the delimiters: fault %#x", name, fault)
			}
		}
	})
}

// A non-ASCII character is read as a whole, nothing behind it.
func TestStricmpNonASCIIUnmappedEdge(t *testing.T) {
	edgeEach(t, func(t *testing.T, h *testEmu) {
		a := h.arena(0)
		p := a.hi - 5
		h.write(p, []byte("ab€")) // E2 82 AC are the last mapped bytes
		for _, c := range []struct {
			s          string
			n          uint64
			ret, fault uint64
		}{
			{"AB€x", 5, 0, 0},
			{"AB€x", 6, 0, a.hi},
			{"AB₫", 100, 1, 0},
			{"AB₭", 100, ^uint64(0), 0},
			{"ABz", 100, 1, 0},
			{"aé", 100, ^uint64(0), 0},
			{"AB€", 4, 0, 0}, // the bound cuts the character
		} {
			q := h.astr(c.s)
			if got, fault := h.edgeCall(t, dUcrt, "_strnicmp", p, q, c.n); got != c.ret || fault != c.fault {
				t.Errorf("_strnicmp(%q, %d) = %#x, fault %#x; want %#x, fault %#x", c.s, c.n, got, fault, c.ret, c.fault)
			}
			if got, fault := h.edgeCall(t, dUcrt, "_memicmp", q, p, c.n); c.n <= 6 && (got != -c.ret || fault != c.fault) {
				t.Errorf("_memicmp(%q, %d) = %#x, fault %#x; want %#x, fault %#x", c.s, c.n, got, fault, -c.ret, c.fault)
			}
		}
		// wide: a surrogate pair at the end of the mapping
		h.E.Mem.WriteUnits(a.hi-4, utf16.Encode([]rune("\U00010400")))
		for s, want := range map[string]uint64{"x": 1, "�": 1, "\U00010428": ^uint64(0)} {
			if got, fault := h.edgeCall(t, dK32, "lstrcmpW", a.hi-4, h.wstr(s)); got != want || fault != 0 {
				t.Errorf("lstrcmpW(U+10400, %q) = %#x, fault %#x", s, got, fault)
			}
		}
		if _, fault := h.edgeCall(t, dK32, "lstrcmpiW", a.hi-4, h.wstr("\U00010428")); fault != a.hi {
			t.Errorf("lstrcmpiW past the end: fault %#x", fault)
		}
	})
}

// On mapped memory the results are those of copying both operands out and
// comparing (searching) the copies.
func TestCRTStrMatchesCopying(t *testing.T) {
	h := newTestEmu(t)
	r, err := h.E.Mem.Alloc(4*mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "crt copies")
	if err != nil {
		t.Fatal(err)
	}
	m := h.E.Mem
	rng := rand.New(rand.NewSource(3))
	chars := []string{"a", "A", "k", "K", "K", "İ", "i", "é", "É", "\U00010400", "\U00010428", "€", "\xC3", "\x80", "\xFF", "�", "\xE2\x82"}
	gen := func(n int) []byte {
		var s []byte
		for range n {
			s = append(s, chars[rng.Intn(len(chars))]...)
		}
		return s
	}
	check := func(dll, name string, want uint64, args ...uint64) {
		t.Helper()
		if got := h.call(dll, name, args...); got != want {
			t.Errorf("%s(%q, %q, %#x) = %#x, want %#x", name, m.CStrBytes(args[0]), m.CStrBytes(args[1]), args[2:], got, want)
		}
	}
	for i := range 4000 {
		sa := gen(rng.Intn(12))
		sb := append([]byte(nil), sa...)
		switch i % 4 {
		case 0:
			sb = gen(rng.Intn(12))
		case 1:
			sb = append(sb, gen(1)...)
		case 2:
			sb = append(bytes.ToLower(sb), gen(rng.Intn(2))...)
		}
		if i%16 == 0 { // longer than a block
			pad := bytes.Repeat([]byte("pQ"), 100+rng.Intn(60))
			sa, sb = append(pad, sa...), append(bytes.ToUpper(pad), sb...)
		}
		a := r.Base + mem.ChunkSize - uint64(rng.Intn(20))
		b := r.Base + 3*mem.ChunkSize - uint64(rng.Intn(20))
		h.write(a, append(sa, 0))
		h.write(b, append(sb, 0))
		lower := func(x, y []byte) uint64 { return sign(bytes.Compare(bytes.ToLower(x), bytes.ToLower(y))) }
		check(dUcrt, "_stricmp", lower(sa, sb), a, b)
		check(dK32, "lstrcmpiA", lower(sa, sb), a, b)
		check(dK32, "lstrcmpA", sign(bytes.Compare(sa, sb)), a, b)
		check(dUcrt, "strcoll", sign(bytes.Compare(sa, sb)), a, b)
		for _, n := range []int{0, 1, 2, 3, 5, len(sa), len(sb)} {
			check(dUcrt, "_strnicmp", lower(m.CStrN(a, n), m.CStrN(b, n)), a, b, uint64(n))
			check(dUcrt, "_memicmp", lower(m.ReadBytes(a, n), m.ReadBytes(b, n)), a, b, uint64(n))
		}
		for _, sub := range [][]byte{sb, sa[len(sa)/2:], []byte("k"), nil} {
			h.write(b, append(append([]byte(nil), sub...), 0))
			want := uint64(0)
			if j := bytes.Index(sa, sub); j >= 0 {
				want = a + uint64(j)
			}
			check(dUcrt, "strstr", want, a, b)
		}
	}
	// wide
	uc := []uint16{'a', 'A', 'z', 0xE9, 0xC9, 0xD801, 0xDC00, 0xDC28, 0xE000, 0xFFFD, 0x130, 0x212A, 'k'}
	ugen := func(n int) []uint16 {
		s := make([]uint16, n)
		for i := range s {
			s[i] = uc[rng.Intn(len(uc))]
		}
		return s
	}
	for i := range 4000 {
		ua := ugen(rng.Intn(8))
		ub := append([]uint16(nil), ua...)
		if i%2 == 0 {
			ub = append(ub[:rng.Intn(len(ub)+1)], ugen(rng.Intn(4))...)
		}
		a := r.Base + mem.ChunkSize - uint64(rng.Intn(20))
		b := r.Base + 3*mem.ChunkSize - uint64(rng.Intn(20))
		m.WriteUnits(a, append(append([]uint16(nil), ua...), 0))
		m.WriteUnits(b, append(append([]uint16(nil), ub...), 0))
		sa, sb := string(utf16.Decode(ua)), string(utf16.Decode(ub))
		check(dK32, "lstrcmpW", sign(strings.Compare(sa, sb)), a, b)
		check(dK32, "lstrcmpiW", sign(strings.Compare(strings.ToLower(sa), strings.ToLower(sb))), a, b)
		want := uint64(0)
		for j := 0; j+len(ub) <= len(ua); j++ {
			if fmt.Sprint(ua[j:j+len(ub)]) == fmt.Sprint(ub) {
				want = a + 2*uint64(j)
				break
			}
		}
		check(dUcrt, "wcsstr", want, a, b)
	}
	for _, c := range [][2]uint64{{0, 0}, {0, h.astr("")}, {h.astr(""), 0}} {
		check(dK32, "lstrcmpA", 0, c[0], c[1])
		check(dK32, "lstrcmpiW", 0, c[0], c[1])
	}
	check(dK32, "lstrcmpA", 1, h.astr("x"), 0)
	check(dK32, "lstrcmpiW", ^uint64(0), 0, h.wstr("x"))
}
