package a64

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Independent differential audit of the encoder against the system
// assembler. Unlike the case table (cases_test.go) the operands here are
// random and NOT restricted to legal combinations: for every case the encoder
// and clang must agree on whether the instruction exists, and on its words
// when it does. The words are read with `otool -t` (the case table uses
// debug/macho), so the two harnesses also check each other.
//
//	go test ./internal/jit/a64 -run TestFuzzAssembler -seed 7 -fuzzcases 2000
var (
	fuzzSeed  = flag.Int64("seed", 1, "seed of TestFuzzAssembler")
	fuzzCases = flag.Int("fuzzcases", 50, "random cases per encoder method in TestFuzzAssembler")
)

// How strictly a case is compared.
const (
	fzStrict  = iota // encoder accepts <=> clang accepts
	fzLenient        // clang may accept a spelling the encoder leaves to another method
	fzMovImm         // clang's "mov rd, #imm" exists only for single-instruction values
)

type fzCase struct {
	method string
	asm    string
	emit   func(a *Asm)
	mode   int
}

// fzReg is a register described independently of the Reg bit layout.
type fzReg struct {
	n  int // 0..30, or 31
	w  bool
	sp bool // with n == 31
}

func (r fzReg) reg() Reg {
	var x Reg
	switch {
	case r.n < 31:
		x = X0 + Reg(r.n)
	case r.sp:
		x = SP
	default:
		x = XZR
	}
	if r.w {
		return x.W()
	}
	return x
}

func (r fzReg) String() string {
	switch {
	case r.n < 31 && r.w:
		return "w" + strconv.Itoa(r.n)
	case r.n < 31:
		return "x" + strconv.Itoa(r.n)
	case r.sp && r.w:
		return "wsp"
	case r.sp:
		return "sp"
	case r.w:
		return "wzr"
	}
	return "xzr"
}

type fzGen struct{ *rand.Rand }

// reg returns a random register of the wanted size; about one in twelve has
// the other size, and number 31 appears as both SP and ZR.
func (g fzGen) reg(w bool) fzReg {
	if g.Intn(12) == 0 {
		w = !w
	}
	switch g.Intn(10) {
	case 0:
		return fzReg{31, w, true}
	case 1:
		return fzReg{31, w, false}
	}
	return fzReg{g.Intn(31), w, false}
}

func (g fzGen) w() bool { return g.Intn(2) == 0 }

var fzConds = [16]string{"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"}
var fzShifts = [4]string{"lsl", "lsr", "asr", "ror"}
var fzExts = [8]string{"uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"}

// amount returns a shift/bit amount that is usually valid for size bits.
func (g fzGen) amount(size int) uint {
	switch g.Intn(8) {
	case 0:
		return uint(size + g.Intn(3))
	case 1:
		return uint(size - 1)
	case 2:
		return 0
	}
	return uint(g.Intn(size))
}

func (g fzGen) addSubImm() uint64 {
	switch g.Intn(8) {
	case 0:
		return uint64(g.Intn(1 << 24))
	case 1:
		return uint64(g.Intn(1<<12)) << 12
	case 2:
		return uint64(g.Intn(1<<12))<<12 + 1<<24
	case 3:
		return []uint64{0, 0xfff, 0x1000, 0xfff000, 0x1001, 0x1000000}[g.Intn(6)]
	}
	return uint64(g.Intn(1 << 12))
}

// bitmask returns a value that is usually a valid bitmask immediate.
func (g fzGen) bitmask(w bool) uint64 {
	bits := 64
	if w {
		bits = 32
	}
	switch g.Intn(10) {
	case 0:
		v := g.Uint64()
		if w {
			v &= 0xffffffff
		}
		return v
	case 1:
		return []uint64{0, 0xffffffff, 1, 0x80000000, 0xff, 0xaaaaaaaa, 0x55555555}[g.Intn(7)]
	}
	esize := 2 << g.Intn(6)
	for esize > bits {
		esize /= 2
	}
	ones := 1 + g.Intn(esize-1)
	rot := g.Intn(esize)
	elem := uint64(1)<<ones - 1
	emask := ^uint64(0) >> (64 - esize)
	elem = (elem<<rot | elem>>(esize-rot)) & emask
	if rot == 0 {
		elem = uint64(1)<<ones - 1
	}
	var v uint64
	for i := 0; i < bits; i += esize {
		v |= elem << i
	}
	return v
}

// addr returns a random address operand for an access of 1<<size bytes, with
// its assembler text.
func (g fzGen) addr(size int, pair bool) (Addr, string) {
	base := g.reg(false)
	off := func() int64 {
		sc := int64(1) << size
		switch g.Intn(9) {
		case 0:
			return int64(g.Intn(600)) - 300
		case 1:
			return []int64{-257, -256, 255, 256, 0, 4095, 4096, 4095 * sc, 4096 * sc, -64 * sc, 63 * sc, 64 * sc, -65 * sc}[g.Intn(13)]
		case 2:
			return int64(g.Intn(4200)) * sc
		case 3, 4:
			return (int64(g.Intn(140)) - 70) * sc
		case 5:
			return int64(g.Intn(1 << 16))
		}
		return int64(g.Intn(256))
	}
	k := g.Intn(10)
	if pair && k >= 9 {
		k = g.Intn(9)
	}
	switch {
	case k < 4:
		o := off()
		return Off(base.reg(), o), fmt.Sprintf("[%v, #%d]", base, o)
	case k < 6:
		o := off()
		return PreIndex(base.reg(), o), fmt.Sprintf("[%v, #%d]!", base, o)
	case k < 8:
		o := off()
		return PostIndex(base.reg(), o), fmt.Sprintf("[%v], #%d", base, o)
	}
	ext := Extend([]int{2, 3, 6, 7, 3, 2, 3, g.Intn(8)}[g.Intn(8)])
	idx := g.reg(ext == UXTW || ext == SXTW)
	scaled := g.Intn(2) == 0
	var s string
	switch {
	case ext == UXTX && scaled:
		s = fmt.Sprintf("[%v, %v, lsl #%d]", base, idx, size)
	case ext == UXTX:
		s = fmt.Sprintf("[%v, %v]", base, idx)
	case scaled:
		s = fmt.Sprintf("[%v, %v, %s #%d]", base, idx, fzExts[ext], size)
	default:
		s = fmt.Sprintf("[%v, %v, %s]", base, idx, fzExts[ext])
	}
	return Index(base.reg(), idx.reg(), ext, scaled), s
}

func fzBuild(seed int64, per int) []fzCase {
	g := fzGen{rand.New(rand.NewSource(seed))}
	var cs []fzCase
	add := func(method string, mode int, emit func(a *Asm), format string, args ...any) {
		cs = append(cs, fzCase{method, fmt.Sprintf(format, args...), emit, mode})
	}
	each := func(f func()) {
		for range per {
			f()
		}
	}
	lower := strings.ToLower

	// rd, rn, rm
	type r3 struct {
		name string
		f    func(a *Asm, d, n, m Reg)
	}
	for _, o := range []r3{
		{"ADC", (*Asm).ADC}, {"ADCS", (*Asm).ADCS}, {"SBC", (*Asm).SBC}, {"SBCS", (*Asm).SBCS},
		{"ADD", (*Asm).ADD}, {"ADDS", (*Asm).ADDS}, {"SUB", (*Asm).SUB}, {"SUBS", (*Asm).SUBS},
		{"AND", (*Asm).AND}, {"ANDS", (*Asm).ANDS}, {"ORR", (*Asm).ORR}, {"EOR", (*Asm).EOR},
		{"BIC", (*Asm).BIC}, {"ORN", (*Asm).ORN}, {"EON", (*Asm).EON},
		{"LSLV", (*Asm).LSLV}, {"LSRV", (*Asm).LSRV}, {"ASRV", (*Asm).ASRV}, {"RORV", (*Asm).RORV},
		{"BICS", (*Asm).BICS}, {"MUL", (*Asm).MUL}, {"MNEG", (*Asm).MNEG}, {"UDIV", (*Asm).UDIV}, {"SDIV", (*Asm).SDIV},
		{"SMULH", (*Asm).SMULH}, {"UMULH", (*Asm).UMULH},
		{"CRC32CB", (*Asm).CRC32CB}, {"CRC32CH", (*Asm).CRC32CH}, {"CRC32CW", (*Asm).CRC32CW},
	} {
		each(func() {
			w := g.w()
			d, n, m := g.reg(w), g.reg(w), g.reg(w)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg()) }, "%s %v, %v, %v", lower(o.name), d, n, m)
		})
	}

	// rd, rn, rm, shift #amt
	type rsh struct {
		name   string
		f      func(a *Asm, d, n, m Reg, s Shift, amt uint)
		addSub bool
	}
	for _, o := range []rsh{
		{"ADDShift", (*Asm).ADDShift, true}, {"ADDSShift", (*Asm).ADDSShift, true},
		{"SUBShift", (*Asm).SUBShift, true}, {"SUBSShift", (*Asm).SUBSShift, true},
		{"ANDShift", (*Asm).ANDShift, false}, {"ANDSShift", (*Asm).ANDSShift, false},
		{"ORRShift", (*Asm).ORRShift, false}, {"EORShift", (*Asm).EORShift, false},
		{"BICShift", (*Asm).BICShift, false}, {"ORNShift", (*Asm).ORNShift, false},
		{"EONShift", (*Asm).EONShift, false}, {"BICSShift", (*Asm).BICSShift, false},
	} {
		each(func() {
			w := g.w()
			d, n, m := g.reg(w), g.reg(w), g.reg(w)
			sh := Shift(g.Intn(4))
			bits := 64
			if d.w {
				bits = 32
			}
			amt := g.amount(bits)
			mode := fzStrict
			// "add sp, x1, x2, lsl #2" is the extended-register form
			// (ADDExt) in clang, and so is "adds x0, x1, w2, lsl #2"; the
			// Shift methods take neither SP nor mixed sizes.
			if o.addSub && sh == LSL && (d.sp || n.sp || m.w != d.w) {
				mode = fzLenient
			}
			add(o.name, mode, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg(), sh, amt) },
				"%s %v, %v, %v, %s #%d", lower(strings.TrimSuffix(o.name, "Shift")), d, n, m, fzShifts[sh], amt)
		})
	}

	// rd, rn, rm, extend #amt
	type rex struct {
		name string
		f    func(a *Asm, d, n, m Reg, e Extend, amt uint)
	}
	for _, o := range []rex{{"ADDExt", (*Asm).ADDExt}, {"ADDSExt", (*Asm).ADDSExt}, {"SUBExt", (*Asm).SUBExt}, {"SUBSExt", (*Asm).SUBSExt}} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			ext := Extend(g.Intn(8))
			m := g.reg(d.w || ext&3 != 3)
			amt := uint(g.Intn(6))
			s := fmt.Sprintf("%s %v, %v, %v, %s", lower(strings.TrimSuffix(o.name, "Ext")), d, n, m, fzExts[ext])
			if amt != 0 || g.Intn(2) == 0 {
				s += fmt.Sprintf(" #%d", amt)
			}
			mode := fzStrict
			// clang also takes a W register with UXTX/SXTX ("add x0, x1, w2, uxtx").
			if !d.w && ext&3 == 3 && m.w {
				mode = fzLenient
			}
			add(o.name, mode, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg(), ext, amt) }, "%s", s)
		})
	}

	// rd, rn, #imm (add/sub and logical)
	type rimm struct {
		name    string
		f       func(a *Asm, d, n Reg, imm uint64)
		logical bool
	}
	for _, o := range []rimm{
		{"ADDImm", (*Asm).ADDImm, false}, {"ADDSImm", (*Asm).ADDSImm, false},
		{"SUBImm", (*Asm).SUBImm, false}, {"SUBSImm", (*Asm).SUBSImm, false},
		{"ANDImm", (*Asm).ANDImm, true}, {"ANDSImm", (*Asm).ANDSImm, true},
		{"ORRImm", (*Asm).ORRImm, true}, {"EORImm", (*Asm).EORImm, true},
	} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			imm := g.addSubImm()
			if o.logical {
				imm = g.bitmask(d.w)
			}
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), imm) }, "%s %v, %v, #%#x", lower(strings.TrimSuffix(o.name, "Imm")), d, n, imm)
		})
	}
	type r1imm struct {
		name    string
		f       func(a *Asm, n Reg, imm uint64)
		logical bool
	}
	for _, o := range []r1imm{{"CMPImm", (*Asm).CMPImm, false}, {"CMNImm", (*Asm).CMNImm, false}, {"TSTImm", (*Asm).TSTImm, true}} {
		each(func() {
			n := g.reg(g.w())
			imm := g.addSubImm()
			if o.logical {
				imm = g.bitmask(n.w)
			}
			add(o.name, fzStrict, func(a *Asm) { o.f(a, n.reg(), imm) }, "%s %v, #%#x", lower(strings.TrimSuffix(o.name, "Imm")), n, imm)
		})
	}

	// two registers
	type r2 struct {
		name string
		f    func(a *Asm, d, n Reg)
		srcW int // 0: same size as rd, 1: always W
		mode int
	}
	for _, o := range []r2{
		{"MOV", (*Asm).MOV, 0, fzStrict}, {"NEG", (*Asm).NEG, 0, fzStrict}, {"NEGS", (*Asm).NEGS, 0, fzStrict},
		{"MVN", (*Asm).MVN, 0, fzStrict}, {"CMP", (*Asm).CMP, 0, fzStrict}, {"CMN", (*Asm).CMN, 0, fzStrict},
		{"TST", (*Asm).TST, 0, fzStrict},
		// clang also takes "uxtb x0, w1" (and encodes the W form).
		{"UXTB", (*Asm).UXTB, 1, fzLenient}, {"UXTH", (*Asm).UXTH, 1, fzLenient},
		{"SXTB", (*Asm).SXTB, 1, fzStrict}, {"SXTH", (*Asm).SXTH, 1, fzStrict}, {"SXTW", (*Asm).SXTW, 1, fzStrict},
	} {
		each(func() {
			w := g.w()
			d := g.reg(w)
			n := g.reg(w || o.srcW == 1)
			mode := o.mode
			// clang also takes an X source for the extend aliases ("sxtw x0, x1").
			if o.srcW == 1 && !n.w {
				mode = fzLenient
			}
			add(o.name, mode, func(a *Asm) { o.f(a, d.reg(), n.reg()) }, "%s %v, %v", lower(o.name), d, n)
		})
	}

	// shifts by immediate, bitfields
	type rsi struct {
		name string
		f    func(a *Asm, d, n Reg, sh uint)
	}
	for _, o := range []rsi{{"LSL", (*Asm).LSL}, {"LSR", (*Asm).LSR}, {"ASR", (*Asm).ASR}, {"ROR", (*Asm).ROR}} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			bits := 64
			if d.w {
				bits = 32
			}
			sh := g.amount(bits)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), sh) }, "%s %v, %v, #%d", lower(o.name), d, n, sh)
		})
	}
	type rbf struct {
		name  string
		f     func(a *Asm, d, n Reg, x, y uint)
		field bool // lsb, width
	}
	for _, o := range []rbf{
		{"UBFM", (*Asm).UBFM, false}, {"SBFM", (*Asm).SBFM, false}, {"BFM", (*Asm).BFM, false},
		{"UBFX", (*Asm).UBFX, true}, {"SBFX", (*Asm).SBFX, true}, {"BFI", (*Asm).BFI, true}, {"BFXIL", (*Asm).BFXIL, true},
		{"UBFIZ", (*Asm).UBFIZ, true}, {"SBFIZ", (*Asm).SBFIZ, true},
	} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			bits := 64
			if d.w {
				bits = 32
			}
			x, y := g.amount(bits), g.amount(bits)
			if o.field {
				// width 1..bits-lsb, sometimes one too many or zero
				switch g.Intn(8) {
				case 0:
					y = uint(bits) - min(x, uint(bits)) + 1
				case 1:
					y = 0
				case 2:
					y = uint(bits) - min(x, uint(bits))
				default:
					y = 1 + uint(g.Intn(max(1, bits-int(x))))
				}
			}
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), x, y) }, "%s %v, %v, #%d, #%d", lower(o.name), d, n, x, y)
		})
	}
	each(func() {
		w := g.w()
		d, n, m := g.reg(w), g.reg(w), g.reg(w)
		bits := 64
		if d.w {
			bits = 32
		}
		lsb := g.amount(bits)
		add("EXTR", fzStrict, func(a *Asm) { a.EXTR(d.reg(), n.reg(), m.reg(), lsb) }, "extr %v, %v, %v, #%d", d, n, m, lsb)
	})

	// conditional
	type rc struct {
		name string
		f    func(a *Asm, d, n, m Reg, c Cond)
	}
	for _, o := range []rc{{"CSEL", (*Asm).CSEL}, {"CSINC", (*Asm).CSINC}, {"CSINV", (*Asm).CSINV}, {"CSNEG", (*Asm).CSNEG}} {
		each(func() {
			w := g.w()
			d, n, m := g.reg(w), g.reg(w), g.reg(w)
			c := g.Intn(16)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg(), Cond(c)) }, "%s %v, %v, %v, %s", lower(o.name), d, n, m, fzConds[c])
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d Reg, c Cond)
	}{{"CSET", (*Asm).CSET}, {"CSETM", (*Asm).CSETM}} {
		each(func() {
			d := g.reg(g.w())
			c := g.Intn(16)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), Cond(c)) }, "%s %v, %s", lower(o.name), d, fzConds[c])
		})
	}
	nzcv := func() uint8 {
		if g.Intn(10) == 0 {
			return uint8(16 + g.Intn(3))
		}
		return uint8(g.Intn(16))
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, n, m Reg, nzcv uint8, c Cond)
	}{{"CCMP", (*Asm).CCMP}, {"CCMN", (*Asm).CCMN}} {
		each(func() {
			w := g.w()
			n, m := g.reg(w), g.reg(w)
			f, c := nzcv(), g.Intn(16)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, n.reg(), m.reg(), f, Cond(c)) }, "%s %v, %v, #%d, %s", lower(o.name), n, m, f, fzConds[c])
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, n Reg, imm, nzcv uint8, c Cond)
	}{{"CCMPImm", (*Asm).CCMPImm}, {"CCMNImm", (*Asm).CCMNImm}} {
		each(func() {
			n := g.reg(g.w())
			imm := uint8(g.Intn(36))
			f, c := nzcv(), g.Intn(16)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, n.reg(), imm, f, Cond(c)) }, "%s %v, #%d, #%d, %s", lower(strings.TrimSuffix(o.name, "Imm")), n, imm, f, fzConds[c])
		})
	}

	// wide moves
	for _, o := range []struct {
		name string
		f    func(a *Asm, d Reg, imm uint16, sh uint)
	}{{"MOVZ", (*Asm).MOVZ}, {"MOVN", (*Asm).MOVN}, {"MOVK", (*Asm).MOVK}} {
		each(func() {
			d := g.reg(g.w())
			imm := uint16(g.Intn(1 << 16))
			if g.Intn(6) == 0 {
				imm = []uint16{0, 0xffff, 1}[g.Intn(3)]
			}
			sh := uint([]int{0, 16, 32, 48, 0, 16, 64, 8}[g.Intn(8)])
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), imm, sh) }, "%s %v, #%#x, lsl #%d", lower(o.name), d, imm, sh)
		})
	}
	each(func() {
		d := g.reg(g.w())
		var v uint64
		switch g.Intn(6) {
		case 0:
			v = uint64(g.Intn(1<<16)) << (16 * g.Intn(4))
		case 1:
			v = ^(uint64(g.Intn(1<<16)) << (16 * g.Intn(4)))
		case 2:
			v = g.bitmask(d.w)
		case 3:
			v = g.Uint64()
		case 4:
			v = uint64(g.Uint32())
		default:
			v = g.Uint64() >> g.Intn(64)
		}
		if d.w {
			v &= 0xffffffff
		}
		mode := fzMovImm
		if d.sp { // clang has "mov sp, #bitmask" (ORR); MovImm never targets SP
			mode = fzLenient
		}
		add("MovImm", mode, func(a *Asm) { a.MovImm(d.reg(), v) }, "mov %v, #%#x", d, v)
	})

	// memory
	type ld struct {
		name string
		f    func(a *Asm, rt Reg, m Addr)
		size int // log2, -1: from the register
		w    int // 0: W, 1: X, 2: either
	}
	for _, o := range []ld{
		{"LDRB", (*Asm).LDRB, 0, 0}, {"LDRH", (*Asm).LDRH, 1, 0}, {"LDR", (*Asm).LDR, -1, 2},
		{"LDRSB", (*Asm).LDRSB, 0, 2}, {"LDRSH", (*Asm).LDRSH, 1, 2}, {"LDRSW", (*Asm).LDRSW, 2, 1},
		{"STRB", (*Asm).STRB, 0, 0}, {"STRH", (*Asm).STRH, 1, 0}, {"STR", (*Asm).STR, -1, 2},
	} {
		each(func() {
			rt := g.reg(o.w == 0 || (o.w == 2 && g.w()))
			size := o.size
			if size < 0 {
				size = 3
				if rt.w {
					size = 2
				}
			}
			m, s := g.addr(size, false)
			if g.Intn(8) == 0 && m.kind != addrIdx { // base equal to the transfer register
				m.base = rt.reg().X()
				s = strings.Replace(s, s[1:strings.IndexAny(s, ",]")], fzReg{rt.n, false, rt.sp}.String(), 1)
			}
			add(o.name, fzStrict, func(a *Asm) { o.f(a, rt.reg(), m) }, "%s %v, %s", lower(o.name), rt, s)
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, rt1, rt2 Reg, m Addr)
	}{{"LDP", (*Asm).LDP}, {"STP", (*Asm).STP}} {
		each(func() {
			w := g.w()
			rt1, rt2 := g.reg(w), g.reg(w)
			if g.Intn(8) == 0 {
				rt2 = rt1
			}
			size := 3
			if rt1.w {
				size = 2
			}
			m, s := g.addr(size, true)
			if g.Intn(6) == 0 && m.kind != addrIdx {
				rt := []fzReg{rt1, rt2}[g.Intn(2)]
				m.base = rt.reg().X()
				s = strings.Replace(s, s[1:strings.IndexAny(s, ",]")], fzReg{rt.n, false, rt.sp}.String(), 1)
			}
			mode := fzStrict
			// LDP with Rt == Rt2 is UNPREDICTABLE; clang refuses it only
			// without writeback, the encoder always.
			if o.name == "LDP" && rt1 == rt2 {
				mode = fzLenient
			}
			add(o.name, mode, func(a *Asm) { o.f(a, rt1.reg(), rt2.reg(), m) }, "%s %v, %v, %s", lower(o.name), rt1, rt2, s)
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, rt, rn Reg)
		w    int
	}{
		{"LDARB", (*Asm).LDARB, 0}, {"LDARH", (*Asm).LDARH, 0}, {"LDAR", (*Asm).LDAR, 2},
		{"STLRB", (*Asm).STLRB, 0}, {"STLRH", (*Asm).STLRH, 0}, {"STLR", (*Asm).STLR, 2},
	} {
		each(func() {
			rt := g.reg(o.w == 0 || g.w())
			rn := g.reg(false)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, rt.reg(), rn.reg()) }, "%s %v, [%v]", lower(o.name), rt, rn)
		})
	}

	// control flow with labels: the target is k NOPs before or after.
	branch := func(name string, ins string, f func(a *Asm, l Label)) {
		k := g.Intn(6)
		nops := strings.Repeat("nop\n", k)
		if g.Intn(2) == 0 {
			add(name, fzStrict, func(a *Asm) {
				l := a.NewLabel()
				f(a, l)
				for range k {
					a.NOP()
				}
				a.Bind(l)
				a.NOP()
			}, "%s 1f\n%s1:\nnop", ins, nops)
			return
		}
		add(name, fzStrict, func(a *Asm) {
			l := a.NewLabel()
			a.Bind(l)
			for range k {
				a.NOP()
			}
			f(a, l)
		}, "1:\n%s%s 1b", nops, ins)
	}
	each(func() { branch("B", "b", (*Asm).B) })
	each(func() { branch("BL", "bl", (*Asm).BL) })
	each(func() {
		c := g.Intn(16)
		branch("BCond", "b."+fzConds[c], func(a *Asm, l Label) { a.BCond(Cond(c), l) })
	})
	each(func() {
		r := g.reg(g.w())
		branch("CBZ", fmt.Sprintf("cbz %v,", r), func(a *Asm, l Label) { a.CBZ(r.reg(), l) })
	})
	each(func() {
		r := g.reg(g.w())
		branch("CBNZ", fmt.Sprintf("cbnz %v,", r), func(a *Asm, l Label) { a.CBNZ(r.reg(), l) })
	})
	for _, o := range []struct {
		name string
		f    func(a *Asm, rt Reg, bit uint, l Label)
	}{{"TBZ", (*Asm).TBZ}, {"TBNZ", (*Asm).TBNZ}} {
		each(func() {
			r := g.reg(g.w())
			bit := uint(g.Intn(66))
			branch(o.name, fmt.Sprintf("%s %v, #%d,", lower(o.name), r, bit), func(a *Asm, l Label) { o.f(a, r.reg(), bit, l) })
		})
	}
	each(func() {
		r := g.reg(false)
		branch("ADR", fmt.Sprintf("adr %v,", r), func(a *Asm, l Label) { a.ADR(r.reg(), l) })
	})
	each(func() {
		r := g.reg(false)
		pages := int64(g.Intn(1<<21)) - 1<<20
		switch g.Intn(8) {
		case 0:
			pages = []int64{-1 << 20, 1<<20 - 1, 1 << 20, -1<<20 - 1, 0, 1, -1}[g.Intn(7)]
		case 1:
			pages = int64(g.Intn(9)) - 4
		}
		add("ADRP", fzStrict, func(a *Asm) { a.ADRP(r.reg(), pages) }, "adrp %v, #%d", r, pages*4096)
	})
	for _, o := range []struct {
		name string
		f    func(a *Asm, rn Reg)
	}{{"BR", (*Asm).BR}, {"BLR", (*Asm).BLR}} {
		each(func() {
			r := g.reg(false)
			mode := fzStrict
			if r.n == 31 && !r.sp && !r.w { // clang takes "br xzr"
				mode = fzLenient
			}
			add(o.name, mode, func(a *Asm) { o.f(a, r.reg()) }, "%s %v", lower(o.name), r)
		})
	}
	each(func() {
		imm := uint16(g.Intn(1 << 16))
		add("BRK", fzStrict, func(a *Asm) { a.BRK(imm) }, "brk #%#x", imm)
	})
	each(func() {
		r := g.reg(false)
		add("MRSNZCV", fzStrict, func(a *Asm) { a.MRSNZCV(r.reg()) }, "mrs %v, nzcv", r)
	})
	each(func() {
		r := g.reg(false)
		add("MSRNZCV", fzStrict, func(a *Asm) { a.MSRNZCV(r.reg()) }, "msr nzcv, %v", r)
	})
	add("RET", fzStrict, (*Asm).RET, "ret")
	add("NOP", fzStrict, (*Asm).NOP, "nop")
	add("CFINV", fzStrict, (*Asm).CFINV, "cfinv")

	// multiply/divide, bit operations, CRC32C, SIMD&FP (fuzz_simd_test.go)
	fzBuildSIMD(g, each, add)
	return cs
}

var fzErrLine = regexp.MustCompile(`(?m)^[^\n:]*\.s:(\d+):\d+: error: (.*)$`)

// fzAssemble writes the cases (each followed by a zero word) and runs clang.
// It returns the per-case error text ("" = accepted) and the object path.
func fzAssemble(t *testing.T, clang, dir, name string, cs []fzCase) (rejected []string, obj string) {
	t.Helper()
	var src strings.Builder
	var lineCase []int // source line (0-based) -> case index
	for i, c := range cs {
		src.WriteString(c.asm + "\n.long 0\n")
		for range strings.Count(c.asm, "\n") + 2 {
			lineCase = append(lineCase, i)
		}
	}
	srcPath := filepath.Join(dir, name+".s")
	obj = filepath.Join(dir, name+".o")
	if err := os.WriteFile(srcPath, []byte(src.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(clang, "-target", "arm64-apple-macos", "-c", srcPath, "-o", obj).CombinedOutput()
	rejected = make([]string, len(cs))
	ms := fzErrLine.FindAllStringSubmatch(string(out), -1)
	for _, m := range ms {
		ln, _ := strconv.Atoi(m[1])
		if ln < 1 || ln > len(lineCase) {
			t.Fatalf("clang error on unknown line %d", ln)
		}
		rejected[lineCase[ln-1]] = m[2]
	}
	if err != nil && len(ms) == 0 {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	if err == nil && len(ms) != 0 {
		t.Fatalf("clang reported errors but succeeded:\n%s", out)
	}
	return rejected, obj
}

// otoolWords reads the text section of an object with `otool -t`.
func otoolWords(t *testing.T, otool, obj string) []uint32 {
	t.Helper()
	out, err := exec.Command(otool, "-t", obj).Output()
	if err != nil {
		t.Fatalf("otool: %v", err)
	}
	var ws []uint32
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || len(f[0]) != 16 {
			continue // file name and section header
		}
		for _, h := range f[1:] {
			w, err := strconv.ParseUint(h, 16, 32)
			if err != nil || len(h) != 8 {
				t.Fatalf("otool: bad word %q in %q", h, line)
			}
			ws = append(ws, uint32(w))
		}
	}
	return ws
}

func TestFuzzAssembler(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not found")
	}
	otool, err := exec.LookPath("otool")
	if err != nil {
		t.Skip("otool not found")
	}
	cs := fzBuild(*fuzzSeed, *fuzzCases)
	dir := t.TempDir()

	// Pass 1: which cases does clang refuse?
	rejected, obj := fzAssemble(t, clang, dir, "all", cs)
	var ok []fzCase
	for i, c := range cs {
		if rejected[i] == "" {
			ok = append(ok, c)
		}
	}
	// Pass 2: the words of the accepted ones.
	if len(ok) != len(cs) {
		var rej2 []string
		rej2, obj = fzAssemble(t, clang, dir, "ok", ok)
		for i, r := range rej2 {
			if r != "" {
				t.Fatalf("%q rejected only in pass 2: %s", ok[i].asm, r)
			}
		}
	}
	var chunks [][]uint32
	cur := []uint32{}
	for _, w := range otoolWords(t, otool, obj) {
		if w == 0 {
			chunks = append(chunks, cur)
			cur = []uint32{}
			continue
		}
		cur = append(cur, w)
	}
	if len(chunks) != len(ok) || len(cur) != 0 {
		t.Fatalf("otool gave %d cases, want %d", len(chunks), len(ok))
	}

	type stat struct{ both, neither, lenient int }
	stats := map[string]*stat{}
	failures := 0
	fail := func(format string, args ...any) {
		if failures++; failures <= 60 {
			t.Errorf(format, args...)
		}
	}
	j := 0
	for i, c := range cs {
		st := stats[c.method]
		if st == nil {
			st = &stat{}
			stats[c.method] = st
		}
		var a Asm
		c.emit(&a)
		got, encErr := a.Finish()
		key := strings.ReplaceAll(c.asm, "\n", " | ")
		if rejected[i] != "" {
			switch {
			case encErr != nil:
				st.neither++
			case c.mode == fzMovImm:
				st.lenient++ // multi-instruction value: checked by TestMovImm
				if len(got) < 2 && a.Len() < 2 {
					fail("%s [%s]: encoder emits one instruction %s, clang refuses: %s", c.method, key, hexWords(got), rejected[i])
				}
			default:
				fail("%s [%s]: encoder accepts (%s), clang refuses: %s", c.method, key, hexWords(got), rejected[i])
			}
			continue
		}
		want := chunks[j]
		j++
		switch {
		case encErr != nil && c.mode == fzLenient:
			st.lenient++
		case encErr != nil:
			fail("%s [%s]: encoder refuses (%v), clang gives %s", c.method, key, encErr, hexWords(want))
		case hexWords(got) != hexWords(want):
			fail("%s [%s]: encoder %s, clang %s", c.method, key, hexWords(got), hexWords(want))
		default:
			st.both++
		}
	}
	if failures > 60 {
		t.Errorf("... %d failures in total", failures)
	}
	names := make([]string, 0, len(stats))
	total := stat{}
	for n, s := range stats {
		names = append(names, n)
		total.both += s.both
		total.neither += s.neither
		total.lenient += s.lenient
		if s.both == 0 {
			t.Errorf("%s: no case was accepted by both the encoder and clang", n)
		}
	}
	sort.Strings(names)
	var sb strings.Builder
	for _, n := range names {
		s := stats[n]
		fmt.Fprintf(&sb, " %s=%d/%d/%d", n, s.both, s.neither, s.lenient)
	}
	t.Logf("seed %d: %d cases over %d methods: %d equal encodings, %d refused by both, %d not comparable",
		*fuzzSeed, len(cs), len(names), total.both, total.neither, total.lenient)
	if testing.Verbose() {
		t.Logf("per method (equal/refused by both/not comparable):%s", sb.String())
	}
}
