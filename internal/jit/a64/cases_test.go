package a64

import (
	"fmt"
	"strings"
)

// encCase is one cross-checked encoding: asm is the assembler source (lines
// separated by "\n"; labels as numeric local labels), emit produces the same
// instructions through the encoder.
type encCase struct {
	asm  string
	emit func(a *Asm)
}

func lit(format string, args ...any) string { return fmt.Sprintf(format, args...) }

// sample general registers (number 31 = zero register).
var xs = []Reg{X0, X1, X17, X30, XZR}
var ws = []Reg{W0, W5, W30, WZR}

var allConds = []Cond{EQ, NE, HS, LO, MI, PL, VS, VC, HI, LS, GE, LT, GT, LE, AL, NV}

func buildCases() []encCase {
	var cs []encCase
	add := func(asm string, f func(a *Asm)) { cs = append(cs, encCase{asm, f}) }

	// ---- moves ----
	for _, w := range []struct {
		name string
		f    func(a *Asm, r Reg, imm uint16, sh uint)
	}{{"movz", (*Asm).MOVZ}, {"movn", (*Asm).MOVN}, {"movk", (*Asm).MOVK}} {
		for _, imm := range []uint16{0, 1, 0x1234, 0xffff} {
			for _, sh := range []uint{0, 16, 32, 48} {
				add(lit("%s x3, #%d, lsl #%d", w.name, imm, sh), func(a *Asm) { w.f(a, X3, imm, sh) })
				if sh < 32 {
					add(lit("%s w30, #%d, lsl #%d", w.name, imm, sh), func(a *Asm) { w.f(a, W30, imm, sh) })
				}
			}
		}
		add(lit("%s xzr, #7", w.name), func(a *Asm) { w.f(a, XZR, 7, 0) })
	}
	for _, p := range [][2]Reg{{X0, X1}, {X30, XZR}, {W3, W4}, {WZR, W7}, {SP, X1}, {X1, SP}, {WSP, W2}, {W2, WSP}, {SP, SP}} {
		add(lit("mov %v, %v", p[0], p[1]), func(a *Asm) { a.MOV(p[0], p[1]) })
	}

	// ---- add / subtract ----
	type asop struct {
		name  string
		reg   func(a *Asm, d, n, m Reg)
		sh    func(a *Asm, d, n, m Reg, s Shift, amt uint)
		ext   func(a *Asm, d, n, m Reg, e Extend, amt uint)
		imm   func(a *Asm, d, n Reg, imm uint64)
		flags bool
	}
	asops := []asop{
		{"add", (*Asm).ADD, (*Asm).ADDShift, (*Asm).ADDExt, (*Asm).ADDImm, false},
		{"adds", (*Asm).ADDS, (*Asm).ADDSShift, (*Asm).ADDSExt, (*Asm).ADDSImm, true},
		{"sub", (*Asm).SUB, (*Asm).SUBShift, (*Asm).SUBExt, (*Asm).SUBImm, false},
		{"subs", (*Asm).SUBS, (*Asm).SUBSShift, (*Asm).SUBSExt, (*Asm).SUBSImm, true},
	}
	for _, o := range asops {
		for _, t := range [][3]Reg{{X0, X1, X2}, {X30, XZR, X17}, {XZR, X5, XZR}, {W0, W1, W2}, {W30, WZR, W17}, {X1, SP, X2}, {W1, WSP, W2}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.reg(a, t[0], t[1], t[2]) })
		}
		if !o.flags {
			for _, t := range [][3]Reg{{SP, X1, X2}, {SP, SP, X3}, {WSP, W1, W2}} {
				add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.reg(a, t[0], t[1], t[2]) })
			}
		}
		for _, s := range []Shift{LSL, LSR, ASR} {
			for _, amt := range []uint{0, 1, 31, 63} {
				add(lit("%s x4, x5, x6, %v #%d", o.name, s, amt), func(a *Asm) { o.sh(a, X4, X5, X6, s, amt) })
				if amt < 32 {
					add(lit("%s w4, w5, w6, %v #%d", o.name, s, amt), func(a *Asm) { o.sh(a, W4, W5, W6, s, amt) })
				}
			}
		}
		rd := SP
		if o.flags {
			rd = XZR
		}
		for e := UXTB; e <= SXTX; e++ {
			for _, amt := range []uint{0, 2, 4} {
				m := W7
				if e == UXTX || e == SXTX {
					m = X7
				}
				add(lit("%s x8, x9, %v, %v #%d", o.name, m, e, amt), func(a *Asm) { o.ext(a, X8, X9, m, e, amt) })
				add(lit("%s %v, sp, %v, %v #%d", o.name, rd, m, e, amt), func(a *Asm) { o.ext(a, rd, SP, m, e, amt) })
				add(lit("%s w8, w9, w7, %v #%d", o.name, e, amt), func(a *Asm) { o.ext(a, W8, W9, W7, e, amt) })
			}
		}
		for _, imm := range []uint64{0, 1, 4095} {
			add(lit("%s x10, x11, #%d", o.name, imm), func(a *Asm) { o.imm(a, X10, X11, imm) })
			add(lit("%s w10, wsp, #%d", o.name, imm), func(a *Asm) { o.imm(a, W10, WSP, imm) })
			add(lit("%s x10, sp, #%d", o.name, imm), func(a *Asm) { o.imm(a, X10, SP, imm) })
		}
		for _, imm := range []uint64{1, 0xfff} {
			add(lit("%s x10, x11, #%d, lsl #12", o.name, imm), func(a *Asm) { o.imm(a, X10, X11, imm<<12) })
			add(lit("%s w10, w11, #%d, lsl #12", o.name, imm), func(a *Asm) { o.imm(a, W10, W11, imm<<12) })
		}
		if !o.flags {
			add(lit("%s sp, sp, #16", o.name), func(a *Asm) { o.imm(a, SP, SP, 16) })
			add(lit("%s wsp, w3, #4095", o.name), func(a *Asm) { o.imm(a, WSP, W3, 4095) })
		} else {
			add(lit("%s xzr, x3, #4095", o.name), func(a *Asm) { o.imm(a, XZR, X3, 4095) })
		}
	}
	for _, t := range [][2]Reg{{X1, X2}, {W1, W2}, {SP, X2}, {WSP, W2}, {XZR, X3}} {
		add(lit("cmp %v, %v", t[0], t[1]), func(a *Asm) { a.CMP(t[0], t[1]) })
		add(lit("cmn %v, %v", t[0], t[1]), func(a *Asm) { a.CMN(t[0], t[1]) })
	}
	for _, t := range []struct {
		r   Reg
		imm uint64
		txt string
	}{{X1, 0, "#0"}, {X1, 4095, "#4095"}, {W1, 1 << 12, "#1, lsl #12"}, {SP, 8, "#8"}, {WSP, 0xfff000, "#4095, lsl #12"}} {
		add(lit("cmp %v, %s", t.r, t.txt), func(a *Asm) { a.CMPImm(t.r, t.imm) })
		add(lit("cmn %v, %s", t.r, t.txt), func(a *Asm) { a.CMNImm(t.r, t.imm) })
	}
	for _, t := range [][2]Reg{{X0, X1}, {W0, W1}, {X30, XZR}} {
		add(lit("neg %v, %v", t[0], t[1]), func(a *Asm) { a.NEG(t[0], t[1]) })
		add(lit("negs %v, %v", t[0], t[1]), func(a *Asm) { a.NEGS(t[0], t[1]) })
		add(lit("mvn %v, %v", t[0], t[1]), func(a *Asm) { a.MVN(t[0], t[1]) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg)
	}{{"adc", (*Asm).ADC}, {"adcs", (*Asm).ADCS}, {"sbc", (*Asm).SBC}, {"sbcs", (*Asm).SBCS}} {
		for _, t := range [][3]Reg{{X0, X1, X2}, {X30, XZR, X17}, {W0, W1, W2}, {WZR, W30, WZR}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}

	// ---- logical ----
	type lop struct {
		name string
		reg  func(a *Asm, d, n, m Reg)
		sh   func(a *Asm, d, n, m Reg, s Shift, amt uint)
	}
	for _, o := range []lop{
		{"and", (*Asm).AND, (*Asm).ANDShift}, {"ands", (*Asm).ANDS, (*Asm).ANDSShift},
		{"orr", (*Asm).ORR, (*Asm).ORRShift}, {"eor", (*Asm).EOR, (*Asm).EORShift},
		{"bic", (*Asm).BIC, (*Asm).BICShift}, {"orn", (*Asm).ORN, (*Asm).ORNShift},
		{"eon", (*Asm).EON, (*Asm).EONShift},
	} {
		for _, t := range [][3]Reg{{X0, X1, X2}, {X30, XZR, X17}, {W0, W1, W2}, {WZR, W30, W9}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.reg(a, t[0], t[1], t[2]) })
		}
		for _, s := range []Shift{LSL, LSR, ASR, ROR} {
			for _, amt := range []uint{1, 31, 63} {
				add(lit("%s x4, x5, x6, %v #%d", o.name, s, amt), func(a *Asm) { o.sh(a, X4, X5, X6, s, amt) })
				if amt < 32 {
					add(lit("%s w4, w5, w6, %v #%d", o.name, s, amt), func(a *Asm) { o.sh(a, W4, W5, W6, s, amt) })
				}
			}
		}
	}
	imm64 := []uint64{1, 0xff, 0xff00, 0x5555555555555555, 0x8000000000000000, 0x7fffffffffffffff,
		0xfffffffffffffffe, 0x00ff00ff00ff00ff, 0x0000ffff0000ffff, 0xfffffffffffff000, 0x3ffffffffffffffc}
	imm32 := []uint64{1, 0xff, 0x80000000, 0xfffffffe, 0x55555555, 0x0f0f0f0f, 0x7ffffffe}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, imm uint64)
		sp   bool
	}{{"and", (*Asm).ANDImm, true}, {"ands", (*Asm).ANDSImm, false}, {"orr", (*Asm).ORRImm, true}, {"eor", (*Asm).EORImm, true}} {
		for _, v := range imm64 {
			add(lit("%s x2, x3, #%#x", o.name, v), func(a *Asm) { o.f(a, X2, X3, v) })
		}
		for _, v := range imm32 {
			add(lit("%s w2, w3, #%#x", o.name, v), func(a *Asm) { o.f(a, W2, W3, v) })
		}
		if o.sp {
			add(lit("%s sp, x1, #0xff0", o.name), func(a *Asm) { o.f(a, SP, X1, 0xff0) })
			add(lit("%s wsp, wzr, #0xff", o.name), func(a *Asm) { o.f(a, WSP, WZR, 0xff) })
		}
	}
	for _, t := range [][2]Reg{{X1, X2}, {W1, W2}, {XZR, X3}} {
		add(lit("tst %v, %v", t[0], t[1]), func(a *Asm) { a.TST(t[0], t[1]) })
	}
	add("tst x1, #0x8000000000000000", func(a *Asm) { a.TSTImm(X1, 0x8000000000000000) })
	add("tst w1, #0x1", func(a *Asm) { a.TSTImm(W1, 1) })

	// ---- shifts / bitfield ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, sh uint)
	}{{"lsl", (*Asm).LSL}, {"lsr", (*Asm).LSR}, {"asr", (*Asm).ASR}, {"ror", (*Asm).ROR}} {
		for _, sh := range []uint{0, 1, 31, 32, 63} {
			add(lit("%s x0, x1, #%d", o.name, sh), func(a *Asm) { o.f(a, X0, X1, sh) })
			if sh < 32 {
				add(lit("%s w0, w1, #%d", o.name, sh), func(a *Asm) { o.f(a, W0, W1, sh) })
			}
		}
		add(lit("%s xzr, x30, #5", o.name), func(a *Asm) { o.f(a, XZR, X30, 5) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg)
	}{{"lslv", (*Asm).LSLV}, {"lsrv", (*Asm).LSRV}, {"asrv", (*Asm).ASRV}, {"rorv", (*Asm).RORV}} {
		for _, t := range [][3]Reg{{X0, X1, X2}, {W30, WZR, W17}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, r, s uint)
	}{{"ubfm", (*Asm).UBFM}, {"sbfm", (*Asm).SBFM}, {"bfm", (*Asm).BFM}} {
		for _, rs := range [][2]uint{{0, 0}, {0, 63}, {63, 0}, {5, 10}, {63, 63}} {
			add(lit("%s x2, x3, #%d, #%d", o.name, rs[0], rs[1]), func(a *Asm) { o.f(a, X2, X3, rs[0], rs[1]) })
		}
		for _, rs := range [][2]uint{{0, 31}, {31, 0}, {7, 3}} {
			add(lit("%s w2, w3, #%d, #%d", o.name, rs[0], rs[1]), func(a *Asm) { o.f(a, W2, W3, rs[0], rs[1]) })
		}
	}
	add("uxtb w0, w1", func(a *Asm) { a.UXTB(W0, W1) })
	add("uxth w30, wzr", func(a *Asm) { a.UXTH(W30, WZR) })
	add("sxtb w0, w1", func(a *Asm) { a.SXTB(W0, W1) })
	add("sxtb x0, w1", func(a *Asm) { a.SXTB(X0, W1) })
	add("sxth w2, w3", func(a *Asm) { a.SXTH(W2, W3) })
	add("sxth x2, w3", func(a *Asm) { a.SXTH(X2, W3) })
	add("sxtw x4, w5", func(a *Asm) { a.SXTW(X4, W5) })
	add("sxtw xzr, w30", func(a *Asm) { a.SXTW(XZR, W30) })
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, lsb, width uint)
	}{{"ubfx", (*Asm).UBFX}, {"sbfx", (*Asm).SBFX}, {"bfi", (*Asm).BFI}, {"bfxil", (*Asm).BFXIL}} {
		for _, lw := range [][2]uint{{0, 1}, {0, 64}, {63, 1}, {8, 16}, {1, 63}} {
			add(lit("%s x2, x3, #%d, #%d", o.name, lw[0], lw[1]), func(a *Asm) { o.f(a, X2, X3, lw[0], lw[1]) })
		}
		for _, lw := range [][2]uint{{0, 32}, {31, 1}, {4, 8}} {
			add(lit("%s w2, w3, #%d, #%d", o.name, lw[0], lw[1]), func(a *Asm) { o.f(a, W2, W3, lw[0], lw[1]) })
		}
	}
	for _, lsb := range []uint{0, 1, 31, 63} {
		add(lit("extr x0, x1, x2, #%d", lsb), func(a *Asm) { a.EXTR(X0, X1, X2, lsb) })
		if lsb < 32 {
			add(lit("extr w0, w1, w2, #%d", lsb), func(a *Asm) { a.EXTR(W0, W1, W2, lsb) })
		}
	}

	// ---- loads / stores ----
	type ldop struct {
		name, uname string // scaled, unscaled mnemonic
		rt          Reg
		size        int64
		f           func(a *Asm, rt Reg, m Addr)
	}
	ldops := []ldop{
		{"ldrb", "ldurb", W1, 1, (*Asm).LDRB}, {"ldrh", "ldurh", W1, 2, (*Asm).LDRH},
		{"ldr", "ldur", W1, 4, (*Asm).LDR}, {"ldr", "ldur", X1, 8, (*Asm).LDR},
		{"ldrsb", "ldursb", W1, 1, (*Asm).LDRSB}, {"ldrsb", "ldursb", X1, 1, (*Asm).LDRSB},
		{"ldrsh", "ldursh", W1, 2, (*Asm).LDRSH}, {"ldrsh", "ldursh", X1, 2, (*Asm).LDRSH},
		{"ldrsw", "ldursw", X1, 4, (*Asm).LDRSW},
		{"strb", "sturb", W1, 1, (*Asm).STRB}, {"strh", "sturh", W1, 2, (*Asm).STRH},
		{"str", "stur", W1, 4, (*Asm).STR}, {"str", "stur", X1, 8, (*Asm).STR},
		{"str", "stur", XZR, 8, (*Asm).STR}, {"strb", "sturb", WZR, 1, (*Asm).STRB},
	}
	for _, o := range ldops {
		sh := map[int64]int{1: 0, 2: 1, 4: 2, 8: 3}[o.size]
		for _, off := range []int64{0, o.size, 4095 * o.size} {
			add(lit("%s %v, [x2, #%d]", o.name, o.rt, off), func(a *Asm) { o.f(a, o.rt, Off(X2, off)) })
		}
		add(lit("%s %v, [sp, #%d]", o.name, o.rt, o.size), func(a *Asm) { o.f(a, o.rt, Off(SP, o.size)) })
		unscaled := []int64{-1, -256} // byte offsets >= 0 always use the scaled form
		if o.size > 1 {
			unscaled = append(unscaled, 255, 1) // misaligned
		}
		for _, off := range unscaled {
			add(lit("%s %v, [x2, #%d]", o.uname, o.rt, off), func(a *Asm) { o.f(a, o.rt, Off(X2, off)) })
		}
		add(lit("%s %v, [sp, #-8]", o.uname, o.rt), func(a *Asm) { o.f(a, o.rt, Off(SP, -8)) })
		for _, off := range []int64{-256, 255, 8} {
			add(lit("%s %v, [x2, #%d]!", o.name, o.rt, off), func(a *Asm) { o.f(a, o.rt, PreIndex(X2, off)) })
			add(lit("%s %v, [x2], #%d", o.name, o.rt, off), func(a *Asm) { o.f(a, o.rt, PostIndex(X2, off)) })
		}
		add(lit("%s %v, [sp, #-16]!", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, PreIndex(SP, -16)) })
		add(lit("%s %v, [sp], #16", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, PostIndex(SP, 16)) })
		add(lit("%s %v, [x2, x3]", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, Index(X2, X3, UXTX, false)) })
		add(lit("%s %v, [sp, xzr]", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, Index(SP, XZR, UXTX, false)) })
		add(lit("%s %v, [x2, x3, lsl #%d]", o.name, o.rt, sh), func(a *Asm) { o.f(a, o.rt, Index(X2, X3, UXTX, true)) })
		add(lit("%s %v, [x2, w3, uxtw]", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, Index(X2, W3, UXTW, false)) })
		add(lit("%s %v, [x2, w3, uxtw #%d]", o.name, o.rt, sh), func(a *Asm) { o.f(a, o.rt, Index(X2, W3, UXTW, true)) })
		add(lit("%s %v, [x2, w3, sxtw]", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, Index(X2, W3, SXTW, false)) })
		add(lit("%s %v, [x2, w3, sxtw #%d]", o.name, o.rt, sh), func(a *Asm) { o.f(a, o.rt, Index(X2, W3, SXTW, true)) })
		add(lit("%s %v, [x2, x3, sxtx]", o.name, o.rt), func(a *Asm) { o.f(a, o.rt, Index(X2, X3, SXTX, false)) })
		add(lit("%s %v, [x2, x3, sxtx #%d]", o.name, o.rt, sh), func(a *Asm) { o.f(a, o.rt, Index(X2, X3, SXTX, true)) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, r1, r2 Reg, m Addr)
	}{{"ldp", (*Asm).LDP}, {"stp", (*Asm).STP}} {
		for _, p := range []struct {
			r1, r2 Reg
			s      int64
		}{{X1, X2, 8}, {W1, W2, 4}, {X29, X30, 8}} {
			for _, off := range []int64{0, -64 * p.s, 63 * p.s, p.s} {
				add(lit("%s %v, %v, [x3, #%d]", o.name, p.r1, p.r2, off), func(a *Asm) { o.f(a, p.r1, p.r2, Off(X3, off)) })
				add(lit("%s %v, %v, [x3, #%d]!", o.name, p.r1, p.r2, off), func(a *Asm) { o.f(a, p.r1, p.r2, PreIndex(X3, off)) })
				add(lit("%s %v, %v, [x3], #%d", o.name, p.r1, p.r2, off), func(a *Asm) { o.f(a, p.r1, p.r2, PostIndex(X3, off)) })
			}
			add(lit("%s %v, %v, [sp, #-16]!", o.name, p.r1, p.r2), func(a *Asm) { o.f(a, p.r1, p.r2, PreIndex(SP, -16)) })
			add(lit("%s %v, %v, [sp], #16", o.name, p.r1, p.r2), func(a *Asm) { o.f(a, p.r1, p.r2, PostIndex(SP, 16)) })
		}
	}
	add("stp xzr, xzr, [x0]", func(a *Asm) { a.STP(XZR, XZR, Off(X0, 0)) })
	for _, o := range []struct {
		name string
		f    func(a *Asm, rt, rn Reg)
		rts  []Reg
	}{
		{"ldarb", (*Asm).LDARB, []Reg{W0, W30}}, {"ldarh", (*Asm).LDARH, []Reg{W0, W30}},
		{"ldar", (*Asm).LDAR, []Reg{W0, X0, X30}}, {"stlrb", (*Asm).STLRB, []Reg{W0, WZR}},
		{"stlrh", (*Asm).STLRH, []Reg{W0, WZR}}, {"stlr", (*Asm).STLR, []Reg{W0, X0, XZR}},
	} {
		for _, rt := range o.rts {
			for _, rn := range []Reg{X1, SP} {
				add(lit("%s %v, [%v]", o.name, rt, rn), func(a *Asm) { o.f(a, rt, rn) })
			}
		}
	}

	// ---- conditional ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg, c Cond)
	}{{"csel", (*Asm).CSEL}, {"csinc", (*Asm).CSINC}, {"csinv", (*Asm).CSINV}, {"csneg", (*Asm).CSNEG}} {
		for _, c := range allConds {
			add(lit("%s x0, x1, x2, %v", o.name, c), func(a *Asm) { o.f(a, X0, X1, X2, c) })
		}
		add(lit("%s w30, wzr, w17, lt", o.name), func(a *Asm) { o.f(a, W30, WZR, W17, LT) })
	}
	for _, c := range allConds[:14] {
		add(lit("cset x3, %v", c), func(a *Asm) { a.CSET(X3, c) })
		add(lit("csetm w3, %v", c), func(a *Asm) { a.CSETM(W3, c) })
	}
	for _, o := range []struct {
		name string
		reg  func(a *Asm, n, m Reg, nzcv uint8, c Cond)
		imm  func(a *Asm, n Reg, imm, nzcv uint8, c Cond)
	}{{"ccmp", (*Asm).CCMP, (*Asm).CCMPImm}, {"ccmn", (*Asm).CCMN, (*Asm).CCMNImm}} {
		for _, c := range []Cond{EQ, HI, LE, NV} {
			for _, nzcv := range []uint8{0, 5, 15} {
				add(lit("%s x1, x2, #%d, %v", o.name, nzcv, c), func(a *Asm) { o.reg(a, X1, X2, nzcv, c) })
				add(lit("%s w1, #%d, #%d, %v", o.name, nzcv*2+1, nzcv, c), func(a *Asm) { o.imm(a, W1, nzcv*2+1, nzcv, c) })
			}
		}
		add(lit("%s wzr, w30, #8, ne", o.name), func(a *Asm) { o.reg(a, WZR, W30, 8, NE) })
		add(lit("%s x30, #0, #0, ge", o.name), func(a *Asm) { o.imm(a, X30, 0, 0, GE) })
		add(lit("%s xzr, #31, #15, lo", o.name), func(a *Asm) { o.imm(a, XZR, 31, 15, LO) })
	}

	// ---- control flow (labels) ----
	fwd := func(asm string, f func(a *Asm, l Label)) {
		add(asm+" 1f\nnop\nnop\n1:", func(a *Asm) { l := a.NewLabel(); f(a, l); a.NOP(); a.NOP(); a.Bind(l) })
		add("1:\nnop\n"+asm+" 1b", func(a *Asm) { l := a.NewLabel(); a.Bind(l); a.NOP(); f(a, l) })
		add("1:\n"+asm+" 1b", func(a *Asm) { l := a.NewLabel(); a.Bind(l); f(a, l) })
	}
	fwd("b", (*Asm).B)
	fwd("bl", (*Asm).BL)
	for _, c := range allConds {
		fwd("b."+c.String(), func(a *Asm, l Label) { a.BCond(c, l) })
	}
	for _, r := range []Reg{X0, X30, XZR, W5, WZR} {
		fwd(lit("cbz %v,", r), func(a *Asm, l Label) { a.CBZ(r, l) })
		fwd(lit("cbnz %v,", r), func(a *Asm, l Label) { a.CBNZ(r, l) })
	}
	for _, t := range []struct {
		r   Reg
		bit uint
	}{{X0, 0}, {X1, 31}, {X2, 32}, {X30, 63}, {W3, 0}, {W4, 31}, {XZR, 40}} {
		fwd(lit("tbz %v, #%d,", t.r, t.bit), func(a *Asm, l Label) { a.TBZ(t.r, t.bit, l) })
		fwd(lit("tbnz %v, #%d,", t.r, t.bit), func(a *Asm, l Label) { a.TBNZ(t.r, t.bit, l) })
	}
	fwd("adr x7,", func(a *Asm, l Label) { a.ADR(X7, l) })
	fwd("adr xzr,", func(a *Asm, l Label) { a.ADR(XZR, l) })
	// several references to one label, mixed directions
	add("1:\nb 2f\ncbz x1, 1b\ntbnz w2, #3, 2f\nb.ne 1b\n2:\nnop", func(a *Asm) {
		l1, l2 := a.NewLabel(), a.NewLabel()
		a.Bind(l1)
		a.B(l2)
		a.CBZ(X1, l1)
		a.TBNZ(W2, 3, l2)
		a.BCond(NE, l1)
		a.Bind(l2)
		a.NOP()
	})
	for _, r := range []Reg{X0, X17, X30} {
		add(lit("br %v", r), func(a *Asm) { a.BR(r) })
		add(lit("blr %v", r), func(a *Asm) { a.BLR(r) })
	}
	add("ret", func(a *Asm) { a.RET() })
	add("nop", func(a *Asm) { a.NOP() })
	add("brk #0", func(a *Asm) { a.BRK(0) })
	add("brk #0xffff", func(a *Asm) { a.BRK(0xffff) })
	for _, p := range []int64{0, 1, 3, -1, -2, 1<<20 - 1, -(1 << 20)} {
		add(lit("adrp x9, #%d", p*4096), func(a *Asm) { a.ADRP(X9, p) })
	}

	// ---- flags ----
	add("mrs x3, nzcv", func(a *Asm) { a.MRSNZCV(X3) })
	add("mrs xzr, nzcv", func(a *Asm) { a.MRSNZCV(XZR) })
	add("msr nzcv, x30", func(a *Asm) { a.MSRNZCV(X30) })
	add("cfinv", func(a *Asm) { a.CFINV() })

	// multiply/divide, bit operations, CRC32C, SIMD&FP (cases_simd_test.go)
	return append(cs, buildCasesSIMD()...)
}

// goldenKey is the asm text on one line.
func goldenKey(asm string) string { return strings.ReplaceAll(asm, "\n", " | ") }
