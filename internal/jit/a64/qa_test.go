package a64

import (
	"errors"
	"fmt"
	"math/rand"
	"os/exec"
	"testing"
)

// TestEncodeBranchAssembler checks the standalone branch encoders against
// clang ("b .+N") over random and boundary displacements.
func TestEncodeBranchAssembler(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not found")
	}
	otool, err := exec.LookPath("otool")
	if err != nil {
		t.Skip("otool not found")
	}
	g := rand.New(rand.NewSource(*fuzzSeed))
	var cs []fzCase
	var want []func() (uint32, error)
	disp := func(bits uint) int64 {
		lim := int64(1) << (bits + 1) // bytes
		switch g.Intn(4) {
		case 0:
			return []int64{-lim, lim - 4, 0, 4, -4}[g.Intn(5)]
		case 1:
			return int64(g.Intn(64))*4 - 128
		}
		return (g.Int63n(lim/2) - lim/4) * 4
	}
	for range 60 {
		d := disp(26)
		cs = append(cs, fzCase{asm: fmt.Sprintf("b .%+d", d)}, fzCase{asm: fmt.Sprintf("bl .%+d", d)})
		want = append(want, func() (uint32, error) { return EncodeB(d) }, func() (uint32, error) { return EncodeBL(d) })
		d2, c := disp(19), g.Intn(16)
		cs = append(cs, fzCase{asm: fmt.Sprintf("b.%s .%+d", fzConds[c], d2)})
		want = append(want, func() (uint32, error) { return EncodeBCond(Cond(c), d2) })
	}
	rej, obj := fzAssemble(t, clang, t.TempDir(), "br", cs)
	ws := otoolWords(t, otool, obj)
	if len(ws) != 2*len(cs) {
		t.Fatalf("otool gave %d words, want %d", len(ws), 2*len(cs))
	}
	for i, c := range cs {
		if rej[i] != "" {
			t.Fatalf("%s: clang: %s", c.asm, rej[i])
		}
		got, err := want[i]()
		if err != nil || got != ws[2*i] {
			t.Errorf("%s: encoder %08x (%v), clang %08x", c.asm, got, err, ws[2*i])
		}
	}
}

// TestEncodeBranchRange checks the limits without the assembler and that the
// standalone encoders agree with the label path of Asm.
func TestEncodeBranchRange(t *testing.T) {
	for _, c := range []struct {
		name string
		f    func(d int64) (uint32, error)
		lim  int64 // bytes
	}{
		{"B", EncodeB, 1 << 27}, {"BL", EncodeBL, 1 << 27},
		{"B.cond", func(d int64) (uint32, error) { return EncodeBCond(LT, d) }, 1 << 20},
	} {
		for _, d := range []int64{c.lim, -c.lim - 4, 2, -1, 1 << 40} {
			if _, err := c.f(d); !errors.Is(err, ErrRange) {
				t.Errorf("%s %+d: err = %v, want ErrRange", c.name, d, err)
			}
		}
		for _, d := range []int64{c.lim - 4, -c.lim, 0, 4, -4, 4096} {
			got, err := c.f(d)
			var a Asm
			a.NOP()
			l := a.NewLabel()
			switch c.name {
			case "B":
				a.B(l)
			case "BL":
				a.BL(l)
			default:
				a.BCond(LT, l)
			}
			a.bindAt(l, 1+int(d/4))
			w, ferr := a.Finish()
			if err != nil || ferr != nil || got != w[1] {
				t.Errorf("%s %+d: %08x (%v), Asm %v (%v)", c.name, d, got, err, w, ferr)
			}
		}
	}
	if _, err := EncodeBCond(Cond(16), 0); err == nil {
		t.Error("EncodeBCond: invalid condition accepted")
	}
}

func TestOffsetsAndWord(t *testing.T) {
	var a Asm
	l, m := a.NewLabel(), a.NewLabel()
	if a.Offset() != 0 {
		t.Errorf("Offset = %d", a.Offset())
	}
	if _, ok := a.LabelOffset(l); ok {
		t.Error("unbound label has an offset")
	}
	a.NOP()
	a.Word(0x12345678)
	a.Bind(l)
	a.B(m)
	if off, ok := a.LabelOffset(l); !ok || off != 8 || a.Offset() != 12 || a.Len() != 3 {
		t.Errorf("LabelOffset = %d, %v; Offset = %d; Len = %d", off, ok, a.Offset(), a.Len())
	}
	if _, ok := a.LabelOffset(Label(99)); ok {
		t.Error("unknown label has an offset")
	}
	if _, ok := a.LabelOffset(Label(-1)); ok {
		t.Error("negative label has an offset")
	}
	// Finish before the label is bound fails without becoming sticky; binding
	// afterwards and finishing twice gives the same words.
	if _, err := a.Finish(); !errors.Is(err, ErrUnbound) || a.Err() != nil {
		t.Errorf("Finish = %v, Err = %v", err, a.Err())
	}
	a.Bind(m)
	a.RET()
	w1, err1 := a.Finish()
	first := fmt.Sprintf("%08x", w1)
	w2, err2 := a.Finish()
	if err1 != nil || err2 != nil || first != fmt.Sprintf("%08x", w2) || first != "[d503201f 12345678 14000001 d65f03c0]" {
		t.Errorf("Finish twice: %s (%v), %08x (%v)", first, err1, w2, err2)
	}
	// Word obeys the sticky error.
	a.ADD(X0, X1, W2)
	a.Word(1)
	if a.Len() != 4 || a.Err() == nil {
		t.Errorf("after an error: Len = %d, Err = %v", a.Len(), a.Err())
	}
}

// TestOperandTraps pins operand-position rules (each outcome agrees with
// clang, see TestFuzzAssembler for the randomised differential check).
func TestOperandTraps(t *testing.T) {
	for _, c := range []struct {
		name string
		ok   bool
		f    func(a *Asm)
	}{
		{"add sp, sp, #16", true, func(a *Asm) { a.ADDImm(SP, SP, 16) }},
		{"add xzr, x0, #1", false, func(a *Asm) { a.ADDImm(XZR, X0, 1) }},
		{"adds sp, x0, #1", false, func(a *Asm) { a.ADDSImm(SP, X0, 1) }},
		{"adds xzr, sp, #1", true, func(a *Asm) { a.ADDSImm(XZR, SP, 1) }},
		{"cmp sp, #1", true, func(a *Asm) { a.CMPImm(SP, 1) }},
		{"cmp sp, x1", true, func(a *Asm) { a.CMP(SP, X1) }},
		{"cmp x1, sp", false, func(a *Asm) { a.CMP(X1, SP) }},
		{"add x0, x1, sp", false, func(a *Asm) { a.ADD(X0, X1, SP) }},
		{"add x0, sp, x1, lsr #1", false, func(a *Asm) { a.ADDShift(X0, SP, X1, LSR, 1) }},
		{"add x0, x1, x2, ror #1", false, func(a *Asm) { a.ADDShift(X0, X1, X2, ROR, 1) }},
		{"add w0, w1, w2, lsl #32", false, func(a *Asm) { a.ADDShift(W0, W1, W2, LSL, 32) }},
		{"add x0, x1, x2, uxtb", false, func(a *Asm) { a.ADDExt(X0, X1, X2, UXTB, 0) }},
		{"add x0, x1, sp, uxtx", false, func(a *Asm) { a.ADDExt(X0, X1, SP, UXTX, 0) }},
		{"add x0, x1, w2, sxtw #5", false, func(a *Asm) { a.ADDExt(X0, X1, W2, SXTW, 5) }},
		{"and sp, x0, #1", true, func(a *Asm) { a.ANDImm(SP, X0, 1) }},
		{"ands sp, x0, #1", false, func(a *Asm) { a.ANDSImm(SP, X0, 1) }},
		{"and x0, sp, #1", false, func(a *Asm) { a.ANDImm(X0, SP, 1) }},
		{"and w0, w1, #0x100000001", false, func(a *Asm) { a.ANDImm(W0, W1, 0x100000001) }},
		{"orr x0, x1, sp", false, func(a *Asm) { a.ORR(X0, X1, SP) }},
		{"mov sp, xzr", false, func(a *Asm) { a.MOV(SP, XZR) }},
		{"mov x0, w1", false, func(a *Asm) { a.MOV(X0, W1) }},
		{"mov w0, #1<<32", false, func(a *Asm) { a.MovImm(W0, 1<<32) }},
		{"movk w0, #1, lsl #32", false, func(a *Asm) { a.MOVK(W0, 1, 32) }},
		{"movz x0, #1, lsl #8", false, func(a *Asm) { a.MOVZ(X0, 1, 8) }},
		{"lsl w0, w1, #32", false, func(a *Asm) { a.LSL(W0, W1, 32) }},
		{"lsl x0, x1, #0", true, func(a *Asm) { a.LSL(X0, X1, 0) }},
		{"ubfm w0, w1, #32, #0", false, func(a *Asm) { a.UBFM(W0, W1, 32, 0) }},
		{"ubfx w0, w1, #31, #2", false, func(a *Asm) { a.UBFX(W0, W1, 31, 2) }},
		{"extr w0, w1, w2, #32", false, func(a *Asm) { a.EXTR(W0, W1, W2, 32) }},
		{"sxtw w0, w1", false, func(a *Asm) { a.SXTW(W0, W1) }},
		{"ldrsw w0, [x1]", false, func(a *Asm) { a.LDRSW(W0, Off(X1, 0)) }},
		{"ldr x0, [sp, x1]", true, func(a *Asm) { a.LDR(X0, Index(SP, X1, UXTX, false)) }},
		{"ldr x0, [x1, sp]", false, func(a *Asm) { a.LDR(X0, Index(X1, SP, UXTX, false)) }},
		{"ldr x0, [xzr]", false, func(a *Asm) { a.LDR(X0, Off(XZR, 0)) }},
		{"ldr x0, [w1]", false, func(a *Asm) { a.LDR(X0, Off(W1, 0)) }},
		{"ldr x0, [x1, x2, uxtw]", false, func(a *Asm) { a.LDR(X0, Index(X1, X2, UXTW, false)) }},
		{"ldr x0, [x1, #-257]", false, func(a *Asm) { a.LDR(X0, Off(X1, -257)) }},
		{"ldr x0, [x1, #257]", false, func(a *Asm) { a.LDR(X0, Off(X1, 257)) }},
		{"ldr x0, [x1, #32760]", true, func(a *Asm) { a.LDR(X0, Off(X1, 32760)) }},
		{"ldr x0, [x1, #32768]", false, func(a *Asm) { a.LDR(X0, Off(X1, 32768)) }},
		{"ldr x1, [x1, #8]!", false, func(a *Asm) { a.LDR(X1, PreIndex(X1, 8)) }},
		{"str xzr, [sp, #-16]!", true, func(a *Asm) { a.STR(XZR, PreIndex(SP, -16)) }},
		{"ldp x0, x0, [x1]", false, func(a *Asm) { a.LDP(X0, X0, Off(X1, 0)) }},
		{"ldp x0, x1, [x1], #16", false, func(a *Asm) { a.LDP(X0, X1, PostIndex(X1, 16)) }},
		{"stp x1, x2, [x1, #-16]!", false, func(a *Asm) { a.STP(X1, X2, PreIndex(X1, -16)) }},
		{"stp x1, x1, [sp, #-16]!", true, func(a *Asm) { a.STP(X1, X1, PreIndex(SP, -16)) }},
		{"stp x0, x1, [sp, #512]", false, func(a *Asm) { a.STP(X0, X1, Off(SP, 512)) }},
		{"stp w0, w1, [sp, #6]", false, func(a *Asm) { a.STP(W0, W1, Off(SP, 6)) }},
		{"ldar x0, [xzr]", false, func(a *Asm) { a.LDAR(X0, XZR) }},
		{"stlrb x0, [x1]", false, func(a *Asm) { a.STLRB(X0, X1) }},
		{"tbz w0, #32", false, func(a *Asm) { a.TBZ(W0, 32, a.NewLabel()) }},
		{"ccmp x0, #32", false, func(a *Asm) { a.CCMPImm(X0, 32, 0, EQ) }},
		{"ccmp x0, x1, #16", false, func(a *Asm) { a.CCMP(X0, X1, 16, EQ) }},
		{"cset x0, al", false, func(a *Asm) { a.CSET(X0, AL) }},
		{"adrp x0, 2^20 pages", false, func(a *Asm) { a.ADRP(X0, 1<<20) }},
		{"adr w0", false, func(a *Asm) { a.ADR(W0, a.NewLabel()) }},
		{"br sp", false, func(a *Asm) { a.BR(SP) }},
		{"msr nzcv, sp", false, func(a *Asm) { a.MSRNZCV(SP) }},
	} {
		var a Asm
		c.f(&a)
		if (a.Err() == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, a.Err(), c.ok)
		}
		if a.Err() != nil && a.Len() != 0 {
			t.Errorf("%s: %d words emitted with an error", c.name, a.Len())
		}
	}
}
