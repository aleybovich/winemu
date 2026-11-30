package jit

import (
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit/a64"
)

// Structural check of the shared variant (no functional test can observe
// the ordering of LDAR/STLR against plain LDR/STR): for every memory form,
// each access of the private variant (a register-offset LDR*/STR* at
// [X8, X10]) has a twin in the shared variant that is the acquire/release
// form of the same size and direction at [X8], and nothing else accesses
// [X8].
func TestSharedVariantUsesAcquireRelease(t *testing.T) {
	ops := []cpu.OpView{
		{Kind: cpu.KindMovRM64B, Base: 3, Disp: 8},
		{Kind: cpu.KindMovRM32, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovzxM8, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovzxM16, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovxM, Base: 3, Idx: cpu.NoReg, Imm: 1, Size: 8, Sub: 1},
		{Kind: cpu.KindMovsxdM, Base: 3, Idx: cpu.NoReg, Size: 8},
		{Kind: cpu.KindMovRM, Base: 3, Idx: cpu.NoReg, Size: 2},
		{Kind: cpu.KindMovMR64B, Base: 3},
		{Kind: cpu.KindMovMR32, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovMR16, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovMR8, Base: 3, Idx: cpu.NoReg},
		{Kind: cpu.KindMovMI, Base: 3, Idx: cpu.NoReg, Size: 2, Imm: 5},
		{Kind: cpu.KindMovMI64, Base: 3, Idx: cpu.NoReg, Imm: 5},
		{Kind: cpu.KindAluMR64B, Base: 3},                               // add [rbx], rax
		{Kind: cpu.KindAluMR, Base: 3, Idx: cpu.NoReg, Size: 1, Sub: 0}, // add byte
		{Kind: cpu.KindAluMI, Base: 3, Idx: cpu.NoReg, Size: 2, Sub: 7}, // cmp word
		{Kind: cpu.KindTestMR, Base: 3, Idx: cpu.NoReg, Size: 4},
		{Kind: cpu.KindIncDecM, Base: 3, Idx: cpu.NoReg, Size: 4},
		{Kind: cpu.KindAluRM64, Base: 3, Idx: cpu.NoReg},
	}
	for _, v := range ops {
		var a a64.Asm
		e := &emitter{a: &a, l: &cpu.JITLayout}
		slow := a.NewLabel()
		if err := e.emitMem(v, slow); err != nil {
			t.Fatalf("%v: %v", v.Kind, err)
		}
		for _, f := range e.tails {
			if err := e.emitTail(f); err != nil {
				t.Fatalf("%v: %v", v.Kind, err)
			}
		}
		for _, f := range e.ways { // the lookups' second-way probes (they access no [X8])
			e.emitWay(f)
		}
		a.Bind(slow)
		a.BRK(0)
		words, err := a.Finish()
		if err != nil {
			t.Fatalf("%v: %v", v.Kind, err)
		}
		type acc struct {
			size uint32
			load bool
		}
		var plain, ordered []acc
		other := 0
		for _, w := range words {
			rn := w >> 5 & 31
			switch {
			case w&0x3FFFFC00 == 0x08DFFC00 || w&0x3FFFFC00 == 0x089FFC00: // LDAR* / STLR*
				if rn == 8 {
					ordered = append(ordered, acc{w >> 30, w&(1<<22) != 0})
				}
			case w&0x3B200C00 == 0x38200800: // LDR*/STR* (register offset)
				if rn == 8 && w>>16&31 == 10 {
					plain = append(plain, acc{w >> 30, w&(1<<22) != 0})
				}
			case w&0x3B000000 == 0x39000000 || w&0x3B200C00 == 0x38000000: // unsigned / unscaled immediate
				if rn == 8 {
					other++
				}
			}
		}
		if len(plain) == 0 || len(plain) != len(ordered) || other != 0 {
			t.Fatalf("%v: plain %v, acquire/release %v, other [X8] accesses %d", v.Kind, plain, ordered, other)
		}
		for i := range plain {
			if plain[i] != ordered[i] {
				t.Errorf("%v: access %d: private %+v, shared %+v", v.Kind, i, plain[i], ordered[i])
			}
		}
	}
}
