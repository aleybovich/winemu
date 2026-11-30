package a64

import (
	"errors"
	"strings"
	"testing"
)

// TestLabelRange binds labels at simulated distances (bindAt with a position
// past the buffer) to check each displacement limit at its exact boundary.
func TestLabelRange(t *testing.T) {
	type kind struct {
		name  string
		emit  func(a *Asm, l Label)
		limit int // max forward distance in instructions (exclusive); backward limit is -limit inclusive
	}
	kinds := []kind{
		{"B", (*Asm).B, 1 << 25},
		{"BL", (*Asm).BL, 1 << 25},
		{"B.cond", func(a *Asm, l Label) { a.BCond(EQ, l) }, 1 << 18},
		{"CBZ", func(a *Asm, l Label) { a.CBZ(X0, l) }, 1 << 18},
		{"CBNZ", func(a *Asm, l Label) { a.CBNZ(W0, l) }, 1 << 18},
		{"TBZ", func(a *Asm, l Label) { a.TBZ(X0, 63, l) }, 1 << 13},
		{"TBNZ", func(a *Asm, l Label) { a.TBNZ(X0, 0, l) }, 1 << 13},
		{"ADR", func(a *Asm, l Label) { a.ADR(X0, l) }, 1 << 18},
	}
	for _, k := range kinds {
		for _, c := range []struct {
			d  int
			ok bool
		}{{k.limit - 1, true}, {k.limit, false}, {-k.limit, true}, {-k.limit - 1, false}} {
			var a Asm
			a.NOP() // the branch sits at index 1
			l := a.NewLabel()
			k.emit(&a, l)
			a.bindAt(l, 1+c.d)
			_, err := a.Finish()
			if c.ok && err != nil {
				t.Errorf("%s at %+d: %v", k.name, c.d, err)
			}
			if !c.ok && !errors.Is(err, ErrRange) {
				t.Errorf("%s at %+d: err = %v, want ErrRange", k.name, c.d, err)
			}
			if c.ok && err == nil {
				// The field must hold the displacement.
				w := a.buf[1]
				var got int
				switch k.name {
				case "B", "BL":
					got = int(int32(w<<6) >> 6)
				case "TBZ", "TBNZ":
					got = int(int32(w<<13) >> 18)
				case "ADR":
					got = int(int32(w<<8)>>13)<<2 | int(w>>29&3)
					got >>= 2
				default:
					got = int(int32(w<<8) >> 13)
				}
				if got != c.d {
					t.Errorf("%s at %+d: field holds %d", k.name, c.d, got)
				}
			}
		}
	}
}

func TestLabelErrors(t *testing.T) {
	var a Asm
	l := a.NewLabel()
	a.B(l)
	if _, err := a.Finish(); !errors.Is(err, ErrUnbound) {
		t.Errorf("unbound: %v", err)
	}

	a = Asm{}
	l = a.NewLabel()
	a.Bind(l)
	a.Bind(l)
	if _, err := a.Finish(); err == nil || !strings.Contains(err.Error(), "bound twice") {
		t.Errorf("double bind: %v", err)
	}

	a = Asm{}
	a.B(Label(3))
	if a.Err() == nil {
		t.Error("foreign label accepted by B")
	}
	a = Asm{}
	a.Bind(Label(-1))
	if a.Err() == nil {
		t.Error("foreign label accepted by Bind")
	}

	// Unused unbound labels are fine; Finish is repeatable.
	a = Asm{}
	a.NewLabel()
	l = a.NewLabel()
	a.CBZ(X1, l)
	a.Bind(l)
	w1, err1 := a.Finish()
	w1 = append([]uint32(nil), w1...)
	w2, err2 := a.Finish()
	if err1 != nil || err2 != nil || hexWords(w1) != hexWords(w2) || w1[0] != 0xb4000021 {
		t.Errorf("repeat Finish: %v %v %s %s", err1, err2, hexWords(w1), hexWords(w2))
	}
}

// TestInvalidOperands: every documented error case records an error, emits
// nothing, and makes later calls no-ops.
func TestInvalidOperands(t *testing.T) {
	bad := map[string]func(a *Asm){
		"MOVZ shift 8":          func(a *Asm) { a.MOVZ(X0, 1, 8) },
		"MOVZ W shift 32":       func(a *Asm) { a.MOVZ(W0, 1, 32) },
		"MOVK SP":               func(a *Asm) { a.MOVK(SP, 1, 0) },
		"MovImm W too big":      func(a *Asm) { a.MovImm(W0, 1<<32) },
		"MovImm SP":             func(a *Asm) { a.MovImm(SP, 1) },
		"MOV size mismatch":     func(a *Asm) { a.MOV(X0, W1) },
		"MOV SP,XZR":            func(a *Asm) { a.MOV(SP, XZR) },
		"MOV invalid reg":       func(a *Asm) { a.MOV(Reg(0x25), X0) },
		"ADD rm SP":             func(a *Asm) { a.ADD(X0, X1, SP) },
		"ADD size mismatch":     func(a *Asm) { a.ADD(X0, W1, X2) },
		"ADDS rd SP":            func(a *Asm) { a.ADDS(SP, X1, X2) },
		"ADDShift ROR":          func(a *Asm) { a.ADDShift(X0, X1, X2, ROR, 1) },
		"ADDShift amount 64":    func(a *Asm) { a.ADDShift(X0, X1, X2, LSL, 64) },
		"SUBShift W amount 32":  func(a *Asm) { a.SUBShift(W0, W1, W2, LSL, 32) },
		"ADDShift SP":           func(a *Asm) { a.ADDShift(SP, X1, X2, LSL, 0) },
		"ADDExt amount 5":       func(a *Asm) { a.ADDExt(X0, X1, W2, UXTW, 5) },
		"ADDExt rm X for UXTW":  func(a *Asm) { a.ADDExt(X0, X1, X2, UXTW, 0) },
		"ADDExt rm W for UXTX":  func(a *Asm) { a.ADDExt(X0, X1, W2, UXTX, 0) },
		"ADDExt W op rm X":      func(a *Asm) { a.ADDExt(W0, W1, X2, UXTX, 0) },
		"ADDExt rn XZR":         func(a *Asm) { a.ADDExt(X0, XZR, W2, UXTW, 0) },
		"SUBSExt rd SP":         func(a *Asm) { a.SUBSExt(SP, X1, W2, UXTW, 0) },
		"ADDImm 4097":           func(a *Asm) { a.ADDImm(X0, X1, 4097) },
		"ADDImm 1<<24":          func(a *Asm) { a.ADDImm(X0, X1, 1<<24) },
		"ADDImm rn XZR":         func(a *Asm) { a.ADDImm(X0, XZR, 1) },
		"ADDImm rd XZR":         func(a *Asm) { a.ADDImm(XZR, X1, 1) },
		"ADDSImm rd SP":         func(a *Asm) { a.ADDSImm(SP, X1, 1) },
		"CMPImm big":            func(a *Asm) { a.CMPImm(X0, 5000) },
		"CMP rm SP":             func(a *Asm) { a.CMP(X0, SP) },
		"NEG SP":                func(a *Asm) { a.NEG(SP, X0) },
		"ADC SP":                func(a *Asm) { a.ADC(X0, SP, X1) },
		"SBCS mismatch":         func(a *Asm) { a.SBCS(W0, W1, X2) },
		"AND SP":                func(a *Asm) { a.AND(SP, X1, X2) },
		"ORRShift amount 64":    func(a *Asm) { a.ORRShift(X0, X1, X2, ROR, 64) },
		"ANDImm 0":              func(a *Asm) { a.ANDImm(X0, X1, 0) },
		"ORRImm all ones":       func(a *Asm) { a.ORRImm(X0, X1, ^uint64(0)) },
		"EORImm W all ones":     func(a *Asm) { a.EORImm(W0, W1, 0xffffffff) },
		"ANDImm W high bits":    func(a *Asm) { a.ANDImm(W0, W1, 0x1_0000_00ff) },
		"ANDImm not bitmask":    func(a *Asm) { a.ANDImm(X0, X1, 0x1234) },
		"ANDImm rn SP":          func(a *Asm) { a.ANDImm(X0, SP, 0xff) },
		"ANDSImm rd SP":         func(a *Asm) { a.ANDSImm(SP, X1, 0xff) },
		"TSTImm 0":              func(a *Asm) { a.TSTImm(X1, 0) },
		"LSL 64":                func(a *Asm) { a.LSL(X0, X1, 64) },
		"LSR W 32":              func(a *Asm) { a.LSR(W0, W1, 32) },
		"ASR mismatch":          func(a *Asm) { a.ASR(X0, W1, 1) },
		"ROR 64":                func(a *Asm) { a.ROR(X0, X1, 64) },
		"LSLV SP":               func(a *Asm) { a.LSLV(X0, SP, X1) },
		"UBFM immr 64":          func(a *Asm) { a.UBFM(X0, X1, 64, 0) },
		"SBFM W imms 32":        func(a *Asm) { a.SBFM(W0, W1, 0, 32) },
		"UBFX width 0":          func(a *Asm) { a.UBFX(X0, X1, 0, 0) },
		"UBFX past end":         func(a *Asm) { a.UBFX(X0, X1, 60, 5) },
		"BFI W past end":        func(a *Asm) { a.BFI(W0, W1, 31, 2) },
		"SBFX lsb 64":           func(a *Asm) { a.SBFX(X0, X1, 64, 1) },
		"UXTB X dest":           func(a *Asm) { a.UXTB(X0, W1) },
		"SXTW W dest":           func(a *Asm) { a.SXTW(W0, W1) },
		"SXTB X source":         func(a *Asm) { a.SXTB(X0, X1) },
		"EXTR lsb 32 W":         func(a *Asm) { a.EXTR(W0, W1, W2, 32) },
		"LDR offset too big":    func(a *Asm) { a.LDR(X0, Off(X1, 8*4096)) },
		"LDR offset -257":       func(a *Asm) { a.LDR(X0, Off(X1, -257)) },
		"LDR misaligned big":    func(a *Asm) { a.LDR(X0, Off(X1, 257)) },
		"LDR zero Addr":         func(a *Asm) { a.LDR(X0, Addr{}) },
		"LDR base XZR":          func(a *Asm) { a.LDR(X0, Off(XZR, 0)) },
		"LDR base W":            func(a *Asm) { a.LDR(X0, Off(W1, 0)) },
		"LDR rt SP":             func(a *Asm) { a.LDR(SP, Off(X1, 0)) },
		"LDR pre 256":           func(a *Asm) { a.LDR(X0, PreIndex(X1, 256)) },
		"LDR post -257":         func(a *Asm) { a.LDR(X0, PostIndex(X1, -257)) },
		"LDR writeback rt=rn":   func(a *Asm) { a.LDR(X1, PostIndex(X1, 8)) },
		"STR writeback rt=rn":   func(a *Asm) { a.STR(W1, PreIndex(X1, 8)) },
		"LDR index SP":          func(a *Asm) { a.LDR(X0, Index(X1, SP, UXTX, false)) },
		"LDR UXTW X index":      func(a *Asm) { a.LDR(X0, Index(X1, X2, UXTW, false)) },
		"LDR UXTX W index":      func(a *Asm) { a.LDR(X0, Index(X1, W2, UXTX, false)) },
		"LDR extend UXTB":       func(a *Asm) { a.LDR(X0, Index(X1, W2, UXTB, false)) },
		"LDRB X rt":             func(a *Asm) { a.LDRB(X0, Off(X1, 0)) },
		"STRH X rt":             func(a *Asm) { a.STRH(X0, Off(X1, 0)) },
		"LDRSW W rt":            func(a *Asm) { a.LDRSW(W0, Off(X1, 0)) },
		"LDP same rt":           func(a *Asm) { a.LDP(X0, X0, Off(X1, 0)) },
		"LDP mismatch":          func(a *Asm) { a.LDP(X0, W2, Off(X1, 0)) },
		"LDP misaligned":        func(a *Asm) { a.LDP(X0, X2, Off(X1, 4)) },
		"LDP offset 512":        func(a *Asm) { a.LDP(X0, X2, Off(X1, 512)) },
		"STP W offset -260":     func(a *Asm) { a.STP(W0, W2, Off(X1, -260)) },
		"STP writeback rt2=rn":  func(a *Asm) { a.STP(X0, X1, PreIndex(X1, 16)) },
		"LDP index":             func(a *Asm) { a.LDP(X0, X2, Index(X1, X3, UXTX, false)) },
		"LDAR base XZR":         func(a *Asm) { a.LDAR(X0, XZR) },
		"LDARB X rt":            func(a *Asm) { a.LDARB(X0, X1) },
		"STLRH X rt":            func(a *Asm) { a.STLRH(X0, X1) },
		"STLR rt SP":            func(a *Asm) { a.STLR(SP, X1) },
		"CSEL mismatch":         func(a *Asm) { a.CSEL(X0, X1, W2, EQ) },
		"CSEL bad cond":         func(a *Asm) { a.CSEL(X0, X1, X2, Cond(16)) },
		"CSET AL":               func(a *Asm) { a.CSET(X0, AL) },
		"CSETM NV":              func(a *Asm) { a.CSETM(X0, NV) },
		"CCMP nzcv 16":          func(a *Asm) { a.CCMP(X0, X1, 16, EQ) },
		"CCMPImm imm 32":        func(a *Asm) { a.CCMPImm(X0, 32, 0, EQ) },
		"CCMN SP":               func(a *Asm) { a.CCMN(SP, X1, 0, EQ) },
		"BCond bad cond":        func(a *Asm) { l := a.NewLabel(); a.BCond(Cond(17), l) },
		"CBZ SP":                func(a *Asm) { l := a.NewLabel(); a.CBZ(SP, l) },
		"TBZ W bit 32":          func(a *Asm) { l := a.NewLabel(); a.TBZ(W0, 32, l) },
		"TBNZ bit 64":           func(a *Asm) { l := a.NewLabel(); a.TBNZ(X0, 64, l) },
		"BR XZR":                func(a *Asm) { a.BR(XZR) },
		"BLR SP":                func(a *Asm) { a.BLR(SP) },
		"BR W":                  func(a *Asm) { a.BR(W1) },
		"ADR W":                 func(a *Asm) { l := a.NewLabel(); a.ADR(W0, l) },
		"ADRP out of range":     func(a *Asm) { a.ADRP(X0, 1<<20) },
		"ADRP out of range neg": func(a *Asm) { a.ADRP(X0, -(1<<20)-1) },
		"MRS W":                 func(a *Asm) { a.MRSNZCV(W0) },
		"MSR SP":                func(a *Asm) { a.MSRNZCV(SP) },

		// multiply / divide, bit operations, CRC32C
		"MUL SP":              func(a *Asm) { a.MUL(SP, X1, X2) },
		"MADD mismatch ra":    func(a *Asm) { a.MADD(X0, X1, X2, W3) },
		"MSUB ra SP":          func(a *Asm) { a.MSUB(X0, X1, X2, SP) },
		"SMADDL W rd":         func(a *Asm) { a.SMADDL(W0, W1, W2, X3) },
		"UMADDL X rn":         func(a *Asm) { a.UMADDL(X0, X1, W2, X3) },
		"SMULL X rm":          func(a *Asm) { a.SMULL(X0, W1, X2) },
		"UMULL W rd":          func(a *Asm) { a.UMULL(W0, W1, W2) },
		"SMULH W":             func(a *Asm) { a.SMULH(W0, W1, W2) },
		"UMULH rm SP":         func(a *Asm) { a.UMULH(X0, X1, SP) },
		"UDIV mismatch":       func(a *Asm) { a.UDIV(X0, W1, X2) },
		"SDIV SP":             func(a *Asm) { a.SDIV(X0, SP, X2) },
		"CLZ mismatch":        func(a *Asm) { a.CLZ(W0, X1) },
		"RBIT SP":             func(a *Asm) { a.RBIT(SP, X1) },
		"REV32 W":             func(a *Asm) { a.REV32(W0, W1) },
		"REV mismatch":        func(a *Asm) { a.REV(X0, W1) },
		"BICS SP":             func(a *Asm) { a.BICS(SP, X1, X2) },
		"BICSShift amount 32": func(a *Asm) { a.BICSShift(W0, W1, W2, LSL, 32) },
		"UBFIZ past end":      func(a *Asm) { a.UBFIZ(X0, X1, 60, 5) },
		"SBFIZ W width 0":     func(a *Asm) { a.SBFIZ(W0, W1, 0, 0) },
		"CINC AL":             func(a *Asm) { a.CINC(X0, X1, AL) },
		"CNEG NV":             func(a *Asm) { a.CNEG(X0, X1, NV) },
		"CINV mismatch":       func(a *Asm) { a.CINV(X0, W1, EQ) },
		"CRC32CB X rd":        func(a *Asm) { a.CRC32CB(X0, W1, W2) },
		"CRC32CW X rm":        func(a *Asm) { a.CRC32CW(W0, W1, X2) },
		"CRC32CX W rm":        func(a *Asm) { a.CRC32CX(W0, W1, W2) },
		"CRC32CH rn SP":       func(a *Asm) { a.CRC32CH(W0, WSP, W2) },

		// SIMD&FP
		"VLDR bad view":         func(a *Asm) { a.VLDR(VReg(0xe0), Off(X1, 0)) },
		"VLDR Q misaligned big": func(a *Asm) { a.VLDR(V0, Off(X1, 4100)) },
		"VLDR Q offset 65536":   func(a *Asm) { a.VLDR(V0, Off(X1, 65536)) },
		"VSTR base XZR":         func(a *Asm) { a.VSTR(V0.D(), Off(XZR, 0)) },
		"VSTR pre 256":          func(a *Asm) { a.VSTR(V0.S(), PreIndex(X1, 256)) },
		"VLDR UXTW X index":     func(a *Asm) { a.VLDR(V0, Index(X1, X2, UXTW, false)) },
		"VLDR index SP":         func(a *Asm) { a.VLDR(V0, Index(X1, SP, UXTX, false)) },
		"VLDP B view":           func(a *Asm) { a.VLDP(V0.B(), V1.B(), Off(X1, 0)) },
		"VLDP mismatch":         func(a *Asm) { a.VLDP(V0.D(), V1, Off(X1, 0)) },
		"VLDP same":             func(a *Asm) { a.VLDP(V2, V2, PostIndex(X1, 32)) },
		"VSTP Q misaligned":     func(a *Asm) { a.VSTP(V0, V1, Off(X1, 8)) },
		"VSTP Q offset 1024":    func(a *Asm) { a.VSTP(V0, V1, Off(X1, 1024)) },
		"VSTP index":            func(a *Asm) { a.VSTP(V0, V1, Index(X1, X2, UXTX, false)) },
		"FMOV Q":                func(a *Asm) { a.FMOV(V0, V1) },
		"FMOV mismatch":         func(a *Asm) { a.FMOV(V0.S(), V1.D()) },
		"FMOV H":                func(a *Asm) { a.FMOV(V0.H(), V1.H()) },
		"FMOVToGP W from D":     func(a *Asm) { a.FMOVToGP(W0, V1.D()) },
		"FMOVToGP SP":           func(a *Asm) { a.FMOVToGP(SP, V1.D()) },
		"FMOVFromGP X to S":     func(a *Asm) { a.FMOVFromGP(V0.S(), X1) },
		"FMOVFromGP Q":          func(a *Asm) { a.FMOVFromGP(V0, X1) },
		"VAND D view":           func(a *Asm) { a.VAND(V0.D(), V1, V2) },
		"VEOR bad view":         func(a *Asm) { a.VEOR(V0, V1, VReg(0xa0)) },
		"VMOV S view":           func(a *Asm) { a.VMOV(V0, V1.S()) },
		"VNOT B view":           func(a *Asm) { a.VNOT(V0.B(), V1) },
		"MOVIZero D view":       func(a *Asm) { a.MOVIZero(V0.D()) },
		"VADD bad arrangement":  func(a *Asm) { a.VADD(Arr(4), V0, V1, V2) },
		"CMEQ D view":           func(a *Asm) { a.CMEQ(Arr4S, V0, V1.D(), V2) },
		"CMEQZero bad arr":      func(a *Asm) { a.CMEQZero(Arr(7), V0, V1) },
		"ADDV D":                func(a *Asm) { a.ADDV(V0.D(), V1) },
		"ADDV Q":                func(a *Asm) { a.ADDV(V0, V1) },
		"UMAXV vn S view":       func(a *Asm) { a.UMAXV(V0.S(), V1.S()) },
		"UMOV Q lane":           func(a *Asm) { a.UMOV(W0, V1, 0) },
		"UMOV B lane 16":        func(a *Asm) { a.UMOV(W0, V1.B(), 16) },
		"UMOV D lane 2":         func(a *Asm) { a.UMOV(X0, V1.D(), 2) },
		"UMOV X from S":         func(a *Asm) { a.UMOV(X0, V1.S(), 0) },
		"UMOV W from D":         func(a *Asm) { a.UMOV(W0, V1.D(), 0) },
		"UMOV SP":               func(a *Asm) { a.UMOV(WSP, V1.S(), 0) },
		"INS H lane 8":          func(a *Asm) { a.INS(V0.H(), 8, W1) },
		"INS X into S":          func(a *Asm) { a.INS(V0.S(), 0, X1) },
		"INS SP":                func(a *Asm) { a.INS(V0.D(), 0, SP) },
		"INSLane mismatch":      func(a *Asm) { a.INSLane(V0.S(), 0, V1.D(), 0) },
		"INSLane src lane 4":    func(a *Asm) { a.INSLane(V0.S(), 0, V1.S(), 4) },
		"INSLane Q":             func(a *Asm) { a.INSLane(V0, 0, V1, 0) },
		"DUP 2D from W":         func(a *Asm) { a.DUP(Arr2D, V0, W1) },
		"DUP 16B from X":        func(a *Asm) { a.DUP(Arr16B, V0, X1) },
		"DUP SP":                func(a *Asm) { a.DUP(Arr4S, V0, WSP) },
		"DUP S view":            func(a *Asm) { a.DUP(Arr4S, V0.S(), W1) },
		"DUP bad arrangement":   func(a *Asm) { a.DUP(Arr(4), V0, X1) },

		// wrong view / arrangement / width, one per remaining combination
		"SMULL W rd":           func(a *Asm) { a.SMULL(W0, W1, W2) },
		"SMULL X rn":           func(a *Asm) { a.SMULL(X0, X1, W2) },
		"UMULL X rm":           func(a *Asm) { a.UMULL(X0, W1, X2) },
		"SMADDL W ra":          func(a *Asm) { a.SMADDL(X0, W1, W2, W3) },
		"UMULH W rd only":      func(a *Asm) { a.UMULH(W0, X1, X2) },
		"SMULH W rm only":      func(a *Asm) { a.SMULH(X0, X1, W2) },
		"CRC32CX X rd":         func(a *Asm) { a.CRC32CX(X0, W1, X2) },
		"CRC32CX X rn":         func(a *Asm) { a.CRC32CX(W0, X1, X2) },
		"CRC32CB X rm":         func(a *Asm) { a.CRC32CB(W0, W1, X2) },
		"CRC32CH X rm":         func(a *Asm) { a.CRC32CH(W0, W1, X2) },
		"CRC32CW X rn":         func(a *Asm) { a.CRC32CW(W0, X1, W2) },
		"VLDP H view":          func(a *Asm) { a.VLDP(V0.H(), V1.H(), Off(X1, 0)) },
		"VSTP B view":          func(a *Asm) { a.VSTP(V0.B(), V1.B(), Off(X1, 0)) },
		"VSTP H view":          func(a *Asm) { a.VSTP(V0.H(), V1.H(), Off(X1, 0)) },
		"VSTP mismatch S Q":    func(a *Asm) { a.VSTP(V0.S(), V1, Off(X1, 0)) },
		"VLDP S offset 256":    func(a *Asm) { a.VLDP(V0.S(), V1.S(), Off(X1, 256)) },
		"VLDP D offset -520":   func(a *Asm) { a.VLDP(V0.D(), V1.D(), Off(X1, -520)) },
		"VLDP Q offset -1040":  func(a *Asm) { a.VLDP(V0, V1, PreIndex(X1, -1040)) },
		"VLDP base W":          func(a *Asm) { a.VLDP(V0, V1, Off(W1, 0)) },
		"VLDR B offset 4096":   func(a *Asm) { a.VLDR(V0.B(), Off(X1, 4096)) },
		"VLDR H offset 8192":   func(a *Asm) { a.VLDR(V0.H(), Off(X1, 8192)) },
		"VLDR S offset 16384":  func(a *Asm) { a.VLDR(V0.S(), Off(X1, 16384)) },
		"VLDR D offset 32768":  func(a *Asm) { a.VLDR(V0.D(), Off(X1, 32768)) },
		"VSTR Q offset -257":   func(a *Asm) { a.VSTR(V0, Off(X1, -257)) },
		"VSTR Q post -257":     func(a *Asm) { a.VSTR(V0, PostIndex(SP, -257)) },
		"VSTR UXTB index":      func(a *Asm) { a.VSTR(V0, Index(X1, W2, UXTB, false)) },
		"FMOV B":               func(a *Asm) { a.FMOV(V0.B(), V1.B()) },
		"FMOV D from Q":        func(a *Asm) { a.FMOV(V0.D(), V1) },
		"FMOVToGP X from S":    func(a *Asm) { a.FMOVToGP(X0, V1.S()) },
		"FMOVToGP W from H":    func(a *Asm) { a.FMOVToGP(W0, V1.H()) },
		"FMOVToGP X from Q":    func(a *Asm) { a.FMOVToGP(X0, V1) },
		"FMOVFromGP W to D":    func(a *Asm) { a.FMOVFromGP(V0.D(), W1) },
		"FMOVFromGP H":         func(a *Asm) { a.FMOVFromGP(V0.H(), W1) },
		"FMOVFromGP WSP":       func(a *Asm) { a.FMOVFromGP(V0.S(), WSP) },
		"VADD D views":         func(a *Asm) { a.VADD(Arr2D, V0.D(), V1.D(), V2.D()) },
		"VSUB S view":          func(a *Asm) { a.VSUB(Arr4S, V0, V1, V2.S()) },
		"CMEQ D views":         func(a *Asm) { a.CMEQ(Arr2D, V0.D(), V1.D(), V2.D()) },
		"CMEQZero D views":     func(a *Asm) { a.CMEQZero(Arr2D, V0.D(), V1.D()) },
		"VSUB bad arrangement": func(a *Asm) { a.VSUB(Arr(255), V0, V1, V2) },
		"VBIC H view":          func(a *Asm) { a.VBIC(V0, V1.H(), V2) },
		"VORR bad view":        func(a *Asm) { a.VORR(VReg(0xff), V1, V2) },
		"VORN B view":          func(a *Asm) { a.VORN(V0, V1, V2.B()) },
		"UMAXV D":              func(a *Asm) { a.UMAXV(V0.D(), V1) },
		"UMAXV Q":              func(a *Asm) { a.UMAXV(V0, V1) },
		"ADDV vn D view":       func(a *Asm) { a.ADDV(V0.S(), V1.D()) },
		"ADDV bad view":        func(a *Asm) { a.ADDV(VReg(0xa5), V1) },
		"UMOV X from B":        func(a *Asm) { a.UMOV(X0, V1.B(), 0) },
		"UMOV X from H":        func(a *Asm) { a.UMOV(X0, V1.H(), 0) },
		"UMOV H lane 8":        func(a *Asm) { a.UMOV(W0, V1.H(), 8) },
		"UMOV S lane 4":        func(a *Asm) { a.UMOV(W0, V1.S(), 4) },
		"UMOV bad view":        func(a *Asm) { a.UMOV(W0, VReg(0xc1), 0) },
		"INS B lane 16":        func(a *Asm) { a.INS(V0.B(), 16, W1) },
		"INS S lane 4":         func(a *Asm) { a.INS(V0.S(), 4, W1) },
		"INS D lane 2":         func(a *Asm) { a.INS(V0.D(), 2, X1) },
		"INS W into D":         func(a *Asm) { a.INS(V0.D(), 0, W1) },
		"INS X into B":         func(a *Asm) { a.INS(V0.B(), 0, X1) },
		"INS X into H":         func(a *Asm) { a.INS(V0.H(), 0, X1) },
		"INS Q":                func(a *Asm) { a.INS(V0, 0, X1) },
		"INSLane dst lane 2":   func(a *Asm) { a.INSLane(V0.D(), 2, V1.D(), 0) },
		"INSLane src lane 16":  func(a *Asm) { a.INSLane(V0.B(), 0, V1.B(), 16) },
		"INSLane src lane 8":   func(a *Asm) { a.INSLane(V0.H(), 0, V1.H(), 8) },
		"INSLane B from H":     func(a *Asm) { a.INSLane(V0.B(), 0, V1.H(), 0) },
		"INSLane src Q":        func(a *Asm) { a.INSLane(V0.D(), 0, V1, 0) },
		"INSLane huge lane":    func(a *Asm) { a.INSLane(V0.D(), 0, V1.D(), 1<<32) },
		"DUP 8H from X":        func(a *Asm) { a.DUP(Arr8H, V0, X1) },
		"DUP 4S from X":        func(a *Asm) { a.DUP(Arr4S, V0, X1) },
		"DUP 2D D view":        func(a *Asm) { a.DUP(Arr2D, V0.D(), X1) },
		"DUP 2D from SP":       func(a *Asm) { a.DUP(Arr2D, V0, SP) },
	}
	for name, f := range bad {
		var a Asm
		f(&a)
		if a.Err() == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if a.Len() != 0 {
			t.Errorf("%s: emitted %d words despite the error", name, a.Len())
		}
		first := a.Err()
		a.NOP()
		a.ADD(X0, X1, X2)
		if a.Len() != 0 || a.Err() != first {
			t.Errorf("%s: error not sticky", name)
		}
		if _, err := a.Finish(); err != first {
			t.Errorf("%s: Finish returned %v", name, err)
		}
	}
}

func TestRegNames(t *testing.T) {
	for r, s := range map[Reg]string{X0: "x0", X30: "x30", XZR: "xzr", SP: "sp", W7: "w7", WZR: "wzr", WSP: "wsp", Reg(0x25): "Reg(0x25)"} {
		if r.String() != s {
			t.Errorf("%#x: %q, want %q", uint8(r), r.String(), s)
		}
	}
	if X5.W() != W5 || W5.X() != X5 || SP.W() != WSP || !W0.Is32() || X0.Is32() {
		t.Error("size views")
	}
	for v, s := range map[VReg]string{V0: "q0", V31.D(): "d31", V7.S(): "s7", V7.H(): "h7", V1.B(): "b1", V9.B().Q(): "q9", VReg(0xa0): "VReg(0xa0)"} {
		if v.String() != s {
			t.Errorf("%#x: %q, want %q", uint8(v), v.String(), s)
		}
	}
	for r, s := range map[Arr]string{Arr16B: "16b", Arr8H: "8h", Arr4S: "4s", Arr2D: "2d", Arr(4): "Arr(4)"} {
		if r.String() != s {
			t.Errorf("Arr %d: %q, want %q", uint8(r), r.String(), s)
		}
	}
	for c := EQ; c <= LE; c++ {
		if c.Invert().Invert() != c || c.Invert() == c {
			t.Errorf("Invert %v", c)
		}
	}
}
