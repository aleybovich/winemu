package a64

// ---- Moves ----

func (a *Asm) movWide(op string, base uint32, rd Reg, imm uint16, shift uint) {
	if !a.gp(op, rd) {
		return
	}
	if shift%16 != 0 || shift >= rd.bits() {
		a.fail(op, "shift %d: want 0, 16 (or 32, 48 for X registers)", shift)
		return
	}
	a.emit(sf(rd) | base | uint32(shift/16)<<21 | uint32(imm)<<5 | rd.num())
}

// MOVZ: rd = imm << shift.
func (a *Asm) MOVZ(rd Reg, imm uint16, shift uint) { a.movWide("MOVZ", 0x52800000, rd, imm, shift) }

// MOVN: rd = ^(imm << shift).
func (a *Asm) MOVN(rd Reg, imm uint16, shift uint) { a.movWide("MOVN", 0x12800000, rd, imm, shift) }

// MOVK: replaces the 16 bits of rd at shift with imm.
func (a *Asm) MOVK(rd Reg, imm uint16, shift uint) { a.movWide("MOVK", 0x72800000, rd, imm, shift) }

// MovImm loads v into rd with the shortest sequence among: one MOVZ, MOVN or
// ORR (bitmask immediate); ORR followed by one MOVK; MOVZ or MOVN followed by
// MOVKs. For a W register v must fit in 32 bits.
func (a *Asm) MovImm(rd Reg, v uint64) {
	const op = "MovImm"
	if !a.gp(op, rd) {
		return
	}
	n := int(rd.bits() / 16)
	if rd.Is32() && v>>32 != 0 {
		a.fail(op, "%#x does not fit in %v", v, rd)
		return
	}
	hw := func(x uint64, i int) uint16 { return uint16(x >> (16 * i)) }
	zeros, ones := 0, 0
	for i := range n {
		switch hw(v, i) {
		case 0:
			zeros++
		case 0xffff:
			ones++
		}
	}
	if zeros == n || ones == n || n-zeros == 1 || n-ones == 1 {
		// one MOVZ or MOVN
	} else if _, ok := LogicalImm(v, !rd.Is32()); ok {
		a.ORRImm(rd, zr(rd), v)
		return
	} else if n-max(zeros, ones) > 2 {
		// ORR + MOVK: replace one halfword so that the rest is a bitmask.
		for i := range n {
			for _, fill := range []uint64{0, 0xffff, uint64(hw(v, (i+1)%n)), uint64(hw(v, (i+n-1)%n))} {
				c := v&^(0xffff<<(16*i)) | fill<<(16*i)
				if _, ok := LogicalImm(c, !rd.Is32()); ok {
					a.ORRImm(rd, zr(rd), c)
					a.MOVK(rd, hw(v, i), uint(16*i))
					return
				}
			}
		}
	}
	if ones > zeros {
		first := true
		for i := range n {
			h := hw(v, i)
			if h == 0xffff {
				continue
			}
			if first {
				a.MOVN(rd, ^h, uint(16*i))
				first = false
			} else {
				a.MOVK(rd, h, uint(16*i))
			}
		}
		if first {
			a.MOVN(rd, 0, 0)
		}
		return
	}
	first := true
	for i := range n {
		h := hw(v, i)
		if h == 0 {
			continue
		}
		if first {
			a.MOVZ(rd, h, uint(16*i))
			first = false
		} else {
			a.MOVK(rd, h, uint(16*i))
		}
	}
	if first {
		a.MOVZ(rd, 0, 0)
	}
}

// MOV copies rn to rd (same size). Either may be SP (ADD #0); otherwise
// ORR rd, zr, rn is used. SP to or from the zero register is an error.
func (a *Asm) MOV(rd, rn Reg) {
	const op = "MOV"
	if !rd.valid() || !rn.valid() || !a.same(op, rd, rn) {
		a.fail(op, "invalid operands %v, %v", rd, rn)
		return
	}
	if rd.isSP() || rn.isSP() {
		if !a.gpsp(op, rd, rn) {
			return
		}
		a.emit(sf(rd) | 0x11000000 | rn.num()<<5 | rd.num())
		return
	}
	a.emit(sf(rd) | 0x2A000000 | rn.num()<<16 | 31<<5 | rd.num())
}

// ---- Add / subtract ----

const (
	opADD  = 0x0B000000
	opADDS = 0x2B000000
	opSUB  = 0x4B000000
	opSUBS = 0x6B000000
)

var addSubNames = map[uint32]string{opADD: "ADD", opADDS: "ADDS", opSUB: "SUB", opSUBS: "SUBS"}

func setsFlags(base uint32) bool { return base&(1<<29) != 0 }

func (a *Asm) addSubShift(base uint32, rd, rn, rm Reg, sh Shift, amt uint) {
	op := addSubNames[base]
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) {
		return
	}
	if sh > ASR || amt >= rd.bits() {
		a.fail(op, "shift %v #%d not encodable", sh, amt)
		return
	}
	a.emit(sf(rd) | base | uint32(sh)<<22 | rm.num()<<16 | uint32(amt)<<10 | rn.num()<<5 | rd.num())
}

func (a *Asm) addSubExt(base uint32, rd, rn, rm Reg, ext Extend, amt uint) {
	op := addSubNames[base]
	if setsFlags(base) {
		if !a.gp(op, rd) {
			return
		}
	} else if !a.gpsp(op, rd) {
		return
	}
	if !a.gpsp(op, rn) || !a.gp(op, rm) || !a.same(op, rd, rn) {
		return
	}
	if ext > SXTX || amt > 4 {
		a.fail(op, "extend %v #%d not encodable", ext, amt)
		return
	}
	if wantX := !rd.Is32() && ext&3 == 3; rm.Is32() == wantX {
		a.fail(op, "%v: wrong register size for extend %v", rm, ext)
		return
	}
	a.emit(sf(rd) | base | 1<<21 | rm.num()<<16 | uint32(ext)<<13 | uint32(amt)<<10 | rn.num()<<5 | rd.num())
}

// AddSubImmOK reports whether imm is encodable as an ADD/SUB immediate
// (12 bits, optionally shifted left by 12).
func AddSubImmOK(imm uint64) bool { return imm < 1<<12 || (imm&0xfff == 0 && imm < 1<<24) }

func (a *Asm) addSubImm(base uint32, rd, rn Reg, imm uint64) {
	op := addSubNames[base]
	if setsFlags(base) {
		if !a.gp(op, rd) {
			return
		}
	} else if !a.gpsp(op, rd) {
		return
	}
	if !a.gpsp(op, rn) || !a.same(op, rd, rn) {
		return
	}
	if !AddSubImmOK(imm) {
		a.fail(op, "immediate %#x not encodable", imm)
		return
	}
	var sh uint32
	if imm >= 1<<12 {
		sh, imm = 1<<22, imm>>12
	}
	a.emit(sf(rd) | base&0x60000000 | 0x11000000 | sh | uint32(imm)<<10 | rn.num()<<5 | rd.num())
}

// addSubReg picks the shifted-register form, or the extended-register form
// (LSL #0) when rd or rn is SP.
func (a *Asm) addSubReg(base uint32, rd, rn, rm Reg) {
	if rd.isSP() || rn.isSP() {
		ext := UXTX
		if rd.Is32() {
			ext = UXTW
		}
		a.addSubExt(base, rd, rn, rm, ext, 0)
		return
	}
	a.addSubShift(base, rd, rn, rm, LSL, 0)
}

// ADD rd = rn + rm. rd and rn may be SP.
func (a *Asm) ADD(rd, rn, rm Reg) { a.addSubReg(opADD, rd, rn, rm) }

// ADDS rd = rn + rm, setting flags. rn may be SP.
func (a *Asm) ADDS(rd, rn, rm Reg) { a.addSubReg(opADDS, rd, rn, rm) }

// SUB rd = rn - rm. rd and rn may be SP.
func (a *Asm) SUB(rd, rn, rm Reg) { a.addSubReg(opSUB, rd, rn, rm) }

// SUBS rd = rn - rm, setting flags. rn may be SP.
func (a *Asm) SUBS(rd, rn, rm Reg) { a.addSubReg(opSUBS, rd, rn, rm) }

// ADDShift rd = rn + (rm sh amt); sh is LSL, LSR or ASR. No SP.
func (a *Asm) ADDShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.addSubShift(opADD, rd, rn, rm, sh, amt)
}

// ADDSShift is ADDShift setting flags.
func (a *Asm) ADDSShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.addSubShift(opADDS, rd, rn, rm, sh, amt)
}

// SUBShift rd = rn - (rm sh amt).
func (a *Asm) SUBShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.addSubShift(opSUB, rd, rn, rm, sh, amt)
}

// SUBSShift is SUBShift setting flags.
func (a *Asm) SUBSShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.addSubShift(opSUBS, rd, rn, rm, sh, amt)
}

// ADDExt rd = rn + (extend(rm) << amt), amt 0..4. rm is X for UXTX/SXTX on
// X operations and W otherwise. rd (not for ADDS/SUBS) and rn may be SP.
func (a *Asm) ADDExt(rd, rn, rm Reg, ext Extend, amt uint) {
	a.addSubExt(opADD, rd, rn, rm, ext, amt)
}

// ADDSExt is ADDExt setting flags.
func (a *Asm) ADDSExt(rd, rn, rm Reg, ext Extend, amt uint) {
	a.addSubExt(opADDS, rd, rn, rm, ext, amt)
}

// SUBExt rd = rn - (extend(rm) << amt).
func (a *Asm) SUBExt(rd, rn, rm Reg, ext Extend, amt uint) {
	a.addSubExt(opSUB, rd, rn, rm, ext, amt)
}

// SUBSExt is SUBExt setting flags.
func (a *Asm) SUBSExt(rd, rn, rm Reg, ext Extend, amt uint) {
	a.addSubExt(opSUBS, rd, rn, rm, ext, amt)
}

// ADDImm rd = rn + imm (see AddSubImmOK). rd and rn may be SP.
func (a *Asm) ADDImm(rd, rn Reg, imm uint64) { a.addSubImm(opADD, rd, rn, imm) }

// ADDSImm is ADDImm setting flags; rd may not be SP.
func (a *Asm) ADDSImm(rd, rn Reg, imm uint64) { a.addSubImm(opADDS, rd, rn, imm) }

// SUBImm rd = rn - imm.
func (a *Asm) SUBImm(rd, rn Reg, imm uint64) { a.addSubImm(opSUB, rd, rn, imm) }

// SUBSImm is SUBImm setting flags; rd may not be SP.
func (a *Asm) SUBSImm(rd, rn Reg, imm uint64) { a.addSubImm(opSUBS, rd, rn, imm) }

// CMP sets flags for rn - rm. rn may be SP.
func (a *Asm) CMP(rn, rm Reg) { a.addSubReg(opSUBS, zr(rn), rn, rm) }

// CMPImm sets flags for rn - imm.
func (a *Asm) CMPImm(rn Reg, imm uint64) { a.addSubImm(opSUBS, zr(rn), rn, imm) }

// CMN sets flags for rn + rm. rn may be SP.
func (a *Asm) CMN(rn, rm Reg) { a.addSubReg(opADDS, zr(rn), rn, rm) }

// CMNImm sets flags for rn + imm.
func (a *Asm) CMNImm(rn Reg, imm uint64) { a.addSubImm(opADDS, zr(rn), rn, imm) }

// NEG rd = -rm.
func (a *Asm) NEG(rd, rm Reg) { a.addSubShift(opSUB, rd, zr(rd), rm, LSL, 0) }

// NEGS rd = -rm, setting flags.
func (a *Asm) NEGS(rd, rm Reg) { a.addSubShift(opSUBS, rd, zr(rd), rm, LSL, 0) }

// ---- Add / subtract with carry ----

func (a *Asm) carry(op string, base uint32, rd, rn, rm Reg) {
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) {
		return
	}
	a.emit(sf(rd) | base | rm.num()<<16 | rn.num()<<5 | rd.num())
}

// ADC rd = rn + rm + C.
func (a *Asm) ADC(rd, rn, rm Reg) { a.carry("ADC", 0x1A000000, rd, rn, rm) }

// ADCS is ADC setting flags.
func (a *Asm) ADCS(rd, rn, rm Reg) { a.carry("ADCS", 0x3A000000, rd, rn, rm) }

// SBC rd = rn - rm - !C.
func (a *Asm) SBC(rd, rn, rm Reg) { a.carry("SBC", 0x5A000000, rd, rn, rm) }

// SBCS is SBC setting flags.
func (a *Asm) SBCS(rd, rn, rm Reg) { a.carry("SBCS", 0x7A000000, rd, rn, rm) }

// ---- Logical ----

const (
	opAND  = 0x0A000000
	opBIC  = 0x0A200000
	opORR  = 0x2A000000
	opORN  = 0x2A200000
	opEOR  = 0x4A000000
	opEON  = 0x4A200000
	opANDS = 0x6A000000
	opBICS = 0x6A200000
)

var logicNames = map[uint32]string{opAND: "AND", opBIC: "BIC", opORR: "ORR", opORN: "ORN", opEOR: "EOR", opEON: "EON", opANDS: "ANDS", opBICS: "BICS"}

// logicImmNames are the names of the immediate forms (logicImm), made once:
// a concatenation per instruction would allocate.
var logicImmNames = func() map[uint32]string {
	m := make(map[uint32]string, len(logicNames))
	for k, v := range logicNames {
		m[k] = v + "Imm"
	}
	return m
}()

func (a *Asm) logicShift(base uint32, rd, rn, rm Reg, sh Shift, amt uint) {
	op := logicNames[base]
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) {
		return
	}
	if sh > ROR || amt >= rd.bits() {
		a.fail(op, "shift %v #%d not encodable", sh, amt)
		return
	}
	a.emit(sf(rd) | base | uint32(sh)<<22 | rm.num()<<16 | uint32(amt)<<10 | rn.num()<<5 | rd.num())
}

func (a *Asm) logicImm(base uint32, rd, rn Reg, imm uint64) {
	op := logicImmNames[base]
	if base == opANDS {
		if !a.gp(op, rd) {
			return
		}
	} else if !a.gpsp(op, rd) {
		return
	}
	if !a.gp(op, rn) || !a.same(op, rd, rn) {
		return
	}
	enc, ok := LogicalImm(imm, !rd.Is32())
	if !ok {
		a.fail(op, "%#x is not a %d-bit bitmask immediate", imm, rd.bits())
		return
	}
	a.emit(sf(rd) | (base & 0x60000000) | 0x12000000 | enc<<10 | rn.num()<<5 | rd.num())
}

// AND rd = rn & rm.
func (a *Asm) AND(rd, rn, rm Reg) { a.logicShift(opAND, rd, rn, rm, LSL, 0) }

// ANDS rd = rn & rm, setting N and Z (C = V = 0).
func (a *Asm) ANDS(rd, rn, rm Reg) { a.logicShift(opANDS, rd, rn, rm, LSL, 0) }

// ORR rd = rn | rm.
func (a *Asm) ORR(rd, rn, rm Reg) { a.logicShift(opORR, rd, rn, rm, LSL, 0) }

// EOR rd = rn ^ rm.
func (a *Asm) EOR(rd, rn, rm Reg) { a.logicShift(opEOR, rd, rn, rm, LSL, 0) }

// BIC rd = rn &^ rm.
func (a *Asm) BIC(rd, rn, rm Reg) { a.logicShift(opBIC, rd, rn, rm, LSL, 0) }

// ORN rd = rn | ^rm.
func (a *Asm) ORN(rd, rn, rm Reg) { a.logicShift(opORN, rd, rn, rm, LSL, 0) }

// EON rd = rn ^ ^rm.
func (a *Asm) EON(rd, rn, rm Reg) { a.logicShift(opEON, rd, rn, rm, LSL, 0) }

// ANDShift rd = rn & (rm sh amt); any shift type including ROR.
func (a *Asm) ANDShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opAND, rd, rn, rm, sh, amt)
}

// ANDSShift is ANDShift setting flags.
func (a *Asm) ANDSShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opANDS, rd, rn, rm, sh, amt)
}

// ORRShift rd = rn | (rm sh amt).
func (a *Asm) ORRShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opORR, rd, rn, rm, sh, amt)
}

// EORShift rd = rn ^ (rm sh amt).
func (a *Asm) EORShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opEOR, rd, rn, rm, sh, amt)
}

// BICShift rd = rn &^ (rm sh amt).
func (a *Asm) BICShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opBIC, rd, rn, rm, sh, amt)
}

// ORNShift rd = rn | ^(rm sh amt).
func (a *Asm) ORNShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opORN, rd, rn, rm, sh, amt)
}

// EONShift rd = rn ^ ^(rm sh amt).
func (a *Asm) EONShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opEON, rd, rn, rm, sh, amt)
}

// ANDImm rd = rn & imm (bitmask immediate, see LogicalImm). rd may be SP.
func (a *Asm) ANDImm(rd, rn Reg, imm uint64) { a.logicImm(opAND, rd, rn, imm) }

// ANDSImm is ANDImm setting flags; rd may not be SP.
func (a *Asm) ANDSImm(rd, rn Reg, imm uint64) { a.logicImm(opANDS, rd, rn, imm) }

// ORRImm rd = rn | imm. rd may be SP.
func (a *Asm) ORRImm(rd, rn Reg, imm uint64) { a.logicImm(opORR, rd, rn, imm) }

// EORImm rd = rn ^ imm. rd may be SP.
func (a *Asm) EORImm(rd, rn Reg, imm uint64) { a.logicImm(opEOR, rd, rn, imm) }

// MVN rd = ^rm.
func (a *Asm) MVN(rd, rm Reg) { a.logicShift(opORN, rd, zr(rd), rm, LSL, 0) }

// TST sets N and Z for rn & rm.
func (a *Asm) TST(rn, rm Reg) { a.logicShift(opANDS, zr(rn), rn, rm, LSL, 0) }

// TSTImm sets N and Z for rn & imm.
func (a *Asm) TSTImm(rn Reg, imm uint64) { a.logicImm(opANDS, zr(rn), rn, imm) }

// ---- Shifts ----

func (a *Asm) shiftV(op string, op2 uint32, rd, rn, rm Reg) {
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) {
		return
	}
	a.emit(sf(rd) | 0x1AC02000 | op2<<10 | rm.num()<<16 | rn.num()<<5 | rd.num())
}

// LSLV rd = rn << (rm mod size).
func (a *Asm) LSLV(rd, rn, rm Reg) { a.shiftV("LSLV", 0, rd, rn, rm) }

// LSRV rd = rn >> (rm mod size), logical.
func (a *Asm) LSRV(rd, rn, rm Reg) { a.shiftV("LSRV", 1, rd, rn, rm) }

// ASRV rd = rn >> (rm mod size), arithmetic.
func (a *Asm) ASRV(rd, rn, rm Reg) { a.shiftV("ASRV", 2, rd, rn, rm) }

// RORV rd = rn rotated right by (rm mod size).
func (a *Asm) RORV(rd, rn, rm Reg) { a.shiftV("RORV", 3, rd, rn, rm) }

func (a *Asm) shiftAmt(op string, rd Reg, sh uint) bool {
	if sh >= rd.bits() {
		a.fail(op, "shift #%d out of range for %v", sh, rd)
		return false
	}
	return true
}

// LSL rd = rn << sh (UBFM alias).
func (a *Asm) LSL(rd, rn Reg, sh uint) {
	if a.shiftAmt("LSL", rd, sh) {
		s := rd.bits()
		a.bitfield("LSL", 0x53000000, rd, rn, (s-sh)%s, s-1-sh)
	}
}

// LSR rd = rn >> sh, logical (UBFM alias).
func (a *Asm) LSR(rd, rn Reg, sh uint) {
	if a.shiftAmt("LSR", rd, sh) {
		a.bitfield("LSR", 0x53000000, rd, rn, sh, rd.bits()-1)
	}
}

// ASR rd = rn >> sh, arithmetic (SBFM alias).
func (a *Asm) ASR(rd, rn Reg, sh uint) {
	if a.shiftAmt("ASR", rd, sh) {
		a.bitfield("ASR", 0x13000000, rd, rn, sh, rd.bits()-1)
	}
}

// ROR rd = rn rotated right by sh (EXTR alias).
func (a *Asm) ROR(rd, rn Reg, sh uint) { a.extr("ROR", rd, rn, rn, sh) }

// ---- Bitfield ----

func (a *Asm) bitfield(op string, base uint32, rd, rn Reg, immr, imms uint) {
	if !a.gp(op, rd, rn) || !a.same(op, rd, rn) {
		return
	}
	if immr >= rd.bits() || imms >= rd.bits() {
		a.fail(op, "immr #%d / imms #%d out of range", immr, imms)
		return
	}
	n := uint32(0)
	if !rd.Is32() {
		n = 1 << 22
	}
	a.emit(sf(rd) | base | n | uint32(immr)<<16 | uint32(imms)<<10 | rn.num()<<5 | rd.num())
}

// UBFM is the unsigned bitfield move.
func (a *Asm) UBFM(rd, rn Reg, immr, imms uint) { a.bitfield("UBFM", 0x53000000, rd, rn, immr, imms) }

// SBFM is the signed bitfield move.
func (a *Asm) SBFM(rd, rn Reg, immr, imms uint) { a.bitfield("SBFM", 0x13000000, rd, rn, immr, imms) }

// BFM is the bitfield move (other bits of rd kept).
func (a *Asm) BFM(rd, rn Reg, immr, imms uint) { a.bitfield("BFM", 0x33000000, rd, rn, immr, imms) }

func (a *Asm) field(op string, rd Reg, lsb, width uint) bool {
	if width < 1 || lsb >= rd.bits() || width > rd.bits()-lsb {
		a.fail(op, "field lsb #%d width #%d out of range for %v", lsb, width, rd)
		return false
	}
	return true
}

// UBFX rd = zero-extended bits [lsb, lsb+width) of rn.
func (a *Asm) UBFX(rd, rn Reg, lsb, width uint) {
	if a.field("UBFX", rd, lsb, width) {
		a.bitfield("UBFX", 0x53000000, rd, rn, lsb, lsb+width-1)
	}
}

// SBFX rd = sign-extended bits [lsb, lsb+width) of rn.
func (a *Asm) SBFX(rd, rn Reg, lsb, width uint) {
	if a.field("SBFX", rd, lsb, width) {
		a.bitfield("SBFX", 0x13000000, rd, rn, lsb, lsb+width-1)
	}
}

// BFI inserts the low width bits of rn into rd at lsb.
func (a *Asm) BFI(rd, rn Reg, lsb, width uint) {
	if a.field("BFI", rd, lsb, width) {
		s := rd.bits()
		a.bitfield("BFI", 0x33000000, rd, rn, (s-lsb)%s, width-1)
	}
}

// BFXIL replaces the low width bits of rd with bits [lsb, lsb+width) of rn.
func (a *Asm) BFXIL(rd, rn Reg, lsb, width uint) {
	if a.field("BFXIL", rd, lsb, width) {
		a.bitfield("BFXIL", 0x33000000, rd, rn, lsb, lsb+width-1)
	}
}

// extend aliases: rn is always a W register; rd may be W or X where allowed.
func (a *Asm) xt(op string, base uint32, rd, rn Reg, imms uint, allowW, allowX bool) {
	if !a.gp(op, rd, rn) || !a.is32(op, rn) {
		return
	}
	if (rd.Is32() && !allowW) || (!rd.Is32() && !allowX) {
		a.fail(op, "%v: wrong destination size", rd)
		return
	}
	a.bitfield(op, base, rd, rn.X()|rd&regW, 0, imms)
}

// UXTB rd = zero-extended low byte of rn (W registers only).
func (a *Asm) UXTB(rd, rn Reg) { a.xt("UXTB", 0x53000000, rd, rn, 7, true, false) }

// UXTH rd = zero-extended low halfword of rn (W registers only).
func (a *Asm) UXTH(rd, rn Reg) { a.xt("UXTH", 0x53000000, rd, rn, 15, true, false) }

// SXTB rd (W or X) = sign-extended low byte of rn (W).
func (a *Asm) SXTB(rd, rn Reg) { a.xt("SXTB", 0x13000000, rd, rn, 7, true, true) }

// SXTH rd (W or X) = sign-extended low halfword of rn (W).
func (a *Asm) SXTH(rd, rn Reg) { a.xt("SXTH", 0x13000000, rd, rn, 15, true, true) }

// SXTW rd (X) = sign-extended rn (W).
func (a *Asm) SXTW(rd, rn Reg) { a.xt("SXTW", 0x13000000, rd, rn, 31, false, true) }

func (a *Asm) extr(op string, rd, rn, rm Reg, lsb uint) {
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) {
		return
	}
	if lsb >= rd.bits() {
		a.fail(op, "lsb #%d out of range for %v", lsb, rd)
		return
	}
	base := uint32(0x13800000)
	if !rd.Is32() {
		base = 0x93C00000
	}
	a.emit(base | rm.num()<<16 | uint32(lsb)<<10 | rn.num()<<5 | rd.num())
}

// EXTR rd = bits [lsb, lsb+size) of the concatenation rn:rm.
func (a *Asm) EXTR(rd, rn, rm Reg, lsb uint) { a.extr("EXTR", rd, rn, rm, lsb) }

// ---- Conditional ----

func (a *Asm) csel(op string, base uint32, rd, rn, rm Reg, c Cond) {
	if !a.gp(op, rd, rn, rm) || !a.same(op, rd, rn, rm) || !a.cond(op, c) {
		return
	}
	a.emit(sf(rd) | base | rm.num()<<16 | uint32(c)<<12 | rn.num()<<5 | rd.num())
}

// CSEL rd = c ? rn : rm.
func (a *Asm) CSEL(rd, rn, rm Reg, c Cond) { a.csel("CSEL", 0x1A800000, rd, rn, rm, c) }

// CSINC rd = c ? rn : rm+1.
func (a *Asm) CSINC(rd, rn, rm Reg, c Cond) { a.csel("CSINC", 0x1A800400, rd, rn, rm, c) }

// CSINV rd = c ? rn : ^rm.
func (a *Asm) CSINV(rd, rn, rm Reg, c Cond) { a.csel("CSINV", 0x5A800000, rd, rn, rm, c) }

// CSNEG rd = c ? rn : -rm.
func (a *Asm) CSNEG(rd, rn, rm Reg, c Cond) { a.csel("CSNEG", 0x5A800400, rd, rn, rm, c) }

func (a *Asm) cset(op string, base uint32, rd Reg, c Cond) {
	if c >= AL {
		a.fail(op, "condition %v has no inverse", c)
		return
	}
	a.csel(op, base, rd, zr(rd), zr(rd), c.Invert())
}

// CSET rd = c ? 1 : 0. c must not be AL or NV.
func (a *Asm) CSET(rd Reg, c Cond) { a.cset("CSET", 0x1A800400, rd, c) }

// CSETM rd = c ? -1 : 0. c must not be AL or NV.
func (a *Asm) CSETM(rd Reg, c Cond) { a.cset("CSETM", 0x5A800000, rd, c) }

func (a *Asm) ccmp(op string, base uint32, rn Reg, rm uint32, nzcv uint8, c Cond) {
	if !a.cond(op, c) {
		return
	}
	if nzcv > 15 {
		a.fail(op, "nzcv #%d out of range", nzcv)
		return
	}
	a.emit(sf(rn) | base | rm<<16 | uint32(c)<<12 | rn.num()<<5 | uint32(nzcv))
}

// CCMP: flags = c ? flags(rn - rm) : nzcv.
func (a *Asm) CCMP(rn, rm Reg, nzcv uint8, c Cond) {
	if a.gp("CCMP", rn, rm) && a.same("CCMP", rn, rm) {
		a.ccmp("CCMP", 0x7A400000, rn, rm.num(), nzcv, c)
	}
}

// CCMN: flags = c ? flags(rn + rm) : nzcv.
func (a *Asm) CCMN(rn, rm Reg, nzcv uint8, c Cond) {
	if a.gp("CCMN", rn, rm) && a.same("CCMN", rn, rm) {
		a.ccmp("CCMN", 0x3A400000, rn, rm.num(), nzcv, c)
	}
}

// CCMPImm: flags = c ? flags(rn - imm) : nzcv; imm 0..31.
func (a *Asm) CCMPImm(rn Reg, imm uint8, nzcv uint8, c Cond) {
	a.ccmpImm("CCMPImm", 0x7A400800, rn, imm, nzcv, c)
}

// CCMNImm: flags = c ? flags(rn + imm) : nzcv; imm 0..31.
func (a *Asm) CCMNImm(rn Reg, imm uint8, nzcv uint8, c Cond) {
	a.ccmpImm("CCMNImm", 0x3A400800, rn, imm, nzcv, c)
}

func (a *Asm) ccmpImm(op string, base uint32, rn Reg, imm, nzcv uint8, c Cond) {
	if !a.gp(op, rn) {
		return
	}
	if imm > 31 {
		a.fail(op, "immediate #%d out of range", imm)
		return
	}
	a.ccmp(op, base, rn, uint32(imm), nzcv, c)
}

// ---- Flags ----

// MRSNZCV rt = NZCV (flags in bits 31..28).
func (a *Asm) MRSNZCV(rt Reg) {
	if a.gp("MRS", rt) && a.is64("MRS", rt) {
		a.emit(0xD53B4200 | rt.num())
	}
}

// MSRNZCV NZCV = rt (bits 31..28).
func (a *Asm) MSRNZCV(rt Reg) {
	if a.gp("MSR", rt) && a.is64("MSR", rt) {
		a.emit(0xD51B4200 | rt.num())
	}
}

// CFINV inverts the carry flag (FEAT_FlagM, present on Apple M1).
func (a *Asm) CFINV() { a.emit(0xD500401F) }
