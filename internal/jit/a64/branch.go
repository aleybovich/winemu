package a64

import "fmt"

// B branches to l (±128 MiB).
func (a *Asm) B(l Label) { a.emitBranch("B", 0x14000000, l, fixImm26) }

// BL branches to l with link in X30 (±128 MiB).
func (a *Asm) BL(l Label) { a.emitBranch("BL", 0x94000000, l, fixImm26) }

// BCond branches to l if c holds (±1 MiB).
func (a *Asm) BCond(c Cond, l Label) {
	if a.cond("B.cond", c) {
		a.emitBranch("B.cond", 0x54000000|uint32(c), l, fixImm19)
	}
}

// CBZ branches to l if rt is zero (±1 MiB).
func (a *Asm) CBZ(rt Reg, l Label) {
	if a.gp("CBZ", rt) {
		a.emitBranch("CBZ", sf(rt)|0x34000000|rt.num(), l, fixImm19)
	}
}

// CBNZ branches to l if rt is not zero (±1 MiB).
func (a *Asm) CBNZ(rt Reg, l Label) {
	if a.gp("CBNZ", rt) {
		a.emitBranch("CBNZ", sf(rt)|0x35000000|rt.num(), l, fixImm19)
	}
}

func (a *Asm) tb(op string, base uint32, rt Reg, bit uint, l Label) {
	if !a.gp(op, rt) {
		return
	}
	if bit >= rt.bits() {
		a.fail(op, "bit #%d out of range for %v", bit, rt)
		return
	}
	a.emitBranch(op, base|uint32(bit>>5)<<31|uint32(bit&31)<<19|rt.num(), l, fixImm14)
}

// TBZ branches to l if bit of rt is zero (±32 KiB).
func (a *Asm) TBZ(rt Reg, bit uint, l Label) { a.tb("TBZ", 0x36000000, rt, bit, l) }

// TBNZ branches to l if bit of rt is one (±32 KiB).
func (a *Asm) TBNZ(rt Reg, bit uint, l Label) { a.tb("TBNZ", 0x37000000, rt, bit, l) }

func (a *Asm) breg(op string, base uint32, rn Reg) {
	if !rn.valid() || rn.isSP() || rn.isZR() || rn.Is32() {
		a.fail(op, "%v: want X0..X30", rn)
		return
	}
	a.emit(base | rn.num()<<5)
}

// BR branches to the address in rn (X0..X30).
func (a *Asm) BR(rn Reg) { a.breg("BR", 0xD61F0000, rn) }

// BLR calls the address in rn (X0..X30), link in X30.
func (a *Asm) BLR(rn Reg) { a.breg("BLR", 0xD63F0000, rn) }

// RET returns to X30.
func (a *Asm) RET() { a.emit(0xD65F03C0) }

// ADR rd (X) = address of l (±1 MiB).
func (a *Asm) ADR(rd Reg, l Label) {
	if a.gp("ADR", rd) && a.is64("ADR", rd) {
		a.emitBranch("ADR", 0x10000000|rd.num(), l, fixAdr)
	}
}

// ADRP rd (X) = (PC &^ 0xfff) + pages*4096, pages in ±2^20. The page
// displacement is relative to where the code finally runs, so it is given
// explicitly rather than as a label.
func (a *Asm) ADRP(rd Reg, pages int64) {
	if !a.gp("ADRP", rd) || !a.is64("ADRP", rd) {
		return
	}
	if pages < -(1<<20) || pages >= 1<<20 {
		a.fail("ADRP", "page displacement %d out of range", pages)
		return
	}
	a.emit(0x90000000 | (uint32(pages)&3)<<29 | (uint32(pages>>2)&0x7ffff)<<5 | rd.num())
}

// NOP emits a no-op.
func (a *Asm) NOP() { a.emit(0xD503201F) }

// BRK emits a breakpoint with a 16-bit comment.
func (a *Asm) BRK(imm uint16) { a.emit(0xD4200000 | uint32(imm)<<5) }

// Standalone branch encoders for patching an instruction in place (exit
// stubs): disp is the signed byte displacement from the branch instruction
// itself to its target. They return an error wrapping ErrRange when disp is
// not a multiple of 4 or does not fit the field.

func branchDisp(op string, disp int64, bits uint) (uint32, error) {
	if disp&3 != 0 || disp>>2 < -(1<<(bits-1)) || disp>>2 >= 1<<(bits-1) {
		return 0, fmt.Errorf("a64: %s: displacement %d: %w", op, disp, ErrRange)
	}
	return uint32(disp>>2) & (1<<bits - 1), nil
}

// EncodeB returns the word of B to disp bytes from the instruction (±128 MiB).
func EncodeB(disp int64) (uint32, error) {
	d, err := branchDisp("B", disp, 26)
	return 0x14000000 | d, err
}

// EncodeBL returns the word of BL to disp bytes from the instruction (±128 MiB).
func EncodeBL(disp int64) (uint32, error) {
	d, err := branchDisp("BL", disp, 26)
	return 0x94000000 | d, err
}

// EncodeBCond returns the word of B.c to disp bytes from the instruction (±1 MiB).
func EncodeBCond(c Cond, disp int64) (uint32, error) {
	if c > NV {
		return 0, fmt.Errorf("a64: B.cond: invalid condition %v", c)
	}
	d, err := branchDisp("B.cond", disp, 19)
	return 0x54000000 | d<<5 | uint32(c), err
}
