package a64

// ---- Bit operations (data-processing, 1 source) ----

func (a *Asm) dp1(op string, opcode uint32, rd, rn Reg) {
	if !a.gp(op, rd, rn) || !a.same(op, rd, rn) {
		return
	}
	a.emit(sf(rd) | 0x5AC00000 | opcode<<10 | rn.num()<<5 | rd.num())
}

// RBIT rd = rn with its bit order reversed.
func (a *Asm) RBIT(rd, rn Reg) { a.dp1("RBIT", 0, rd, rn) }

// REV16 reverses the bytes in each halfword of rn.
func (a *Asm) REV16(rd, rn Reg) { a.dp1("REV16", 1, rd, rn) }

// REV32 reverses the bytes in each word of rn (X only).
func (a *Asm) REV32(rd, rn Reg) {
	if a.is64("REV32", rd) {
		a.dp1("REV32", 2, rd, rn)
	}
}

// REV reverses the byte order of rn.
func (a *Asm) REV(rd, rn Reg) {
	opcode := uint32(3)
	if rd.Is32() {
		opcode = 2
	}
	a.dp1("REV", opcode, rd, rn)
}

// CLZ rd = number of leading zero bits of rn.
func (a *Asm) CLZ(rd, rn Reg) { a.dp1("CLZ", 4, rd, rn) }

// CLS rd = number of leading bits of rn equal to its sign bit, excluding it.
func (a *Asm) CLS(rd, rn Reg) { a.dp1("CLS", 5, rd, rn) }

// ---- Integer forms missing from alu.go ----

// BICS rd = rn &^ rm, setting N and Z (C = V = 0).
func (a *Asm) BICS(rd, rn, rm Reg) { a.logicShift(opBICS, rd, rn, rm, LSL, 0) }

// BICSShift is BICShift setting flags.
func (a *Asm) BICSShift(rd, rn, rm Reg, sh Shift, amt uint) {
	a.logicShift(opBICS, rd, rn, rm, sh, amt)
}

// UBFIZ rd = low width bits of rn, zero-extended, shifted left by lsb.
func (a *Asm) UBFIZ(rd, rn Reg, lsb, width uint) {
	if a.field("UBFIZ", rd, lsb, width) {
		s := rd.bits()
		a.bitfield("UBFIZ", 0x53000000, rd, rn, (s-lsb)%s, width-1)
	}
}

// SBFIZ rd = low width bits of rn, sign-extended, shifted left by lsb.
func (a *Asm) SBFIZ(rd, rn Reg, lsb, width uint) {
	if a.field("SBFIZ", rd, lsb, width) {
		s := rd.bits()
		a.bitfield("SBFIZ", 0x13000000, rd, rn, (s-lsb)%s, width-1)
	}
}

func (a *Asm) cinc(op string, base uint32, rd, rn Reg, c Cond) {
	if c >= AL {
		a.fail(op, "condition %v has no inverse", c)
		return
	}
	a.csel(op, base, rd, rn, rn, c.Invert())
}

// CINC rd = c ? rn+1 : rn. c must not be AL or NV.
func (a *Asm) CINC(rd, rn Reg, c Cond) { a.cinc("CINC", 0x1A800400, rd, rn, c) }

// CINV rd = c ? ^rn : rn. c must not be AL or NV.
func (a *Asm) CINV(rd, rn Reg, c Cond) { a.cinc("CINV", 0x5A800000, rd, rn, c) }

// CNEG rd = c ? -rn : rn. c must not be AL or NV.
func (a *Asm) CNEG(rd, rn Reg, c Cond) { a.cinc("CNEG", 0x5A800400, rd, rn, c) }

// ---- CRC32C (the Castagnoli polynomial, as x86 crc32) ----

func (a *Asm) crc32c(op string, sz uint32, rd, rn, rm Reg) {
	if !a.gp(op, rd, rn, rm) || !a.is32(op, rd, rn) {
		return
	}
	if sz == 3 {
		if !a.is64(op, rm) {
			return
		}
	} else if !a.is32(op, rm) {
		return
	}
	s := uint32(0)
	if sz == 3 {
		s = 1 << 31
	}
	a.emit(s | 0x1AC05000 | rm.num()<<16 | sz<<10 | rn.num()<<5 | rd.num())
}

// CRC32CB rd (W) = CRC-32C of the crc rn (W) updated with the low byte of rm (W).
func (a *Asm) CRC32CB(rd, rn, rm Reg) { a.crc32c("CRC32CB", 0, rd, rn, rm) }

// CRC32CH updates rn with the low halfword of rm (W).
func (a *Asm) CRC32CH(rd, rn, rm Reg) { a.crc32c("CRC32CH", 1, rd, rn, rm) }

// CRC32CW updates rn with rm (W).
func (a *Asm) CRC32CW(rd, rn, rm Reg) { a.crc32c("CRC32CW", 2, rd, rn, rm) }

// CRC32CX updates rn (W) with rm (X).
func (a *Asm) CRC32CX(rd, rn, rm Reg) { a.crc32c("CRC32CX", 3, rd, rn, rm) }
