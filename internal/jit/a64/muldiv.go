package a64

// ---- Multiply / divide ----

// madd encodes the data-processing (3 source) group with all four operands
// of one size.
func (a *Asm) madd(op string, base uint32, rd, rn, rm, ra Reg) {
	if !a.gp(op, rd, rn, rm, ra) || !a.same(op, rd, rn, rm, ra) {
		return
	}
	a.emit(sf(rd) | base | rm.num()<<16 | ra.num()<<10 | rn.num()<<5 | rd.num())
}

// MADD rd = ra + rn*rm.
func (a *Asm) MADD(rd, rn, rm, ra Reg) { a.madd("MADD", 0x1B000000, rd, rn, rm, ra) }

// MSUB rd = ra - rn*rm.
func (a *Asm) MSUB(rd, rn, rm, ra Reg) { a.madd("MSUB", 0x1B008000, rd, rn, rm, ra) }

// MUL rd = rn*rm (low half).
func (a *Asm) MUL(rd, rn, rm Reg) { a.madd("MUL", 0x1B000000, rd, rn, rm, zr(rd)) }

// MNEG rd = -(rn*rm).
func (a *Asm) MNEG(rd, rn, rm Reg) { a.madd("MNEG", 0x1B008000, rd, rn, rm, zr(rd)) }

// maddl encodes the widening forms: X rd and ra, W rn and rm.
func (a *Asm) maddl(op string, base uint32, rd, rn, rm, ra Reg) {
	if !a.gp(op, rd, rn, rm, ra) || !a.is64(op, rd, ra) || !a.is32(op, rn, rm) {
		return
	}
	a.emit(base | rm.num()<<16 | ra.num()<<10 | rn.num()<<5 | rd.num())
}

// SMADDL rd (X) = ra (X) + sext(rn)*sext(rm) (W).
func (a *Asm) SMADDL(rd, rn, rm, ra Reg) { a.maddl("SMADDL", 0x9B200000, rd, rn, rm, ra) }

// UMADDL rd (X) = ra (X) + zext(rn)*zext(rm) (W).
func (a *Asm) UMADDL(rd, rn, rm, ra Reg) { a.maddl("UMADDL", 0x9BA00000, rd, rn, rm, ra) }

// SMULL rd (X) = sext(rn)*sext(rm) (W).
func (a *Asm) SMULL(rd, rn, rm Reg) { a.maddl("SMULL", 0x9B200000, rd, rn, rm, XZR) }

// UMULL rd (X) = zext(rn)*zext(rm) (W).
func (a *Asm) UMULL(rd, rn, rm Reg) { a.maddl("UMULL", 0x9BA00000, rd, rn, rm, XZR) }

func (a *Asm) mulh(op string, base uint32, rd, rn, rm Reg) {
	if !a.gp(op, rd, rn, rm) || !a.is64(op, rd, rn, rm) {
		return
	}
	a.emit(base | rm.num()<<16 | 31<<10 | rn.num()<<5 | rd.num())
}

// SMULH rd = high 64 bits of the signed 128-bit product rn*rm (X only).
func (a *Asm) SMULH(rd, rn, rm Reg) { a.mulh("SMULH", 0x9B400000, rd, rn, rm) }

// UMULH rd = high 64 bits of the unsigned 128-bit product rn*rm (X only).
func (a *Asm) UMULH(rd, rn, rm Reg) { a.mulh("UMULH", 0x9BC00000, rd, rn, rm) }

// UDIV rd = rn / rm, unsigned; division by zero gives 0.
func (a *Asm) UDIV(rd, rn, rm Reg) { a.carry("UDIV", 0x1AC00800, rd, rn, rm) }

// SDIV rd = rn / rm, signed, rounding toward zero; division by zero gives 0
// and MinInt / -1 gives MinInt.
func (a *Asm) SDIV(rd, rn, rm Reg) { a.carry("SDIV", 0x1AC00C00, rd, rn, rm) }
