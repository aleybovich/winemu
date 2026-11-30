package a64

// ---- NEON (128-bit vectors) ----

func (a *Asm) v3(op string, base uint32, vd, vn, vm VReg) {
	if a.vec(op, vd, vn, vm) {
		a.emit(base | vm.num()<<16 | vn.num()<<5 | vd.num())
	}
}

// VAND vd.16B = vn & vm.
func (a *Asm) VAND(vd, vn, vm VReg) { a.v3("VAND", 0x4E201C00, vd, vn, vm) }

// VBIC vd.16B = vn &^ vm.
func (a *Asm) VBIC(vd, vn, vm VReg) { a.v3("VBIC", 0x4E601C00, vd, vn, vm) }

// VORR vd.16B = vn | vm.
func (a *Asm) VORR(vd, vn, vm VReg) { a.v3("VORR", 0x4EA01C00, vd, vn, vm) }

// VORN vd.16B = vn | ^vm.
func (a *Asm) VORN(vd, vn, vm VReg) { a.v3("VORN", 0x4EE01C00, vd, vn, vm) }

// VEOR vd.16B = vn ^ vm.
func (a *Asm) VEOR(vd, vn, vm VReg) { a.v3("VEOR", 0x6E201C00, vd, vn, vm) }

// VMOV vd.16B = vn (ORR alias).
func (a *Asm) VMOV(vd, vn VReg) { a.v3("VMOV", 0x4EA01C00, vd, vn, vn) }

// VNOT vd.16B = ^vn (also spelled MVN).
func (a *Asm) VNOT(vd, vn VReg) { a.v3("VNOT", 0x6E205800, vd, vn, V0) }

// MOVIZero vd = 0 (MOVI vd.2D, #0, the zeroing idiom clang emits).
func (a *Asm) MOVIZero(vd VReg) {
	if a.vec("MOVIZero", vd) {
		a.emit(0x6F00E400 | vd.num())
	}
}

func (a *Asm) v3a(op string, base uint32, r Arr, vd, vn, vm VReg) {
	if a.arr(op, r, 0b1111) {
		a.v3(op, base|uint32(r)<<22, vd, vn, vm)
	}
}

// VADD vd = vn + vm, per element of arrangement r.
func (a *Asm) VADD(r Arr, vd, vn, vm VReg) { a.v3a("VADD", 0x4E208400, r, vd, vn, vm) }

// VSUB vd = vn - vm, per element.
func (a *Asm) VSUB(r Arr, vd, vn, vm VReg) { a.v3a("VSUB", 0x6E208400, r, vd, vn, vm) }

// CMEQ vd = all ones in each element where vn == vm, else zero.
func (a *Asm) CMEQ(r Arr, vd, vn, vm VReg) { a.v3a("CMEQ", 0x6E208C00, r, vd, vn, vm) }

// CMEQZero vd = all ones in each element where vn == 0, else zero.
func (a *Asm) CMEQZero(r Arr, vd, vn VReg) { a.v3a("CMEQZero", 0x4E209800, r, vd, vn, V0) }

// across encodes the across-lanes reductions; the view of vd (B, H or S)
// selects the arrangement 16B, 8H or 4S of vn.
func (a *Asm) across(op string, base uint32, vd, vn VReg) {
	if a.vview(op, 0b111, vd) && a.vec(op, vn) {
		a.emit(base | vd.size()<<22 | vn.num()<<5 | vd.num())
	}
}

// ADDV vd (B, H or S view) = sum of the elements of vn (16B, 8H or 4S).
func (a *Asm) ADDV(vd, vn VReg) { a.across("ADDV", 0x4E31B800, vd, vn) }

// UMAXV vd (B, H or S view) = unsigned maximum of the elements of vn.
func (a *Asm) UMAXV(vd, vn VReg) { a.across("UMAXV", 0x6E30A800, vd, vn) }

// laneGP checks the general register of a lane move: X for a D lane, W
// otherwise.
func (a *Asm) laneGP(op string, r Reg, sz uint32) bool {
	if !a.gp(op, r) {
		return false
	}
	if sz == 3 {
		return a.is64(op, r)
	}
	return a.is32(op, r)
}

// UMOV rd = zero-extended lane i of vn; vn's view is the element size (B, H
// or S into W, D into X).
func (a *Asm) UMOV(rd Reg, vn VReg, i uint) {
	const op = "UMOV"
	imm5, ok := a.lane(op, vn, i)
	if !ok || !a.laneGP(op, rd, vn.size()) {
		return
	}
	q := uint32(0)
	if vn.size() == 3 {
		q = 1 << 30
	}
	a.emit(q | 0x0E003C00 | imm5<<16 | vn.num()<<5 | rd.num())
}

// INS sets lane i of vd (view = element size) to the low bits of rn (W for
// B, H, S; X for D). Other lanes are kept.
func (a *Asm) INS(vd VReg, i uint, rn Reg) {
	const op = "INS"
	imm5, ok := a.lane(op, vd, i)
	if ok && a.laneGP(op, rn, vd.size()) {
		a.emit(0x4E001C00 | imm5<<16 | rn.num()<<5 | vd.num())
	}
}

// INSLane sets lane i of vd to lane j of vn; both views give the element
// size and must match.
func (a *Asm) INSLane(vd VReg, i uint, vn VReg, j uint) {
	const op = "INSLane"
	imm5, ok := a.lane(op, vd, i)
	if !ok {
		return
	}
	if _, ok := a.lane(op, vn, j); !ok {
		return
	}
	if vd.size() != vn.size() {
		a.fail(op, "element size mismatch: %v and %v", vd, vn)
		return
	}
	a.emit(0x6E000400 | imm5<<16 | uint32(j)<<(vn.size()+11) | vn.num()<<5 | vd.num())
}

// DUP sets every element of vd (arrangement r) to the low bits of rn (W for
// 16B, 8H, 4S; X for 2D).
func (a *Asm) DUP(r Arr, vd VReg, rn Reg) {
	const op = "DUP"
	if a.arr(op, r, 0b1111) && a.vec(op, vd) && a.laneGP(op, rn, uint32(r)) {
		a.emit(0x4E000C00 | 1<<(uint32(r)+16) | rn.num()<<5 | vd.num())
	}
}
