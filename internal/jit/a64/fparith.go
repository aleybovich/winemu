package a64

// ---- scalar floating point, integer conversions, further NEON (J8b) ----

// fp3 encodes a scalar three-operand op on S or D views of equal size.
func (a *Asm) fp3(op string, base uint32, vd, vn, vm VReg) {
	if !a.vview(op, 0b1100, vd, vn, vm) {
		return
	}
	if vd.size() != vn.size() || vd.size() != vm.size() {
		a.fail(op, "register size mismatch: %v, %v and %v", vd, vn, vm)
		return
	}
	a.emit(base | (vd.size()-2)<<22 | vm.num()<<16 | vn.num()<<5 | vd.num())
}

// FADD vd = vn + vm (S or D views; FPCR rounding).
func (a *Asm) FADD(vd, vn, vm VReg) { a.fp3("FADD", 0x1E202800, vd, vn, vm) }

// FSUB vd = vn - vm.
func (a *Asm) FSUB(vd, vn, vm VReg) { a.fp3("FSUB", 0x1E203800, vd, vn, vm) }

// FMUL vd = vn * vm.
func (a *Asm) FMUL(vd, vn, vm VReg) { a.fp3("FMUL", 0x1E200800, vd, vn, vm) }

// FDIV vd = vn / vm.
func (a *Asm) FDIV(vd, vn, vm VReg) { a.fp3("FDIV", 0x1E201800, vd, vn, vm) }

// FCMP sets NZCV from the quiet comparison of vn with vm (S or D views):
// equal 0110, less 1000, greater 0010, unordered 0011.
func (a *Asm) FCMP(vn, vm VReg) {
	const op = "FCMP"
	if !a.vview(op, 0b1100, vn, vm) {
		return
	}
	if vn.size() != vm.size() {
		a.fail(op, "register size mismatch: %v and %v", vn, vm)
		return
	}
	a.emit(0x1E202000 | (vn.size()-2)<<22 | vm.num()<<16 | vn.num()<<5)
}

// SCVTF vd (S or D view) = the signed integer rn (W or X), rounded by FPCR.
func (a *Asm) SCVTF(vd VReg, rn Reg) {
	const op = "SCVTF"
	if a.gp(op, rn) && a.vview(op, 0b1100, vd) {
		a.emit(sf(rn) | 0x1E220000 | (vd.size()-2)<<22 | rn.num()<<5 | vd.num())
	}
}

// FCVTZS rd (W or X) = vn (S or D view) truncated to a signed integer,
// saturating; NaN gives 0.
func (a *Asm) FCVTZS(rd Reg, vn VReg) {
	const op = "FCVTZS"
	if a.gp(op, rd) && a.vview(op, 0b1100, vn) {
		a.emit(sf(rd) | 0x1E380000 | (vn.size()-2)<<22 | vn.num()<<5 | rd.num())
	}
}

// ZIP1 vd = the elements of the low halves of vn and vm, interleaved
// (vn's first).
func (a *Asm) ZIP1(r Arr, vd, vn, vm VReg) { a.v3a("ZIP1", 0x4E003800, r, vd, vn, vm) }

// ZIP2 vd = the elements of the high halves of vn and vm, interleaved.
func (a *Asm) ZIP2(r Arr, vd, vn, vm VReg) { a.v3a("ZIP2", 0x4E007800, r, vd, vn, vm) }

// CMGT vd = all ones in each element where vn > vm (signed), else zero.
func (a *Asm) CMGT(r Arr, vd, vn, vm VReg) { a.v3a("CMGT", 0x4E203400, r, vd, vn, vm) }
