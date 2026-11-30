package a64

// ---- SIMD&FP loads / stores ----

// vldst encodes LDR/STR (SIMD&FP) of the B, H, S, D or Q view of vt.
func (a *Asm) vldst(op string, load uint32, vt VReg, m Addr) {
	if !a.vview(op, 0b11111, vt) {
		return
	}
	sz := vt.size()
	size, opc := sz, load
	if sz == 4 {
		size, opc = 0, 2|load
	}
	a.ldstAddr(op, size<<30|1<<26|opc<<22|vt.num(), sz, false, m)
}

// VLDR loads the B, H, S, D or Q view of vt from m (same address forms as
// LDR; offsets scale by the view size). A scalar load zeroes the rest of the
// register.
func (a *Asm) VLDR(vt VReg, m Addr) { a.vldst("VLDR", 1, vt, m) }

// VSTR stores the B, H, S, D or Q view of vt to m.
func (a *Asm) VSTR(vt VReg, m Addr) { a.vldst("VSTR", 0, vt, m) }

func (a *Asm) vpair(op string, load uint32, vt1, vt2 VReg, m Addr) {
	if !a.vview(op, 0b11100, vt1, vt2) {
		return
	}
	if vt1.size() != vt2.size() {
		a.fail(op, "register size mismatch: %v and %v", vt1, vt2)
		return
	}
	if load != 0 && vt1 == vt2 {
		a.fail(op, "both destinations are %v", vt1)
		return
	}
	sz := vt1.size()
	a.pairAddr(op, (sz-2)<<30|1<<26|load<<22|vt2.num()<<10|vt1.num(), uint(sz), false, m)
}

// VLDP loads vt1, vt2 (both S, both D or both Q views) from consecutive
// locations at m (Off, PreIndex or PostIndex; scaled signed 7-bit offset).
func (a *Asm) VLDP(vt1, vt2 VReg, m Addr) { a.vpair("VLDP", 1, vt1, vt2, m) }

// VSTP stores vt1, vt2 (both S, both D or both Q views) to m.
func (a *Asm) VSTP(vt1, vt2 VReg, m Addr) { a.vpair("VSTP", 0, vt1, vt2, m) }

// ---- FMOV (register) ----

// FMOV vd = vn, both S or both D views.
func (a *Asm) FMOV(vd, vn VReg) {
	const op = "FMOV"
	if !a.vview(op, 0b1100, vd, vn) {
		return
	}
	if vd.size() != vn.size() {
		a.fail(op, "register size mismatch: %v and %v", vd, vn)
		return
	}
	a.emit(0x1E204000 | (vd.size()-2)<<22 | vn.num()<<5 | vd.num())
}

// fmovGP checks a general register / FP view pair: W with S, X with D.
func (a *Asm) fmovGP(op string, r Reg, v VReg) (uint32, bool) {
	if !a.gp(op, r) || !a.vview(op, 0b1100, v) {
		return 0, false
	}
	if r.Is32() != (v.size() == 2) {
		a.fail(op, "%v and %v: want W with S or X with D", r, v)
		return 0, false
	}
	if r.Is32() {
		return 0x1E260000, true
	}
	return 0x9E660000, true
}

// FMOVToGP rd = bits of vn (W from an S view, X from a D view).
func (a *Asm) FMOVToGP(rd Reg, vn VReg) {
	if base, ok := a.fmovGP("FMOVToGP", rd, vn); ok {
		a.emit(base | vn.num()<<5 | rd.num())
	}
}

// FMOVFromGP vd = bits of rn (S view from W, D view from X); the rest of the
// register is zeroed.
func (a *Asm) FMOVFromGP(vd VReg, rn Reg) {
	if base, ok := a.fmovGP("FMOVFromGP", rn, vd); ok {
		a.emit(base | 1<<16 | rn.num()<<5 | vd.num())
	}
}
