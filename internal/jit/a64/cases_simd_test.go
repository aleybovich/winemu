package a64

// Golden cases for multiply/divide, bit operations, CRC32C, SIMD&FP moves,
// loads/stores and NEON integer logic. Part of the case table of
// cases_test.go (appended by buildCases).

// vn is the vector spelling of v ("v3.16b").
func vn(v VReg, r Arr) string { return lit("v%d.%v", v.num(), r) }

// vl is a lane spelling ("v3.s[1]"); v's view is the element size.
func vl(v VReg, i uint) string { return lit("v%d.%c[%d]", v.num(), "bhsd"[v.size()], i) }

func buildCasesSIMD() []encCase {
	var cs []encCase
	add := func(asm string, f func(a *Asm)) { cs = append(cs, encCase{asm, f}) }

	// ---- multiply / divide ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m, ra Reg)
	}{{"madd", (*Asm).MADD}, {"msub", (*Asm).MSUB}} {
		for _, t := range [][4]Reg{{X0, X1, X2, X3}, {X30, XZR, X17, XZR}, {W0, W1, W2, W3}, {WZR, W30, WZR, W5}} {
			add(lit("%s %v, %v, %v, %v", o.name, t[0], t[1], t[2], t[3]), func(a *Asm) { o.f(a, t[0], t[1], t[2], t[3]) })
		}
	}
	for _, o := range []struct {
		name  string
		f     func(a *Asm, d, n, m Reg)
		xOnly bool
	}{{"mul", (*Asm).MUL, false}, {"mneg", (*Asm).MNEG, false}, {"udiv", (*Asm).UDIV, false}, {"sdiv", (*Asm).SDIV, false},
		{"smulh", (*Asm).SMULH, true}, {"umulh", (*Asm).UMULH, true}} {
		ts := [][3]Reg{{X0, X1, X2}, {X30, XZR, X17}, {XZR, X5, XZR}}
		if !o.xOnly {
			ts = append(ts, [3]Reg{W0, W1, W2}, [3]Reg{W30, WZR, W17})
		}
		for _, t := range ts {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m, ra Reg)
	}{{"smaddl", (*Asm).SMADDL}, {"umaddl", (*Asm).UMADDL}} {
		for _, t := range [][4]Reg{{X0, W1, W2, X3}, {XZR, WZR, W30, XZR}, {X30, W17, WZR, X29}} {
			add(lit("%s %v, %v, %v, %v", o.name, t[0], t[1], t[2], t[3]), func(a *Asm) { o.f(a, t[0], t[1], t[2], t[3]) })
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg)
	}{{"smull", (*Asm).SMULL}, {"umull", (*Asm).UMULL}} {
		for _, t := range [][3]Reg{{X0, W1, W2}, {XZR, WZR, W30}, {X30, W17, WZR}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}

	// ---- bit operations ----
	for _, o := range []struct {
		name  string
		f     func(a *Asm, d, n Reg)
		xOnly bool
	}{{"rbit", (*Asm).RBIT, false}, {"rev16", (*Asm).REV16, false}, {"rev", (*Asm).REV, false},
		{"clz", (*Asm).CLZ, false}, {"cls", (*Asm).CLS, false}, {"rev32", (*Asm).REV32, true}} {
		ts := [][2]Reg{{X0, X1}, {X30, XZR}, {XZR, X17}}
		if !o.xOnly {
			ts = append(ts, [2]Reg{W0, W1}, [2]Reg{WZR, W30})
		}
		for _, t := range ts {
			add(lit("%s %v, %v", o.name, t[0], t[1]), func(a *Asm) { o.f(a, t[0], t[1]) })
		}
	}
	for _, t := range [][3]Reg{{X0, X1, X2}, {XZR, X30, XZR}, {W0, W1, W2}, {WZR, WZR, W17}} {
		add(lit("bics %v, %v, %v", t[0], t[1], t[2]), func(a *Asm) { a.BICS(t[0], t[1], t[2]) })
	}
	for _, s := range []Shift{LSL, LSR, ASR, ROR} {
		for _, amt := range []uint{0, 1, 31, 63} {
			add(lit("bics x4, x5, x6, %v #%d", s, amt), func(a *Asm) { a.BICSShift(X4, X5, X6, s, amt) })
			if amt < 32 {
				add(lit("bics w4, w5, w6, %v #%d", s, amt), func(a *Asm) { a.BICSShift(W4, W5, W6, s, amt) })
			}
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, lsb, width uint)
	}{{"ubfiz", (*Asm).UBFIZ}, {"sbfiz", (*Asm).SBFIZ}} {
		for _, lw := range [][2]uint{{0, 1}, {0, 63}, {1, 63}, {63, 1}, {8, 16}, {32, 32}} {
			add(lit("%s x2, x3, #%d, #%d", o.name, lw[0], lw[1]), func(a *Asm) { o.f(a, X2, X3, lw[0], lw[1]) })
		}
		for _, lw := range [][2]uint{{0, 31}, {1, 31}, {31, 1}, {4, 8}} {
			add(lit("%s w2, w3, #%d, #%d", o.name, lw[0], lw[1]), func(a *Asm) { o.f(a, W2, W3, lw[0], lw[1]) })
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, c Cond)
	}{{"cinc", (*Asm).CINC}, {"cinv", (*Asm).CINV}, {"cneg", (*Asm).CNEG}} {
		for _, c := range allConds[:14] {
			add(lit("%s x0, x1, %v", o.name, c), func(a *Asm) { o.f(a, X0, X1, c) })
		}
		add(lit("%s w30, wzr, lt", o.name), func(a *Asm) { o.f(a, W30, WZR, LT) })
		add(lit("%s xzr, x17, hi", o.name), func(a *Asm) { o.f(a, XZR, X17, HI) })
	}

	// ---- CRC32C ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg)
		x    bool
	}{{"crc32cb", (*Asm).CRC32CB, false}, {"crc32ch", (*Asm).CRC32CH, false}, {"crc32cw", (*Asm).CRC32CW, false}, {"crc32cx", (*Asm).CRC32CX, true}} {
		for _, t := range [][3]Reg{{W0, W1, X2}, {W30, WZR, X17}, {WZR, W5, XZR}} {
			m := t[2]
			if !o.x {
				m = m.W()
			}
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], m), func(a *Asm) { o.f(a, t[0], t[1], m) })
		}
	}

	// ---- SIMD&FP loads / stores ----
	for _, o := range []struct {
		name, uname string
		f           func(a *Asm, vt VReg, m Addr)
	}{{"ldr", "ldur", (*Asm).VLDR}, {"str", "stur", (*Asm).VSTR}} {
		for _, vt := range []VReg{V1.B(), V1.H(), V1.S(), V31.D(), V0.Q()} {
			sz := int64(1) << vt.size()
			sh := vt.size()
			for _, off := range []int64{0, sz, 4095 * sz} {
				add(lit("%s %v, [x2, #%d]", o.name, vt, off), func(a *Asm) { o.f(a, vt, Off(X2, off)) })
			}
			add(lit("%s %v, [sp, #%d]", o.name, vt, sz), func(a *Asm) { o.f(a, vt, Off(SP, sz)) })
			unscaled := []int64{-1, -256}
			if sz > 1 {
				unscaled = append(unscaled, 255, 1) // misaligned
			}
			for _, off := range unscaled {
				add(lit("%s %v, [x2, #%d]", o.uname, vt, off), func(a *Asm) { o.f(a, vt, Off(X2, off)) })
			}
			for _, off := range []int64{-256, 255, 16} {
				add(lit("%s %v, [x2, #%d]!", o.name, vt, off), func(a *Asm) { o.f(a, vt, PreIndex(X2, off)) })
				add(lit("%s %v, [x2], #%d", o.name, vt, off), func(a *Asm) { o.f(a, vt, PostIndex(X2, off)) })
			}
			add(lit("%s %v, [sp, #-16]!", o.name, vt), func(a *Asm) { o.f(a, vt, PreIndex(SP, -16)) })
			// writeback base number equal to the transfer register is fine
			v2 := vt&vViewMask | 2
			add(lit("%s %v, [x2], #16", o.name, v2), func(a *Asm) { o.f(a, v2, PostIndex(X2, 16)) })
			add(lit("%s %v, [x2, x3]", o.name, vt), func(a *Asm) { o.f(a, vt, Index(X2, X3, UXTX, false)) })
			add(lit("%s %v, [sp, xzr]", o.name, vt), func(a *Asm) { o.f(a, vt, Index(SP, XZR, UXTX, false)) })
			add(lit("%s %v, [x2, x3, lsl #%d]", o.name, vt, sh), func(a *Asm) { o.f(a, vt, Index(X2, X3, UXTX, true)) })
			add(lit("%s %v, [x2, w3, uxtw]", o.name, vt), func(a *Asm) { o.f(a, vt, Index(X2, W3, UXTW, false)) })
			add(lit("%s %v, [x2, w3, uxtw #%d]", o.name, vt, sh), func(a *Asm) { o.f(a, vt, Index(X2, W3, UXTW, true)) })
			add(lit("%s %v, [x2, w3, sxtw #%d]", o.name, vt, sh), func(a *Asm) { o.f(a, vt, Index(X2, W3, SXTW, true)) })
			add(lit("%s %v, [x2, x3, sxtx]", o.name, vt), func(a *Asm) { o.f(a, vt, Index(X2, X3, SXTX, false)) })
		}
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, v1, v2 VReg, m Addr)
	}{{"ldp", (*Asm).VLDP}, {"stp", (*Asm).VSTP}} {
		for _, p := range [][2]VReg{{V1.S(), V2.S()}, {V0.D(), V31.D()}, {V30.Q(), V31.Q()}} {
			s := int64(1) << p[0].size()
			for _, off := range []int64{0, -64 * s, 63 * s, s} {
				add(lit("%s %v, %v, [x3, #%d]", o.name, p[0], p[1], off), func(a *Asm) { o.f(a, p[0], p[1], Off(X3, off)) })
				add(lit("%s %v, %v, [x3, #%d]!", o.name, p[0], p[1], off), func(a *Asm) { o.f(a, p[0], p[1], PreIndex(X3, off)) })
				add(lit("%s %v, %v, [x3], #%d", o.name, p[0], p[1], off), func(a *Asm) { o.f(a, p[0], p[1], PostIndex(X3, off)) })
			}
			add(lit("%s %v, %v, [sp, #-32]!", o.name, p[0], p[1]), func(a *Asm) { o.f(a, p[0], p[1], PreIndex(SP, -32)) })
			add(lit("%s %v, %v, [sp], #32", o.name, p[0], p[1]), func(a *Asm) { o.f(a, p[0], p[1], PostIndex(SP, 32)) })
		}
	}
	add("stp q3, q3, [x3, #-32]!", func(a *Asm) { a.VSTP(V3, V3, PreIndex(X3, -32)) })
	add("ldp d3, d4, [x3], #16", func(a *Asm) { a.VLDP(V3.D(), V4.D(), PostIndex(X3, 16)) })

	// ---- FMOV ----
	for _, p := range [][2]VReg{{V0.S(), V1.S()}, {V31.S(), V0.S()}, {V0.D(), V1.D()}, {V31.D(), V17.D()}} {
		add(lit("fmov %v, %v", p[0], p[1]), func(a *Asm) { a.FMOV(p[0], p[1]) })
	}
	for _, t := range []struct {
		r Reg
		v VReg
	}{{W0, V1.S()}, {WZR, V31.S()}, {X30, V2.D()}, {XZR, V0.D()}} {
		add(lit("fmov %v, %v", t.r, t.v), func(a *Asm) { a.FMOVToGP(t.r, t.v) })
		add(lit("fmov %v, %v", t.v, t.r), func(a *Asm) { a.FMOVFromGP(t.v, t.r) })
	}

	// ---- NEON ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m VReg)
	}{{"and", (*Asm).VAND}, {"bic", (*Asm).VBIC}, {"orr", (*Asm).VORR}, {"orn", (*Asm).VORN}, {"eor", (*Asm).VEOR}} {
		for _, t := range [][3]VReg{{V0, V1, V2}, {V31, V30, V0}, {V7, V7, V8}} {
			add(lit("%s %s, %s, %s", o.name, vn(t[0], Arr16B), vn(t[1], Arr16B), vn(t[2], Arr16B)), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}
	for _, p := range [][2]VReg{{V0, V1}, {V31, V30}, {V5, V5}} {
		add(lit("mov %s, %s", vn(p[0], Arr16B), vn(p[1], Arr16B)), func(a *Asm) { a.VMOV(p[0], p[1]) })
		add(lit("not %s, %s", vn(p[0], Arr16B), vn(p[1], Arr16B)), func(a *Asm) { a.VNOT(p[0], p[1]) })
		add(lit("mvn %s, %s", vn(p[1], Arr16B), vn(p[0], Arr16B)), func(a *Asm) { a.VNOT(p[1], p[0]) })
	}
	for _, v := range []VReg{V0, V17, V31} {
		add(lit("movi %s, #0", vn(v, Arr2D)), func(a *Asm) { a.MOVIZero(v) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, r Arr, d, n, m VReg)
	}{{"add", (*Asm).VADD}, {"sub", (*Asm).VSUB}, {"cmeq", (*Asm).CMEQ}} {
		for r := Arr16B; r <= Arr2D; r++ {
			add(lit("%s %s, %s, %s", o.name, vn(V0, r), vn(V1, r), vn(V31, r)), func(a *Asm) { o.f(a, r, V0, V1, V31) })
			add(lit("%s %s, %s, %s", o.name, vn(V31, r), vn(V30, r), vn(V2, r)), func(a *Asm) { o.f(a, r, V31, V30, V2) })
		}
	}
	for r := Arr16B; r <= Arr2D; r++ {
		add(lit("cmeq %s, %s, #0", vn(V3, r), vn(V31, r)), func(a *Asm) { a.CMEQZero(r, V3, V31) })
		add(lit("cmeq %s, %s, #0", vn(V31, r), vn(V0, r)), func(a *Asm) { a.CMEQZero(r, V31, V0) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n VReg)
	}{{"addv", (*Asm).ADDV}, {"umaxv", (*Asm).UMAXV}} {
		for r, d := range []VReg{V0.B(), V31.H(), V2.S()} {
			add(lit("%s %v, %s", o.name, d, vn(V30, Arr(r))), func(a *Asm) { o.f(a, d, V30) })
		}
	}
	for _, t := range []struct {
		v VReg
		i uint
		r Reg
	}{{V1.B(), 0, W0}, {V1.B(), 15, W30}, {V2.H(), 7, W3}, {V31.S(), 0, WZR}, {V3.S(), 3, W4}, {V4.D(), 0, X5}, {V5.D(), 1, XZR}} {
		add(lit("umov %v, %s", t.r, vl(t.v, t.i)), func(a *Asm) { a.UMOV(t.r, t.v, t.i) })
		add(lit("ins %s, %v", vl(t.v, t.i), t.r), func(a *Asm) { a.INS(t.v, t.i, t.r) })
	}
	for _, t := range []struct {
		d VReg
		i uint
		n VReg
		j uint
	}{{V0.B(), 0, V1.B(), 15}, {V31.B(), 15, V0.B(), 0}, {V2.H(), 7, V3.H(), 1}, {V4.S(), 3, V5.S(), 2}, {V6.D(), 1, V6.D(), 0}, {V7.D(), 0, V31.D(), 1}} {
		add(lit("ins %s, %s", vl(t.d, t.i), vl(t.n, t.j)), func(a *Asm) { a.INSLane(t.d, t.i, t.n, t.j) })
	}
	for r := Arr16B; r <= Arr2D; r++ {
		g := []Reg{W1, WZR, W30}
		if r == Arr2D {
			g = []Reg{X1, XZR}
		}
		for _, x := range g {
			add(lit("dup %s, %v", vn(V9, r), x), func(a *Asm) { a.DUP(r, V9, x) })
		}
	}
	// ---- scalar FP arithmetic, compares, integer conversions, ZIP, CMGT (J8b) ----
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m VReg)
	}{{"fadd", (*Asm).FADD}, {"fsub", (*Asm).FSUB}, {"fmul", (*Asm).FMUL}, {"fdiv", (*Asm).FDIV}} {
		for _, t := range [][3]VReg{{V0.D(), V1.D(), V2.D()}, {V31.D(), V30.D(), V0.D()}, {V0.S(), V1.S(), V2.S()}, {V7.S(), V7.S(), V31.S()}} {
			add(lit("%s %v, %v, %v", o.name, t[0], t[1], t[2]), func(a *Asm) { o.f(a, t[0], t[1], t[2]) })
		}
	}
	for _, p := range [][2]VReg{{V0.D(), V1.D()}, {V31.D(), V0.D()}, {V0.S(), V0.S()}, {V2.S(), V31.S()}} {
		add(lit("fcmp %v, %v", p[0], p[1]), func(a *Asm) { a.FCMP(p[0], p[1]) })
	}
	for _, t := range []struct {
		r Reg
		v VReg
	}{{W0, V1.S()}, {W30, V31.D()}, {X0, V0.S()}, {X5, V2.D()}, {XZR, V3.D()}} {
		add(lit("scvtf %v, %v", t.v, t.r), func(a *Asm) { a.SCVTF(t.v, t.r) })
		add(lit("fcvtzs %v, %v", t.r, t.v), func(a *Asm) { a.FCVTZS(t.r, t.v) })
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, r Arr, d, n, m VReg)
	}{{"zip1", (*Asm).ZIP1}, {"zip2", (*Asm).ZIP2}, {"cmgt", (*Asm).CMGT}} {
		for r := Arr16B; r <= Arr2D; r++ {
			add(lit("%s %s, %s, %s", o.name, vn(V0, r), vn(V1, r), vn(V31, r)), func(a *Asm) { o.f(a, r, V0, V1, V31) })
			add(lit("%s %s, %s, %s", o.name, vn(V31, r), vn(V30, r), vn(V2, r)), func(a *Asm) { o.f(a, r, V31, V30, V2) })
		}
	}
	return cs
}
