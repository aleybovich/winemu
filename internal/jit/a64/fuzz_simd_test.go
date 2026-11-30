package a64

import (
	"fmt"
	"strings"
)

// Random cases for multiply/divide, bit operations, CRC32C and SIMD&FP;
// called from fzBuild with its generator and add/each helpers.

// fzVReg is a SIMD&FP register described independently of the VReg layout:
// sz is log2 of the view size in bytes (0 B .. 4 Q).
type fzVReg struct{ n, sz int }

func (v fzVReg) reg() VReg {
	return []func(VReg) VReg{VReg.B, VReg.H, VReg.S, VReg.D, VReg.Q}[v.sz](V0 + VReg(v.n))
}

// String is the scalar spelling ("s3", "q31").
func (v fzVReg) String() string { return fmt.Sprintf("%c%d", "bhsdq"[v.sz], v.n) }

// vec is the 128-bit vector spelling for arrangement r; a non-Q view gets
// its scalar spelling (which clang may read as a different instruction).
func (v fzVReg) vec(r Arr) string {
	if v.sz != 4 {
		return v.String()
	}
	return fmt.Sprintf("v%d.%v", v.n, r)
}

func (v fzVReg) lane(i uint) string { return fmt.Sprintf("v%d.%c[%d]", v.n, "bhsdq"[v.sz], i) }

// vreg returns a register whose view is usually one of the sizes in mask
// (bit n for log2 size n); about one in ten has any view.
func (g fzGen) vreg(mask int) fzVReg {
	var szs []int
	for s := range 5 {
		if mask&(1<<s) != 0 && g.Intn(10) != 0 {
			szs = append(szs, s)
		}
	}
	if len(szs) == 0 {
		return fzVReg{g.Intn(32), g.Intn(5)}
	}
	return fzVReg{g.Intn(32), szs[g.Intn(len(szs))]}
}

// laneIdx is usually in range for elements of 1<<sz bytes.
func (g fzGen) laneIdx(sz int) uint {
	n := 16 >> min(sz, 4)
	if g.Intn(8) == 0 {
		return uint(n + g.Intn(2))
	}
	return uint(g.Intn(n))
}

func fzBuildSIMD(g fzGen, each func(func()), add func(string, int, func(*Asm), string, ...any)) {
	lower := strings.ToLower

	// rd, rn, rm, ra
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m, ra Reg)
		long bool // X rd, ra; W rn, rm
	}{{"MADD", (*Asm).MADD, false}, {"MSUB", (*Asm).MSUB, false}, {"SMADDL", (*Asm).SMADDL, true}, {"UMADDL", (*Asm).UMADDL, true}} {
		each(func() {
			w := g.w()
			if o.long {
				w = false
			}
			d, n, m, ra := g.reg(w), g.reg(w || o.long), g.reg(w || o.long), g.reg(w)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg(), ra.reg()) }, "%s %v, %v, %v, %v", lower(o.name), d, n, m, ra)
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m Reg)
	}{{"SMULL", (*Asm).SMULL}, {"UMULL", (*Asm).UMULL}} {
		each(func() {
			d, n, m := g.reg(false), g.reg(true), g.reg(true)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg()) }, "%s %v, %v, %v", lower(o.name), d, n, m)
		})
	}
	each(func() {
		d, n, m := g.reg(true), g.reg(true), g.reg(false)
		add("CRC32CX", fzStrict, func(a *Asm) { a.CRC32CX(d.reg(), n.reg(), m.reg()) }, "crc32cx %v, %v, %v", d, n, m)
	})

	// rd, rn
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg)
	}{{"RBIT", (*Asm).RBIT}, {"REV16", (*Asm).REV16}, {"REV32", (*Asm).REV32}, {"REV", (*Asm).REV}, {"CLZ", (*Asm).CLZ}, {"CLS", (*Asm).CLS}} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg()) }, "%s %v, %v", lower(o.name), d, n)
		})
	}

	// rd, rn, cond
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n Reg, c Cond)
	}{{"CINC", (*Asm).CINC}, {"CINV", (*Asm).CINV}, {"CNEG", (*Asm).CNEG}} {
		each(func() {
			w := g.w()
			d, n := g.reg(w), g.reg(w)
			c := g.Intn(16)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), Cond(c)) }, "%s %v, %v, %s", lower(o.name), d, n, fzConds[c])
		})
	}

	// SIMD&FP loads / stores
	for _, o := range []struct {
		name string
		f    func(a *Asm, vt VReg, m Addr)
	}{{"VLDR", (*Asm).VLDR}, {"VSTR", (*Asm).VSTR}} {
		each(func() {
			vt := g.vreg(0b11111)
			m, s := g.addr(vt.sz, false)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, vt.reg(), m) }, "%s %v, %s", lower(o.name[1:]), vt, s)
		})
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, v1, v2 VReg, m Addr)
	}{{"VLDP", (*Asm).VLDP}, {"VSTP", (*Asm).VSTP}} {
		each(func() {
			v1 := g.vreg(0b11100)
			v2 := fzVReg{g.Intn(32), v1.sz}
			switch g.Intn(10) {
			case 0:
				v2 = v1
			case 1:
				v2.sz = g.Intn(5)
			}
			m, s := g.addr(v1.sz, true)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, v1.reg(), v2.reg(), m) }, "%s %v, %v, %s", lower(o.name[1:]), v1, v2, s)
		})
	}

	// FMOV. An H view is FEAT_FP16 (present on M1), which the encoder leaves out.
	// Not comparable only where clang takes the FP16 form: every FP operand
	// an H view (a mixed pair is refused by both).
	fp16 := func(vs ...fzVReg) int {
		for _, v := range vs {
			if v.sz != 1 {
				return fzStrict
			}
		}
		return fzLenient
	}
	each(func() {
		d := g.vreg(0b1100)
		n := fzVReg{g.Intn(32), d.sz}
		if g.Intn(8) == 0 {
			n.sz = g.Intn(5)
		}
		add("FMOV", fp16(d, n), func(a *Asm) { a.FMOV(d.reg(), n.reg()) }, "fmov %v, %v", d, n)
	})
	each(func() {
		v := g.vreg(0b1100)
		r := g.reg(v.sz == 2)
		add("FMOVToGP", fp16(v), func(a *Asm) { a.FMOVToGP(r.reg(), v.reg()) }, "fmov %v, %v", r, v)
	})
	each(func() {
		v := g.vreg(0b1100)
		r := g.reg(v.sz == 2)
		add("FMOVFromGP", fp16(v), func(a *Asm) { a.FMOVFromGP(v.reg(), r.reg()) }, "fmov %v, %v", v, r)
	})

	// NEON. A non-Q view is spelled as a scalar register. With every operand
	// a D view clang reads ADD, SUB, CMEQ and MOVI as the scalar instruction:
	// not comparable. Any other non-Q spelling must be refused by both.
	allD := func(vs ...fzVReg) int {
		for _, v := range vs {
			if v.sz != 3 {
				return fzStrict
			}
		}
		return fzLenient
	}
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n, m VReg)
	}{{"VAND", (*Asm).VAND}, {"VBIC", (*Asm).VBIC}, {"VORR", (*Asm).VORR}, {"VORN", (*Asm).VORN}, {"VEOR", (*Asm).VEOR}} {
		each(func() {
			d, n, m := g.vreg(0b10000), g.vreg(0b10000), g.vreg(0b10000)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg(), m.reg()) },
				"%s %s, %s, %s", lower(o.name[1:]), d.vec(Arr16B), n.vec(Arr16B), m.vec(Arr16B))
		})
	}
	for _, o := range []struct {
		name, asm string
		f         func(a *Asm, d, n VReg)
	}{{"VMOV", "mov", (*Asm).VMOV}, {"VNOT", "not", (*Asm).VNOT}} {
		each(func() {
			d, n := g.vreg(0b10000), g.vreg(0b10000)
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg()) }, "%s %s, %s", o.asm, d.vec(Arr16B), n.vec(Arr16B))
		})
	}
	each(func() {
		d := g.vreg(0b10000)
		add("MOVIZero", allD(d), func(a *Asm) { a.MOVIZero(d.reg()) }, "movi %s, #0", d.vec(Arr2D))
	})
	for _, o := range []struct {
		name, asm string
		f         func(a *Asm, r Arr, d, n, m VReg)
	}{{"VADD", "add", (*Asm).VADD}, {"VSUB", "sub", (*Asm).VSUB}, {"CMEQ", "cmeq", (*Asm).CMEQ}} {
		each(func() {
			r := Arr(g.Intn(4))
			d, n, m := g.vreg(0b10000), g.vreg(0b10000), g.vreg(0b10000)
			if g.Intn(12) == 0 {
				d.sz, n.sz, m.sz = 3, 3, 3
			}
			add(o.name, allD(d, n, m), func(a *Asm) { o.f(a, r, d.reg(), n.reg(), m.reg()) }, "%s %s, %s, %s", o.asm, d.vec(r), n.vec(r), m.vec(r))
		})
	}
	each(func() {
		r := Arr(g.Intn(4))
		d, n := g.vreg(0b10000), g.vreg(0b10000)
		add("CMEQZero", allD(d, n), func(a *Asm) { a.CMEQZero(r, d.reg(), n.reg()) }, "cmeq %s, %s, #0", d.vec(r), n.vec(r))
	})
	for _, o := range []struct {
		name string
		f    func(a *Asm, d, n VReg)
	}{{"ADDV", (*Asm).ADDV}, {"UMAXV", (*Asm).UMAXV}} {
		each(func() {
			d := g.vreg(0b00111)
			if g.Intn(8) == 0 {
				d.sz = g.Intn(5)
			}
			n := fzVReg{g.Intn(32), 4}
			r := Arr(min(d.sz, 3))
			if d.sz == 4 {
				r = Arr(g.Intn(4))
			}
			add(o.name, fzStrict, func(a *Asm) { o.f(a, d.reg(), n.reg()) }, "%s %v, %s", lower(o.name), d, n.vec(r))
		})
	}
	each(func() {
		v := g.vreg(0b01111)
		i := g.laneIdx(v.sz)
		r := g.reg(v.sz < 3)
		add("UMOV", fzStrict, func(a *Asm) { a.UMOV(r.reg(), v.reg(), i) }, "umov %v, %s", r, v.lane(i))
	})
	each(func() {
		v := g.vreg(0b01111)
		i := g.laneIdx(v.sz)
		r := g.reg(v.sz < 3)
		add("INS", fzStrict, func(a *Asm) { a.INS(v.reg(), i, r.reg()) }, "ins %s, %v", v.lane(i), r)
	})
	each(func() {
		d := g.vreg(0b01111)
		n := fzVReg{g.Intn(32), d.sz}
		if g.Intn(8) == 0 {
			n.sz = g.Intn(5)
		}
		i, j := g.laneIdx(d.sz), g.laneIdx(n.sz)
		add("INSLane", fzStrict, func(a *Asm) { a.INSLane(d.reg(), i, n.reg(), j) }, "ins %s, %s", d.lane(i), n.lane(j))
	})
	each(func() {
		r := Arr(g.Intn(4))
		d := g.vreg(0b10000)
		x := g.reg(r != Arr2D)
		add("DUP", fzStrict, func(a *Asm) { a.DUP(r, d.reg(), x.reg()) }, "dup %s, %v", d.vec(r), x)
	})
}
