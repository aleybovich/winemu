package a64

import "fmt"

// VReg is a SIMD&FP register operand. The low 5 bits are the register
// number; bits 5..7 select the view. V0..V31 are the full 128-bit (Q)
// registers; B, H, S and D give the 8-, 16-, 32- and 64-bit scalar views.
// Where a VReg names a lane (UMOV, INS), its view is the element size.
type VReg uint8

// View codes (bits 5..7); log2 of the view size in bytes is 4 - code.
const (
	vQ VReg = iota << 5
	vD
	vS
	vH
	vB
	vViewMask VReg = 7 << 5
)

// SIMD&FP registers (Q view).
const (
	V0 VReg = iota
	V1
	V2
	V3
	V4
	V5
	V6
	V7
	V8
	V9
	V10
	V11
	V12
	V13
	V14
	V15
	V16
	V17
	V18
	V19
	V20
	V21
	V22
	V23
	V24
	V25
	V26
	V27
	V28
	V29
	V30
	V31
)

func (v VReg) valid() bool { return v&vViewMask <= vB }

func (v VReg) num() uint32 { return uint32(v & 31) }

// log2 of the view size in bytes: B 0, H 1, S 2, D 3, Q 4.
func (v VReg) size() uint32 { return 4 - uint32(v>>5) }

func (v VReg) view(c VReg) VReg { return v&31 | c }

// B returns the 8-bit view of v.
func (v VReg) B() VReg { return v.view(vB) }

// H returns the 16-bit view of v.
func (v VReg) H() VReg { return v.view(vH) }

// S returns the 32-bit view of v.
func (v VReg) S() VReg { return v.view(vS) }

// D returns the 64-bit view of v.
func (v VReg) D() VReg { return v.view(vD) }

// Q returns the 128-bit view of v (the plain V register).
func (v VReg) Q() VReg { return v.view(vQ) }

func (v VReg) String() string {
	if !v.valid() {
		return fmt.Sprintf("VReg(%#x)", uint8(v))
	}
	return fmt.Sprintf("%c%d", "bhsdq"[v.size()], v.num())
}

// Arr is the arrangement of a 128-bit vector operand; its value is the
// element size field (log2 of the element size in bytes).
type Arr uint8

const (
	Arr16B Arr = iota
	Arr8H
	Arr4S
	Arr2D
)

func (r Arr) String() string {
	if r <= Arr2D {
		return [4]string{"16b", "8h", "4s", "2d"}[r]
	}
	return fmt.Sprintf("Arr(%d)", uint8(r))
}

// Operand checks for SIMD&FP registers.

// vec: Q-view registers (whole 128-bit vectors).
func (a *Asm) vec(op string, vs ...VReg) bool {
	for _, v := range vs {
		if !v.valid() || v&vViewMask != vQ {
			a.fail(op, "%v: want a 128-bit vector register (V0..V31)", v)
			return false
		}
	}
	return true
}

// vview: valid registers whose view is one of the sizes in mask (bit n set
// for log2 size n).
func (a *Asm) vview(op string, mask uint32, vs ...VReg) bool {
	for _, v := range vs {
		if !v.valid() || mask&(1<<v.size()) == 0 {
			a.fail(op, "%v: register view not allowed", v)
			return false
		}
	}
	return true
}

func (a *Asm) arr(op string, r Arr, mask uint32) bool {
	if r > Arr2D || mask&(1<<r) == 0 {
		a.fail(op, "arrangement %v not allowed", r)
		return false
	}
	return true
}

// lane checks that v names a lane (view B, H, S or D) and that i is in
// range, and returns imm5 for the lane.
func (a *Asm) lane(op string, v VReg, i uint) (uint32, bool) {
	if !a.vview(op, 0b1111, v) {
		return 0, false
	}
	sz := v.size()
	if i >= 16>>sz {
		a.fail(op, "lane %d out of range for %v", i, v)
		return 0, false
	}
	return uint32(i)<<(sz+1) | 1<<sz, true
}
