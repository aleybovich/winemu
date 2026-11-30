// Package a64 is a typed encoder for a subset of the arm64 (A64) instruction
// set, used by the JIT to emit native code. It is pure Go and builds on every
// host; encodings are cross-checked against the system assembler in tests.
package a64

import "fmt"

// Reg is a general-purpose register operand. The low 5 bits are the register
// number; regSP marks number 31 as the stack pointer instead of the zero
// register; regW selects the 32-bit (W) view.
type Reg uint8

const (
	regSP Reg = 0x20
	regW  Reg = 0x40
)

// 64-bit registers. XZR and SP are distinct operands that share number 31.
const (
	X0 Reg = iota
	X1
	X2
	X3
	X4
	X5
	X6
	X7
	X8
	X9
	X10
	X11
	X12
	X13
	X14
	X15
	X16
	X17
	X18
	X19
	X20
	X21
	X22
	X23
	X24
	X25
	X26
	X27
	X28
	X29
	X30
	XZR
	SP = XZR | regSP
)

// 32-bit views.
const (
	W0 Reg = regW + iota
	W1
	W2
	W3
	W4
	W5
	W6
	W7
	W8
	W9
	W10
	W11
	W12
	W13
	W14
	W15
	W16
	W17
	W18
	W19
	W20
	W21
	W22
	W23
	W24
	W25
	W26
	W27
	W28
	W29
	W30
	WZR
	WSP = WZR | regSP
)

func (r Reg) valid() bool {
	if r&^0x7f != 0 {
		return false
	}
	return r&regSP == 0 || r&31 == 31
}

func (r Reg) num() uint32 { return uint32(r & 31) }

// Is32 reports whether r is a W register.
func (r Reg) Is32() bool { return r&regW != 0 }

func (r Reg) isSP() bool { return r&regSP != 0 }

// isZR reports the zero register of either size.
func (r Reg) isZR() bool { return r&31 == 31 && r&regSP == 0 }

// W returns the 32-bit view of r.
func (r Reg) W() Reg { return r | regW }

// X returns the 64-bit view of r.
func (r Reg) X() Reg { return r &^ regW }

func (r Reg) bits() uint { // operand size in bits
	if r.Is32() {
		return 32
	}
	return 64
}

func (r Reg) String() string {
	if !r.valid() {
		return fmt.Sprintf("Reg(%#x)", uint8(r))
	}
	p := "x"
	if r.Is32() {
		p = "w"
	}
	switch {
	case r.isSP() && r.Is32():
		return "wsp"
	case r.isSP():
		return "sp"
	case r.isZR():
		return p + "zr"
	}
	return fmt.Sprintf("%s%d", p, r.num())
}

// Cond is an arm64 condition code.
type Cond uint8

const (
	EQ Cond = iota
	NE
	HS // CS
	LO // CC
	MI
	PL
	VS
	VC
	HI
	LS
	GE
	LT
	GT
	LE
	AL
	NV
)

// Aliases.
const (
	CS = HS
	CC = LO
)

// Invert returns the opposite condition (AL and NV have none).
func (c Cond) Invert() Cond { return c ^ 1 }

var condNames = [16]string{"eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"}

func (c Cond) String() string {
	if c < 16 {
		return condNames[c]
	}
	return fmt.Sprintf("Cond(%d)", uint8(c))
}

// Shift is the shift type of a shifted-register operand.
type Shift uint8

const (
	LSL Shift = iota
	LSR
	ASR
	ROR
)

func (s Shift) String() string {
	switch s {
	case LSL:
		return "lsl"
	case LSR:
		return "lsr"
	case ASR:
		return "asr"
	case ROR:
		return "ror"
	}
	return fmt.Sprintf("Shift(%d)", uint8(s))
}

// Extend is the extend type of an extended-register operand. In a register
// offset address, UXTX means LSL.
type Extend uint8

const (
	UXTB Extend = iota
	UXTH
	UXTW
	UXTX
	SXTB
	SXTH
	SXTW
	SXTX
)

var extNames = [8]string{"uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"}

func (e Extend) String() string {
	if e < 8 {
		return extNames[e]
	}
	return fmt.Sprintf("Extend(%d)", uint8(e))
}
