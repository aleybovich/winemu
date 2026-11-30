package cpu_test

// The mandatory prefix of the SSE opcodes (plan-jit.md H3): an opcode of the
// 0F, 0F 38 and 0F 3A maps is an instruction only with some of the prefixes
// none/66/F3/F2 (F3 and F2 win over 66). 0F E6 without a prefix zeroed its
// destination in the reference, and other opcodes ran a prefix that makes no
// instruction as one that does (F3 0F 28 as MOVAPS, 66 0F 52 as a square
// root, the unprefixed MMX form of PXOR on the XMM registers, ...). Every such
// encoding is #UD in every engine, and the valid prefixes of the same opcode
// execute as before.

import (
	"encoding/binary"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

// pfxForm is an opcode with its operand bytes (ModRM c1: xmm0/eax/mm0 and
// xmm1/ecx/mm1; ModRM 03: [rbx]; an immediate when the opcode has one), the
// prefixes that make no instruction of it and some that do ("": none).
type pfxForm struct {
	name string
	body string
	bad  []string
	good []string
}

var pfxForms = []pfxForm{
	{"cvt 0f e6", "0f e6 c1", []string{""}, []string{"66", "f3", "f2", "66 f3"}},
	{"cvt 0f e6 m", "0f e6 03", []string{""}, []string{"66", "f3", "f2"}},
	{"movlps m64, xmm", "0f 13 03", []string{"f3", "f2", "66 f3"}, []string{"", "66"}},
	{"unpcklps", "0f 14 c1", []string{"f3", "f2", "66 f2"}, []string{"", "66"}},
	{"unpckhps", "0f 15 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"movhps m64, xmm", "0f 17 03", []string{"f3", "f2"}, []string{"", "66"}},
	{"movaps", "0f 28 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"movaps store", "0f 29 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"movaps m", "0f 28 03", []string{"f3", "f2"}, []string{"", "66"}},
	{"movntps", "0f 2b 03", []string{"f3", "f2"}, []string{"", "66"}},
	{"ucomiss", "0f 2e c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"comiss", "0f 2f c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"movmskps", "0f 50 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"rsqrtps", "0f 52 c1", []string{"66", "f2"}, []string{"", "f3"}},
	{"rcpps", "0f 53 c1", []string{"66", "f2"}, []string{"", "f3"}},
	{"andps", "0f 54 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"andnps", "0f 55 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"orps", "0f 56 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"xorps", "0f 57 c1", []string{"f3", "f2"}, []string{"", "66"}},
	{"xorps m", "0f 57 03", []string{"f3", "f2"}, []string{"", "66"}},
	{"movdqa", "0f 6f c1", []string{"", "f2"}, []string{"66", "f3"}},
	{"movdqa store", "0f 7f c1", []string{"", "f2"}, []string{"66", "f3"}},
	// EMMS has no ModRM byte: the MOV EAX, 7 after it is the next instruction
	{"emms", "0f 77 b8 07 00 00 00", []string{"66", "f3", "f2"}, []string{""}},
	{"haddpd", "0f 7c c1", []string{"", "f3"}, []string{"66", "f2"}},
	{"hsubpd", "0f 7d c1", []string{"", "f3"}, []string{"66", "f2"}},
	{"pinsrw", "0f c4 c1 03", []string{"", "f3", "f2"}, []string{"66"}},
	{"pextrw", "0f c5 c1 03", []string{"", "f3", "f2"}, []string{"66"}},
	{"shufps", "0f c6 c1 1b", []string{"f3", "f2"}, []string{"", "66"}},
	{"addsubpd", "0f d0 c1", []string{"", "f3"}, []string{"66", "f2"}},
	{"movq xmm, xmm", "0f d6 c1", []string{"", "f3", "f2"}, []string{"66"}},
	{"movq m64, xmm", "0f d6 03", []string{"", "f3", "f2"}, []string{"66"}},
	{"pand", "0f db c1", []string{"", "f3", "f2"}, []string{"66"}},
	{"pandn", "0f df c1", []string{"", "f3", "f2"}, []string{"66"}},
	{"por", "0f eb c1", []string{"", "f3", "f2"}, []string{"66"}},
	{"pxor", "0f ef c1", []string{"", "f3", "f2"}, []string{"66"}},
	{"pxor m", "0f ef 03", []string{"", "f3", "f2"}, []string{"66"}},
	{"movntdq", "0f e7 03", []string{"", "f3", "f2"}, []string{"66"}},
	{"lddqu", "0f f0 03", []string{"", "66", "f3"}, []string{"f2", "66 f2"}},
	// MOVLPD/MOVHPD xmm, m64 have no register form (unprefixed: MOVHLPS/MOVLHPS)
	{"movlpd xmm, xmm", "0f 12 c1", []string{"66"}, []string{"", "f3", "f2"}},
	{"movlpd xmm, m64", "0f 12 03", nil, []string{"", "66", "f3", "f2"}},
	{"movhpd xmm, xmm", "0f 16 c1", []string{"66", "f2"}, []string{"", "f3"}},
	{"movhpd xmm, m64", "0f 16 03", []string{"f2"}, []string{"", "66", "f3"}},
	// 0F 38 / 0F 3A: 66 only, and not with F3 or F2 as well
	{"pshufb", "0f 38 00 c1", []string{"", "f3", "f2", "66 f3", "66 f2"}, []string{"66"}},
	{"pmovzxbw", "0f 38 30 c1", []string{"", "f3", "66 f3", "66 f2"}, []string{"66"}},
	{"palignr", "0f 3a 0f c1 01", []string{"", "f2", "66 f3", "66 f2"}, []string{"66"}},
	{"roundsd", "0f 3a 0b c1 00", []string{"", "f3", "66 f3", "66 f2"}, []string{"66"}},
	// MOVBE (none, 66) and CRC32 (F2, 66 F2) share 0F 38 F0/F1; F3 is neither
	{"movbe r, m", "0f 38 f0 03", []string{"f3", "66 f3"}, []string{"", "66", "f2", "66 f2"}},
	{"movbe m, r", "0f 38 f1 03", []string{"f3", "66 f3"}, []string{"", "66", "f2", "66 f2"}},
	// 0F AE, memory forms: FXSAVE, FXRSTOR, LDMXCSR, STMXCSR, XSAVE, XRSTOR
	// unprefixed only; /6 XSAVEOPT and 66 CLWB; /7 CLFLUSH and 66 CLFLUSHOPT
	{"fxsave", "0f ae 03", []string{"66", "f3", "f2", "66 f3"}, []string{""}},
	{"fxrstor", "0f ae 0b", []string{"66", "f3", "f2"}, []string{""}},
	{"ldmxcsr", "0f ae 13", []string{"66", "f3", "f2"}, []string{""}},
	{"stmxcsr", "0f ae 1b", []string{"66", "f3", "f2"}, []string{""}},
	{"xsave", "0f ae 23", []string{"66", "f3", "f2"}, []string{""}},
	{"xrstor", "0f ae 2b", []string{"66", "f3", "f2"}, []string{""}},
	{"xsaveopt, clwb", "0f ae 33", []string{"f3", "f2", "66 f3", "66 f2"}, []string{"", "66"}},
	{"clflush, clflushopt", "0f ae 3b", []string{"f3", "f2", "66 f3", "66 f2"}, []string{"", "66"}},
	// 0F AE, register forms: LFENCE, MFENCE, SFENCE unprefixed; no FSGSBASE
	{"0f ae /0 reg (rdfsbase)", "0f ae c0", []string{"", "66", "f3", "f2"}, nil},
	{"0f ae /1 reg (rdgsbase)", "0f ae c9", []string{"", "66", "f3", "f2"}, nil},
	{"0f ae /2 reg (wrfsbase)", "0f ae d0", []string{"", "66", "f3", "f2"}, nil},
	{"0f ae /3 reg (wrgsbase)", "0f ae d9", []string{"", "66", "f3", "f2"}, nil},
	{"0f ae /4 reg", "0f ae e0", []string{"", "66", "f3", "f2"}, nil},
	{"lfence", "0f ae e8", []string{"66", "f3", "f2"}, []string{""}},
	{"mfence", "0f ae f0", []string{"66", "f3", "f2"}, []string{""}},
	{"sfence", "0f ae f8", []string{"66", "f3", "f2"}, []string{""}},
	{"sfence rm 3", "0f ae fb", []string{"66", "f3", "f2"}, []string{""}},
}

// pfxCode is "mov ecx, 3 ; <prefix> <body> ; stop": the instruction under
// test is at TCode+5, after an instruction of its block.
func pfxCode(prefix, body string) []byte {
	return cpu.Cat([]byte{0xb9, 3, 0, 0, 0}, hexBytes(prefix+" "+body), cpu.Stop())
}

func pfxSetup(c *cpu.CPU) {
	c.R[cpu.RBX] = cpu.TData + 0x100
	c.R[cpu.RAX], c.R[cpu.RDX], c.R[cpu.RSI] = 0x1122334455667788, 0x0102030405060708, 0xa1a2a3a4a5a6a7a8
	c.Mem.W64(cpu.TData+0x100, 0x4008000000000000)               // 3.0
	c.Mem.W64(cpu.TData+0x108, 0xc01c000000000000)               // -7.0
	binary.LittleEndian.PutUint64(c.X[0][:], 0x3ff8000000000000) // 1.5
	binary.LittleEndian.PutUint64(c.X[0][8:], 0x4004000000000000)
	binary.LittleEndian.PutUint64(c.X[1][:], 0x3ff8000000000000)  // 1.5
	binary.LittleEndian.PutUint64(c.X[1][8:], 0xc004000000000000) // -2.5
}

// pfxRun runs code on eng and returns the machine and what it panicked with.
func pfxRun(t *testing.T, eng cpu.Engine, code []byte) (c *cpu.CPU, r any) {
	c = cpu.TMachine(t, eng, code, pfxSetup)
	defer cpu.ReleaseCode(c.Mem)
	defer func() { r = recover() }()
	c.Run(1000)
	return c, nil
}

func TestSSEInvalidMandatoryPrefixUD(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	engines := allEngines
	at := uint64(cpu.TCode + 5)
	before := cpu.TMachine(t, cpu.EngineInterp, nil, pfxSetup)
	wantR := before.R
	wantR[cpu.RCX] = 3
	for _, f := range pfxForms {
		for _, p := range f.bad {
			enc := strings.TrimSpace(p + " " + f.body)
			t.Run(f.name+"/ud/"+enc, func(t *testing.T) {
				code := pfxCode(p, f.body)
				for _, eng := range engines {
					c, r := pfxRun(t, eng, code)
					e, ok := r.(*cpu.Exception)
					if !ok || e.Code != cpu.ExcIllegalInstr || e.Addr != at {
						t.Errorf("%v: ended with %v (stopped %v), want #UD at %#x", eng, r, c.Stop, at)
						continue
					}
					if c.RIP != at {
						t.Errorf("%v: rip = %#x after #UD, want %#x", eng, c.RIP, at)
					}
					if c.R != wantR {
						t.Errorf("%v: general registers changed: %#x, want %#x", eng, c.R, wantR)
					}
					if c.X != before.X {
						t.Errorf("%v: xmm registers changed: % x", eng, c.X[:2])
					}
					if eng != cpu.EngineInterp {
						if d := cpu.EngineDiffOne(t, eng, code, pfxSetup, 1000); d != "" {
							t.Errorf("%v: differs from the reference:%s", eng, d)
						}
					}
				}
			})
		}
		for _, p := range f.good {
			enc := strings.TrimSpace(p + " " + f.body)
			t.Run(f.name+"/valid/"+enc, func(t *testing.T) {
				code := pfxCode(p, f.body)
				for _, eng := range engines {
					c, r := pfxRun(t, eng, code)
					if r != nil || !c.Stop {
						t.Errorf("%v: ended with %v (stopped %v), want the stop", eng, r, c.Stop)
						continue
					}
					if eng != cpu.EngineInterp {
						if d := cpu.EngineDiffOne(t, eng, code, pfxSetup, 1000); d != "" {
							t.Errorf("%v: differs from the reference:%s", eng, d)
						}
					}
				}
			})
		}
	}
}

// The three instructions of 0F E6 still convert: xmm1 = {1.5, -2.5} as
// doubles, and as doublewords {0, 0x3ff80000, 0, 0xc0040000}.
func TestSSECvtE6Values(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	for _, tc := range []struct {
		enc    string
		lo, hi uint64
	}{
		{"66 0f e6 c1", 0xfffffffe00000001, 0},                     // CVTTPD2DQ: 1, -2
		{"f2 0f e6 c1", 0xfffffffe00000002, 0},                     // CVTPD2DQ (nearest even): 2, -2
		{"f3 0f e6 c1", 0, 0x41cffc0000000000},                     // CVTDQ2PD: 0.0, 1073217536.0
		{"f3 0f e6 03", 0, 0x41d0020000000000},                     // CVTDQ2PD xmm0, m64: 0.0, 1074266112.0
		{"f2 0f e6 03", 0xfffffff900000003, 0},                     // CVTPD2DQ xmm0, m128: 3, -7
		{"66 0f e6 03", 0xfffffff900000003, 0},                     // CVTTPD2DQ xmm0, m128
		{"66 f3 0f e6 c1", 0, 0x41cffc0000000000},                  // F3 wins over 66
		{"66 f2 0f e6 c1", 0xfffffffe00000002, 0},                  // F2 wins over 66
		{"f3 44 0f e6 c1", 0x3ff8000000000000, 0x4004000000000000}, // xmm8: xmm0 stays
	} {
		for _, eng := range allEngines {
			c, r := pfxRun(t, eng, cpu.Cat(hexBytes(tc.enc), cpu.Stop()))
			if r != nil || !c.Stop {
				t.Errorf("%s, %v: ended with %v (stopped %v)", tc.enc, eng, r, c.Stop)
				continue
			}
			if lo, hi := binary.LittleEndian.Uint64(c.X[0][:]), binary.LittleEndian.Uint64(c.X[0][8:]); lo != tc.lo || hi != tc.hi {
				t.Errorf("%s, %v: xmm0 = %016x %016x, want %016x %016x", tc.enc, eng, hi, lo, tc.hi, tc.lo)
			}
		}
	}
}

var allEngines = []cpu.Engine{cpu.EngineInterp, cpu.EngineBlock, cpu.EngineCheck, cpu.EngineJIT, cpu.EngineCheckJIT}

// EMMS is two bytes (it consumed the bytes after it as a ModRM byte and its
// displacement) and empties every x87 tag; nothing else changes.
func TestEMMS(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	code := cpu.Cat(hexBytes("0f 77 b8 07 00 00 00"), cpu.Stop()) // emms ; mov eax, 7 ; stop
	for _, eng := range allEngines {
		c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
			pfxSetup(c)
			c.FPU.Valid[2], c.FPU.Valid[7] = true, true
		})
		want := c.R
		want[cpu.RAX] = 7
		x := c.X
		c.Run(1000)
		cpu.ReleaseCode(c.Mem)
		if !c.Stop || c.R != want || c.RIP != cpu.TCode+uint64(len(code)) {
			t.Errorf("%v: stopped %v, rip %#x, registers %#x, want rax 7 and the rest unchanged", eng, c.Stop, c.RIP, c.R)
		}
		if c.FPU.Valid != [8]bool{} || c.X != x {
			t.Errorf("%v: x87 tags %v (want all empty), xmm changed %v", eng, c.FPU.Valid, c.X != x)
		}
	}
}

// What the valid forms of 0F AE do is unchanged, except that 66 0F AE /6 m
// (CLWB) wrote an FXSAVE image: STMXCSR and LDMXCSR move MXCSR, FXSAVE stores
// it at offset 0x18, the cache hints and the fences change nothing.
func TestGroup15Valid(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	const m = cpu.TData + 0x100
	for _, tc := range []struct {
		enc        string
		at         uint64 // the doubleword of memory examined
		mem, mxcsr uint32 // its value and MXCSR afterwards
		memory     bool   // whether memory in [m, m+512) may change
	}{
		{"0f ae 1b", m, 0x5f80, 0x5f80, true},            // stmxcsr [rbx]
		{"0f ae 53 20", m + 0x20, 0x3f80, 0x3f80, false}, // ldmxcsr [rbx+0x20]
		{"0f ae 03", m + 0x18, 0x5f80, 0x5f80, true},     // fxsave [rbx]
		{"0f ae 3b", m, 0, 0x5f80, false},                // clflush [rbx]
		{"66 0f ae 3b", m, 0, 0x5f80, false},             // clflushopt [rbx]
		{"66 0f ae 33", m + 0x18, 0, 0x5f80, false},      // clwb [rbx]
		{"0f ae e8", m, 0, 0x5f80, false},                // lfence
		{"0f ae f0", m, 0, 0x5f80, false},                // mfence
		{"0f ae f8", m, 0, 0x5f80, false},                // sfence
	} {
		code := cpu.Cat(hexBytes(tc.enc), cpu.Stop())
		for _, eng := range allEngines {
			c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
				c.R[cpu.RBX] = m
				c.MXCSR = 0x5f80
				c.Mem.W32(m+0x20, 0x3f80)
			})
			r, before := c.R, c.Mem.ReadBytes(m, 512)
			c.Run(1000)
			cpu.ReleaseCode(c.Mem)
			if !c.Stop || c.R != r {
				t.Errorf("%s, %v: stopped %v, registers %#x, want them unchanged", tc.enc, eng, c.Stop, c.R)
			}
			if got := c.Mem.R32(tc.at); got != tc.mem || c.MXCSR != tc.mxcsr {
				t.Errorf("%s, %v: memory %#x, mxcsr %#x, want %#x, %#x", tc.enc, eng, got, c.MXCSR, tc.mem, tc.mxcsr)
			}
			if !tc.memory && string(c.Mem.ReadBytes(m, 512)) != string(before) {
				t.Errorf("%s, %v: memory changed", tc.enc, eng)
			}
		}
	}
}
