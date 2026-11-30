package cpu_test

// Tests of the J2e4 forms: 8/16-bit ALU of registers and immediates (every
// byte register encoding, destination = source), ADC/SBB of 32/64-bit
// registers (eager flags; CF before from every state), test r8/r16, neg
// r8/r16, ALU m8/m16 and mov m8/m16, imm / mov r8/r16, m, compared directly
// with the reference (a record of every kind pending at entry, cold and warm
// tables), under the checker and on the engine.

import (
	"slices"
	"testing"

	"winemu/internal/cpu"
)

// j2e4Vals are boundary operands of every size with and without garbage
// above them (AH..BH: the second byte).
var j2e4Vals = []uint64{0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0xff00, 0x7f80, 0x80ff,
	0x7fffffff, 0x80000000, 0xffffffff, 0x80000000_00000000, ^uint64(0),
	0xdeadbeef_cafe0000, 0x12345678_9abc7f80, 0xffffffff_ffff0001}

func j2e4Forms() []string {
	f := []string{
		// 8-bit ALU r, r: AL..BL, AH..BH (no REX), SPL..DIL and R8B.. (REX), dst = src
		"00 c8", "08 c8", "20 c8", "28 c8", "30 c8", "38 c8", "00 e5", "28 cc", "38 e1", "30 e4", "00 c0", "28 e4",
		"40 00 fe", "40 38 cf", "40 28 e4", "45 00 c8", "41 30 c7", "44 38 c7", "40 20 c0",
		// 16-bit ALU r, r
		"66 01 c8", "66 09 c8", "66 21 c8", "66 29 c8", "66 31 c8", "66 39 c8", "66 01 c0", "66 29 c0", "66 45 01 c8",
		// 8/16-bit ALU r, imm (short accumulator forms too)
		"04 80", "0c 01", "24 0f", "2c 01", "34 ff", "3c 7f", "80 c4 80", "80 ec 01", "80 fc ff", "40 80 c7 7f", "41 80 e8 80",
		"66 83 c0 ff", "66 83 e8 01", "66 81 f8 00 80", "66 3d ff 7f", "66 05 01 00", "66 83 e1 0f", "66 41 81 f0 ff 00",
		// ADC / SBB r32/r64, r and r, imm (dst = src: the sbb mask idiom)
		"11 c8", "19 c8", "48 11 c8", "48 19 c8", "19 c0", "48 19 c0", "11 c0", "49 11 c8", "4c 19 c1",
		"83 d0 00", "83 d8 01", "48 83 d0 ff", "48 83 d9 80", "81 d1 00 00 00 80", "48 81 da ff ff ff 7f", "15 01 00 00 00", "48 1d ff ff ff ff",
		// test r16, r; test r8 / r16, imm; neg r8 / r16
		"66 85 c8", "66 85 c0", "a8 80", "f6 c4 01", "f6 c1 ff", "40 f6 c7 80", "66 a9 00 80", "66 f7 c1 ff 00",
		"f6 d8", "f6 dc", "40 f6 df", "41 f6 d8", "66 f7 d8", "66 f7 d9",
		// memory: ALU m8/m16, r / imm; mov m8/m16, imm; mov r8/r16, m
		"00 46 08", "28 66 08", "38 4e 08", "40 30 7e 08", "66 01 46 08", "66 39 4e 08", "66 29 46 08",
		"80 46 08 80", "80 7e 08 7f", "80 6e 08 01", "66 83 7e 08 ff", "66 81 46 08 00 80", "80 34 8e 7f",
		"c6 46 08 80", "66 c7 46 08 34 12", "c6 04 8e ff", "8a 46 08", "8a 66 08", "40 8a 7e 08", "44 8a 46 08", "66 8b 46 08",
	}
	return f
}

// The flag states before the op: none, SUB, ADD, LOGIC, INC, a shift by an
// immediate (ADC/SBB end the prefix), imul (Flags), a shift by CL (unknown:
// CF at run time) and a SUB of size 1; readers after it (native and on lcond).
var (
	j2e4Prefixes = []string{"", "48 39 d8", "48 01 d8", "48 85 db", "48 ff c3", "48 c1 e3 03", "48 0f af db", "d3 e3", "38 fb"}
	j2e4Suffixes = []string{
		"0f 94 c2 0f 98 c6 0f 9a c3 0f 92 c7 0f 9f c1 0f 90 c5", // sete dl, sets dh, setp bl, setb bh, setg cl, seto ch
		"0f 96 c2 0f 9c c6 0f 9e c3 0f 93 c7 48 11 d2",          // setbe, setl, setle, setae; adc rdx, rdx
		"0f 47 d1 72 02 ff c2",                                  // cmova edx, ecx; jb +2; inc edx
		"87 ff 0f 94 c2 0f 92 c6 0f 9c c3",                      // xchg edi, edi (not translated): the readers run on lcond
	}
)

func TestJITNarrowForms(t *testing.T) {
	x := newExec(t, 64<<20)
	var cases, native int
	forms := j2e4Forms()
	firstMem := slices.Index(forms, "00 46 08") // memory forms from here: no rerun (they read their own stores)
	for fi, form := range forms {
		for si := range len(j2e4Prefixes) * len(j2e4Suffixes) {
			pre := j2e4Prefixes[si%len(j2e4Prefixes)]
			code := cpu.Cat(hexBytes(pre+" "+form+" "+j2e4Suffixes[si/len(j2e4Prefixes)]), cpu.Stop())
			for vi, a := range j2e4Vals {
				if si != 0 && (vi+si)%3 != 0 { // every operand for the bare form, a third after a prefix
					continue
				}
				b := j2e4Vals[(vi*7+fi)%len(j2e4Vals)]
				s := int64(fi*1009 + si*31 + vi)
				mk := func(pending bool) func(c *cpu.CPU) {
					return func(c *cpu.CPU) {
						j2e3Setup(s, a, b, pending)(c)
						c.R[3] = b ^ a<<8                   // rbx: the prefixes' operand
						c.R[8], c.R[9] = b, a               // r8, r9
						c.Mem.W64(cpu.TData+0x108, b^a<<16) // [rsi+8]
						c.Mem.W64(cpu.TData+0x100+4*(b&0xff), a)
					}
				}
				set := mk(si%2 == 0) // the interpreter ignores a pending record: none for checkjit and engine

				warm := warmData
				if vi%4 == 0 {
					warm = nil
				}
				res, d := cpu.CompareDirect(t, x, code, set, 100, warm, vi%5 == 0 && fi < firstMem)
				if d != "" {
					t.Fatalf("%s (a %#x b %#x): %s", hexStr(code), a, b, d)
				}
				cases++
				opIdx := 0
				if pre != "" {
					opIdx = 1
				}
				stopped := res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined
				if !stopped || res.First.Op > opIdx {
					native++
				}
				bail := pre == "" && si%2 == 0 && s%7 == int64(cpu.LazyShift) // adc/sbb at entry on a pending shift record
				if (pre == "" || si%len(j2e4Prefixes) <= 4) && stopped && res.First.Op == opIdx && warm != nil && !bail {
					t.Fatalf("%s: the form was not translated: %+v", hexStr(code), res.First)
				}
				recordCheck(t, x, code, set)
				if vi%6 == 1 {
					if d := cpu.CompareCheckJIT(t, x, code, mk(false), 100); d != "" {
						t.Fatalf("%s: checkjit:%s", hexStr(code), d)
					}
				}
				if vi%6 == 3 {
					if d := cpu.CompareEngineJIT(t, x, code, mk(false), []int{100}); d != "" {
						t.Fatalf("%s: engine:%s", hexStr(code), d)
					}
				}
			}
		}
	}
	t.Logf("%d cases, %d past the form natively: %+v", cases, native, x.Stats())
	if native < cases/2 {
		t.Fatalf("too few native forms")
	}
}
