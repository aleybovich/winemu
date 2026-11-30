package cpu_test

// Tests of the J2e5 forms: mov r8/r16, imm (MovRI), inc/dec r8/r16
// (IncDecR), one-operand mul/imul/div/idiv of a register at every size
// (MulDivR: divide errors and 128-bit dividends stop before the op), cmov
// r, m (CmovM), setb/setae/cmovb/cmovae on a record without a native
// condition (CF at run time), and INC/DEC/ADC/SBB/setb after a SHIFT record
// (its CF computed natively), compared directly with the reference (a record
// of every kind pending at entry, cold and warm tables), under the checker
// and on the engine.

import (
	"math/rand"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

type j2e5Form struct {
	code string
	div  bool // DIV/IDIV: may stop before itself (divide error, 128-bit dividend)
	mem  bool // reads [rsi+8]
}

func j2e5Forms() []j2e5Form {
	var f []j2e5Form
	add := func(div, mem bool, codes ...string) {
		for _, c := range codes {
			f = append(f, j2e5Form{c, div, mem})
		}
	}
	add(false, false,
		// mov r8, imm: AL, AH, BH, DIL, R8B, R11B; C6 /0; mov r16, imm; C7 /0
		"b0 7f", "b4 80", "b7 01", "40 b7 01", "41 b0 ff", "41 b3 12", "c6 c1 55", "c6 c5 aa", "41 c6 c2 80",
		"66 b8 34 12", "66 41 ba 00 80", "66 c7 c2 ff 7f", "66 41 c7 c1 01 00",
		// inc/dec r8 (AL, AH, BH, DIL, R8B, R11B), r16; 32/64 bits (after a shift too)
		"fe c0", "fe c8", "fe c4", "fe cf", "40 fe c7", "41 fe c8", "41 fe c3", "fe c9",
		"66 ff c0", "66 ff c9", "66 41 ff c2", "66 41 ff c9", "66 ff c8",
		"ff c0", "ff c9", "48 ff c2", "49 ff ca", "41 ff c0",
		// mul / imul r8 (CL, AH, BH, DIL, R8B, R11B, AL), r16, r32, r64 (also RAX, RDX as the operand)
		"f6 e1", "f6 e4", "f6 e7", "40 f6 e7", "41 f6 e0", "f6 e0", "f6 e9", "f6 ec", "41 f6 eb", "f6 e8", "40 f6 ef",
		"66 f7 e1", "66 f7 e9", "66 f7 e2", "66 f7 e8", "66 41 f7 e0", "66 41 f7 eb",
		"f7 e1", "f7 e9", "f7 e2", "f7 e0", "f7 ea", "f7 e8", "41 f7 e0", "41 f7 ea",
		"48 f7 e1", "48 f7 e9", "48 f7 e2", "48 f7 ea", "48 f7 e0", "48 f7 e8", "49 f7 e3", "49 f7 e9",
		// setb / setae / cmovb / cmovae r, r (CF at run time when the record has no native condition)
		"0f 92 c2", "0f 93 c6", "41 0f 92 c3", "0f 42 c1", "48 0f 43 d1", "4c 0f 42 d9", "44 0f 43 c0")
	add(true, false,
		// div / idiv r8 (CL, AH, BH, DIL, R8B), r16, r32, r64 (also xAX, xDX as the divisor)
		"f6 f1", "f6 f4", "f6 f7", "40 f6 f7", "41 f6 f0", "f6 f9", "f6 fc", "f6 ff", "41 f6 fb", "f6 f0", "f6 f8",
		"66 f7 f1", "66 f7 f9", "66 f7 f2", "66 f7 f8", "66 41 f7 f0", "66 41 f7 fb",
		"f7 f1", "f7 f9", "f7 f2", "f7 f8", "f7 f0", "f7 fa", "41 f7 f0", "41 f7 fb",
		"48 f7 f1", "48 f7 f9", "48 f7 f2", "48 f7 f8", "48 f7 f0", "48 f7 fa", "49 f7 f0", "49 f7 fb")
	add(false, true,
		// cmov r16/r32/r64, [rsi+8]: every condition group, pinned and memory-resident destinations
		"0f 44 46 08", "48 0f 4c 4e 08", "66 0f 42 56 08", "4c 0f 43 46 08", "44 0f 4f 5e 08", "0f 4a 46 08",
		"48 0f 40 46 08", "0f 47 46 08", "0f 42 46 08", "0f 43 4e 08", "48 0f 42 5e 08", "66 44 0f 45 56 08",
		"66 0f 48 46 08", "4c 0f 4e 5e 08", "0f 49 56 08", "48 0f 46 76 08")
	return f
}

// The flag states before the op: j2e4Prefixes (none, SUB, ADD, LOGIC, INC,
// shl by 3, imul, shl by CL, SUB of size 1) and SHIFT records of every op
// and size, with counts up to 63 and above the operand size.
var j2e5Prefixes = append(append([]string{}, j2e4Prefixes...),
	"48 d1 eb", "c1 fb 05", "66 c1 e3 09", "c0 e3 0b", "c0 fb 07", "66 c1 eb 11", "48 c1 fb 3f", "c1 e3 1f",
	"48 c1 e3 3f", "48 c1 eb 21", "c0 eb 01", "66 c1 fb 0f", "c0 e3 08", "66 c1 e3 10", "d1 e3", "48 d1 e3", "c0 e3 1f")

func j2e5Setup(s int64, a, b uint64, vi int, pending bool) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		j2e3Setup(s, a, b, pending)(c)
		c.R[3] = b ^ a<<8                   // rbx: the prefixes' operand
		c.R[8], c.R[9] = b, a               // r8, r9
		c.R[11] = b>>3 | 1                  // r11: a divisor
		c.Mem.W64(cpu.TData+0x108, b^a<<16) // [rsi+8]
		switch vi % 5 {                     // rdx: the high half of a dividend
		case 0:
			c.R[2] = 0
		case 1:
			c.R[2] = uint64(int64(a) >> 63)
		case 2:
			c.R[2] = uint64(int64(int32(a)) >> 31)
		case 3:
			c.R[2] = uint64(int64(int16(a))>>15) & 0xffffffff_0000ffff
		}
		if vi%7 == 3 { // a small dividend, a large divisor
			c.R[0], c.R[1] = b, a|0x100
		}
	}
}

func TestJITJ2e5Forms(t *testing.T) {
	x := newExec(t, 64<<20)
	var cases, native, divNative, divStop int
	for fi, form := range j2e5Forms() {
		for pi, pre := range j2e5Prefixes {
			si := pi + len(j2e5Prefixes)*((fi+pi)%len(j2e4Suffixes))
			code := cpu.Cat(hexBytes(pre+" "+form.code+" "+j2e4Suffixes[(fi+pi)%len(j2e4Suffixes)]), cpu.Stop())
			for vi, a := range j2e4Vals {
				if pi != 0 && (vi+pi+fi)%4 != 0 { // every operand for the bare form, a quarter after a prefix
					continue
				}
				b := j2e4Vals[(vi*7+fi)%len(j2e4Vals)]
				s := int64(fi*1009 + si*31 + vi)
				mk := func(pending bool) func(c *cpu.CPU) { return j2e5Setup(s, a, b, vi, pending) }
				set := mk(vi%2 == 0) // the interpreter ignores a pending record: none for checkjit and engine
				warm := warmData
				if vi%4 == 1 {
					warm = nil
				}
				res, d := cpu.CompareDirect(t, x, code, set, 100, warm, vi%5 == 0)
				if d != "" {
					t.Fatalf("%s (a %#x b %#x vi %d): %s", hexStr(code), a, b, vi, d)
				}
				cases++
				opIdx := 0
				if pre != "" {
					opIdx = 1
				}
				stopped := res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined || res.First.Reason == cpu.ExitSlowPath
				past := !stopped || res.First.Op > opIdx
				if past {
					native++
				}
				switch {
				case form.div && past:
					divNative++
				case form.div:
					divStop++
					if res.First.Reason != cpu.ExitUntranslated || res.First.Op != opIdx {
						t.Fatalf("%s: a division stopped with %+v", hexStr(code), res.First)
					}
				case form.mem:
					// a condition of the record is native after cmp, test, imul, cmp r8 (every
					// condition) and for B / AE always: cold tables then stop before the form
					// on the slow path with nothing changed, warm ones run it
					always := strings.Contains(form.code, "0f 42") || strings.Contains(form.code, "0f 43") || pi == 1 || pi == 3 || pi == 6 || pi == 8
					if always && warm == nil && (res.First.Reason != cpu.ExitSlowPath || res.First.Op != opIdx) {
						t.Fatalf("%s: cold tables: %+v, want a slow-path stop before the form", hexStr(code), res.First)
					}
					if always && warm != nil && !past {
						t.Fatalf("%s: the form was not translated: %+v", hexStr(code), res.First)
					}
				case !past:
					// every form is native after every prefix, whatever record is pending at entry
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
	t.Logf("%d cases, %d past the form natively, divisions: %d native, %d stopped: %+v", cases, native, divNative, divStop, x.Stats())
	if native < cases*2/3 || divNative < 200 || divStop < 200 {
		t.Fatalf("too few native forms or divisions on one side")
	}
}

// Divisions with exact expectations: the quotient and remainder of every
// size natively, and each divide error (zero divisor, quotient overflow,
// the most negative dividend by -1) as a stop before the op with nothing
// changed, the fault then raised by the handler (CompareDirect resumes).
func TestJITDivExits(t *testing.T) {
	x := newExec(t, 8<<20)
	min64 := uint64(1) << 63
	for _, tc := range []struct {
		code          string
		rax, rdx, rcx uint64
		native        bool
	}{
		{"48 f7 f1", 100, 0, 7, true},
		{"48 f7 f1", 100, 0, 0, false},       // #DE: zero
		{"48 f7 f1", 100, 1, 7, false},       // 128-bit dividend: the handler divides
		{"48 f7 f1", 100, 7, 7, false},       // #DE: overflow
		{"48 f7 f1", ^uint64(0), 0, 1, true}, // the largest quotient
		{"48 f7 f9", ^uint64(99), ^uint64(0), 7, true},
		{"48 f7 f9", 100, 0, ^uint64(6), true},
		{"48 f7 f9", min64, ^uint64(0), ^uint64(0), false}, // #DE: -2^63 / -1
		{"48 f7 f9", min64, ^uint64(0), 1, true},
		{"48 f7 f9", min64 + 1, ^uint64(0), ^uint64(0), true},
		{"48 f7 f9", 5, ^uint64(0), 3, false}, // RDX is not the sign of RAX
		{"48 f7 f9", 5, 0, 0, false},
		{"f7 f1", 0xffffffff, 0xfffffffe, 0xffffffff, true},
		{"f7 f1", 0, 1, 1, false},                                                      // quotient 2^32
		{"f7 f1", 0xdeadbeef_00000007, 0xcafe0000_00000000, 0x12345678_00000002, true}, // upper halves ignored, zeroed
		{"f7 f1", 1, 0, 0x1_00000000, false},                                           // ecx = 0
		{"f7 f9", 0x80000000, 0xffffffff, 0xffffffff, false},                           // -2^31 / -1
		{"f7 f9", 0x80000000, 0xffffffff, 1, true},
		{"f7 f9", 0, 0x40000000, 2, false},          // quotient 2^61
		{"f7 f9", 0, 0x80000000, 0xffffffff, false}, // -2^63 / -1
		{"f7 f9", 0xfffffff9, 0xffffffff, 2, true},
		{"f7 f9", 0xffffffff, 0x7fffffff, 0xffffffff, false},
		{"66 f7 f1", 0xffff, 0xfffe, 0xffff, true},
		{"66 f7 f1", 0, 1, 1, false},
		{"66 f7 f1", 0, 1, 0x10000, false},
		{"66 f7 f9", 0x8000, 0xffff, 0xffff, false},
		{"66 f7 f9", 0x8001, 0xffff, 0xffff, true},
		{"66 f7 f9", 0, 0x8000, 0xffff, false}, // -2^31 / -1
		{"66 f7 f9", 0xfff9, 0xffff, 0xfffe, true},
		{"f6 f1", 0xfeff, 5, 0xff, true},
		{"f6 f1", 0x0100, 5, 1, false},
		{"f6 f1", 0x1234, 5, 0x100, false},
		{"f6 f9", 0x8000, 5, 0xff, false}, // -2^15 / -1
		{"f6 f9", 0xff80, 5, 0xff, false}, // -128 / -1 = 128
		{"f6 f9", 0xff81, 5, 0xff, true},
		{"f6 f9", 0xfff9, 5, 2, true},
		{"f6 f9", 0x4000, 5, 0x80, true}, // 16384 / -128 = -128
		{"f6 f9", 0x4080, 5, 0x80, false},
		{"f6 fc", 0xff81, 5, 0, true}, // idiv ah: -127 / -1
		{"f6 f4", 0x00ff, 5, 0, false},
	} {
		code := cpu.Cat(hexBytes("48 89 c3 "+tc.code+" 48 89 d7"), cpu.Stop()) // mov rbx, rax; div; mov rdi, rdx
		for _, pend := range []int64{0, 1, 2, 3, 4, 5, 6} {
			set := func(c *cpu.CPU) {
				qaSetup(pend, false)(c)
				c.R[0], c.R[2], c.R[1] = tc.rax, tc.rdx, tc.rcx
				cpu.SetPending(c, uint8(pend), 4, tc.rax, tc.rcx)
			}
			res, d := cpu.CompareDirect(t, x, code, set, 100, nil, false)
			want := cpu.BlockExit{Reason: cpu.ExitExt, Op: 3, Retired: 3}
			if !tc.native {
				want = cpu.BlockExit{Reason: cpu.ExitUntranslated, Op: 1, Retired: 1}
			}
			if d != "" || res.First != want {
				t.Errorf("%s rax %#x rdx %#x rcx %#x pending %d: %+v %s", tc.code, tc.rax, tc.rdx, tc.rcx, pend, res.First, d)
			}
			if !tc.native { // nothing changed at the stop: also checked on the raw state
				c, e, _ := exec(t, x, code, set, 100)
				if e != want || c.R[0] != tc.rax || c.R[2] != tc.rdx || c.R[3] != tc.rax || c.RIP != cpu.TCode+3 || cpu.LazyKind(c) != uint8(pend) {
					t.Errorf("%s: stop %+v rax %#x rdx %#x rip %#x kind %d", tc.code, e, c.R[0], c.R[2], c.RIP, cpu.LazyKind(c))
				}
			}
		}
	}
}

// CF of a pending SHIFT record, read by inc/dec (32/64, 8/16 bits), adc,
// sbb, setb and cmovae at the block entry: every shift op, size and count
// the handlers can record, boundary operands; always native, CF equal to
// cpu.carry of the entry record.
func TestJITShiftCarry(t *testing.T) {
	x := newExec(t, 64<<20)
	vals := []uint64{0, 1, 2, 3, 0x40, 0x7f, 0x80, 0xff, 0x100, 0x4000, 0x7fff, 0x8000, 0xffff, 0x10000, 0x40000000, 0x7fffffff, 0x80000000,
		0xffffffff, 0x1_0000_0000, 0x40000000_00000000, 0x7fffffff_ffffffff, 0x80000000_00000000, ^uint64(0), 0xaaaaaaaa_aaaaaaaa, 0x55555555_55555555}
	readers := []string{"ff c0", "48 ff c8", "fe c4", "66 ff c9", "48 11 c8", "19 c8", "0f 92 c2", "48 0f 43 d1", "0f 42 46 08", "fe 46 08"}
	n := 0
	for ri, rd := range readers {
		code := cpu.Cat(hexBytes("48 89 c3 "+rd+" 0f 92 c2 0f 93 c6 9c 5f"), cpu.Stop())
		for op := uint8(4); op <= 7; op++ {
			for _, sz := range []uint8{1, 2, 4, 8} {
				max := uint64(31)
				if sz == 8 {
					max = 63
				}
				for cnt := uint64(1); cnt <= max; cnt++ {
					for vi, a := range vals {
						if (vi+int(cnt)+ri)%3 != 0 && cnt != 1 && cnt != max && cnt != uint64(8*sz) && cnt != uint64(8*sz)-1 && cnt != uint64(8*sz)+1 {
							continue
						}
						set := func(c *cpu.CPU) {
							j2e3Setup(int64(vi), a, cnt, false)(c)
							c.Flags = 0x202 | uint64(vi)&cpu.FlagCF
							cpu.SetShiftRecord(c, op, a, cnt, sz)
						}
						ref := cpu.TMachine(t, cpu.EngineBlock, code, set)
						if cpu.LazyKind(ref) != cpu.LazyShift {
							t.Fatalf("op %d sz %d count %d: no shift record", op, sz, cnt)
						}
						cf := cpu.Carry(ref)
						res, d := cpu.CompareDirect(t, x, code, set, 100, warmData, false)
						if d != "" || res.First.Op < 2 { // past the reader (pushf is not translated)
							t.Fatalf("%s op %d sz %d a %#x count %d: %+v %s", rd, op, sz, a, cnt, res.First, d)
						}
						if ri < 4 { // inc/dec keep CF: the record they leave carries it
							c, _, _ := exec(t, x, hexBytes("48 89 c3 "+rd), set, 100)
							if got := cpu.MaterialisedFlags(c) & cpu.FlagCF; got != cf {
								t.Fatalf("%s op %d sz %d a %#x count %d: CF %#x, want %#x", rd, op, sz, a, cnt, got, cf)
							}
						}
						n++
					}
				}
			}
		}
	}
	t.Logf("%d shift-record cases", n)
}

// genJ2e5Instr returns one random instruction of the J2e5 register forms.
// It is not part of genInstr / genMemInstr: the existing fuzzers keep their
// random streams (TestJITJ2e5Fuzz mixes both generators with it).
func genJ2e5Instr(r *rand.Rand, rex func(bool) []byte, w bool, modrm func(byte) byte) []byte {
	p66 := func() []byte {
		if r.Intn(3) == 0 {
			return []byte{0x66}
		}
		return nil
	}
	switch r.Intn(8) {
	case 0: // mov r8, imm8
		return cpu.Cat(rex(false), []byte{0xB0 + byte(r.Intn(8)), byte(r.Intn(256))})
	case 1: // mov r16, imm16
		return cpu.Cat([]byte{0x66}, rex(false), []byte{0xB8 + byte(r.Intn(8)), byte(r.Intn(256)), byte(r.Intn(256))})
	case 2: // inc/dec r8
		return cpu.Cat(rex(false), []byte{0xFE, modrm(byte(r.Intn(2)))})
	case 3: // inc/dec r16/32/64
		return cpu.Cat(p66(), rex(w), []byte{0xFF, modrm(byte(r.Intn(2)))})
	case 4: // mul/imul r8
		return cpu.Cat(rex(false), []byte{0xF6, modrm(4 + byte(r.Intn(2)))})
	case 5: // mul/imul r16/32/64
		return cpu.Cat(p66(), rex(w), []byte{0xF7, modrm(4 + byte(r.Intn(2)))})
	case 6: // div/idiv, mostly with a dividend that fits: xor edx, edx / cdq / cqo first
		pre := [][]byte{{0x31, 0xD2}, {0x99}, {0x48, 0x99}, nil}[r.Intn(4)]
		if r.Intn(4) == 0 {
			return cpu.Cat(pre, rex(false), []byte{0xF6, modrm(6 + byte(r.Intn(2)))})
		}
		return cpu.Cat(pre, p66(), rex(w), []byte{0xF7, modrm(6 + byte(r.Intn(2)))})
	}
	// setb/setae r8, cmovb/cmovae r, r
	if r.Intn(2) == 0 {
		return cpu.Cat(rex(false), []byte{0x0F, 0x92 + byte(r.Intn(2)), modrm(0)})
	}
	return cpu.Cat(rex(w), []byte{0x0F, 0x42 + byte(r.Intn(2)), modrm(byte(r.Intn(8)))})
}

// Random blocks of the J2e5 forms only (dense: every op is one of them or a
// flag producer / reader next to it), directly and under checkjit.
func TestJITJ2e5Fuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 12000
	if testing.Short() || cpu.RaceOn {
		n = 3000
	}
	r := rand.New(rand.NewSource(2505))
	fails := 0
	for i := range n {
		var code []byte
		for range 1 + r.Intn(10) {
			switch r.Intn(6) {
			case 0, 1:
				code = append(code, genInstr(r)...)
				continue
			case 2: // memory forms off the pointers of fuzzMemSetup
				code = append(code, genMemInstr(r)...)
				continue
			case 3: // cmov r16/32/64, [rbx+disp8] / [rsi+rcx*4]
				rx := byte(0x40 | r.Intn(2)<<3 | r.Intn(2)<<2)
				cmov := []byte{rx, 0x0F, 0x40 + byte(r.Intn(16))}
				if r.Intn(4) == 0 {
					cmov = []byte{0x66, rx &^ 8, 0x0F, 0x40 + byte(r.Intn(16))}
				}
				if r.Intn(3) == 0 {
					code = append(code, cpu.Cat(cmov, []byte{byte(r.Intn(8))<<3 | 4, 0x8E})...)
				} else {
					code = append(code, cpu.Cat(cmov, []byte{0x40 | byte(r.Intn(8))<<3 | 3, byte(r.Intn(256))})...)
				}
				continue
			}
			rex := func(w bool) []byte {
				v := byte(0x40 | r.Intn(16))
				if w {
					v |= 8
				} else if r.Intn(2) == 0 {
					v &^= 8
				} else {
					return nil
				}
				return []byte{v}
			}
			modrm := func(sub byte) byte { return 0xC0 | sub<<3 | byte(r.Intn(8)) }
			code = append(code, genJ2e5Instr(r, rex, r.Intn(2) == 0, modrm)...)
		}
		code = cpu.Cat(code, cpu.Stop())
		s := r.Int63()
		setup := func(pending bool) func(c *cpu.CPU) {
			return func(c *cpu.CPU) {
				fuzzMemSetup(s, pending)(c)
				if s%3 == 0 { // small operands: divisions that do not overflow
					for _, j := range []int{0, 2, 8, 9, 10, 11, 12, 13, 14, 15} {
						c.R[j] &= 0xff >> uint(s%5)
						c.R[j] |= uint64(j&1) << uint(s%7)
					}
				}
			}
		}
		var d string
		switch i % 3 {
		case 0:
			var warm func(*cpu.CPU)
			if i%2 == 0 {
				warm = warmData
			}
			_, d = cpu.CompareDirect(t, x, code, setup(true), 1+r.Intn(40), warm, false)
		case 1:
			d = cpu.CompareCheckJIT(t, x, code, setup(false), 1+r.Intn(40))
		default:
			d = cpu.CompareEngineJIT(t, x, code, setup(false), cpu.RandBudgets(r))
		}
		if d != "" {
			t.Errorf("case %d code % x: %s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	t.Logf("j2e5 fuzz: %+v", st)
	if st.Native*2 < uint64(n) {
		t.Fatalf("only %d native block executions in %d cases", st.Native, n)
	}
}
