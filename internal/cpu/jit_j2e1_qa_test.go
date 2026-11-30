package cpu_test

import (
	"fmt"
	"testing"

	"winemu/internal/cpu"
)

// QA of J2e1 (independent of the implementer's tests).

// qaBounds are operand values around the overflow boundaries of a size.
func qaBounds(sz uint8) []uint64 {
	v := []uint64{0, 1, 2, 3, 7, ^uint64(0), ^uint64(0) - 1, 0x12345678_9abcdef0, 0xdeadbeef_cafe_f00d}
	for _, s := range []uint{7, 8, 15, 16, 31, 32, 63} {
		if s > uint(8*sz) {
			break
		}
		b := uint64(1) << s
		v = append(v, b-1, b, b+1, -b, -b-1, -b+1)
	}
	switch sz { // square roots of the signed limits
	case 2:
		v = append(v, 181, 182, 0xff4b, 0xff4a, 0xabcd_0000_0000_00b5)
	case 4:
		v = append(v, 46340, 46341, 0xffff4afc, 0xffff4afb, 0xffffffff_0000b504)
	default:
		v = append(v, 3037000499, 3037000500, ^uint64(3037000499)+1, ^uint64(3037000500)+1, 0x1_0000_0000, 0xffffffff_00000000)
	}
	return v
}

// IMUL r, r/m and r, r/m, imm of every size against the reference: the
// destination (16-bit: the upper 48 bits kept), every bit of RFLAGS (the
// arithmetic ones replaced, the others kept) for initial Flags with all
// arithmetic bits set, clear and DF set, with a record of every kind
// pending at entry (discarded: kind none after the op, without a reader).
func TestJITQAImulFlags(t *testing.T) {
	x := newExec(t, 64<<20)
	const arith = cpu.FlagCF | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF
	flags := []uint64{0x2, 0x2 | arith, 0x402, 0x602 | arith, 0x202 | cpu.FlagCF | cpu.FlagZF}
	n := 0
	for _, tc := range []struct {
		code string
		sz   uint8
	}{
		{"48 0f af c1", 8}, {"0f af c1", 4}, {"66 0f af c1", 2}, // imul rax/eax/ax, rcx/ecx/cx
		{"48 0f af c0", 8}, {"0f af c0", 4}, {"66 0f af c0", 2}, // squares
		{"4d 0f af c8", 8}, {"45 0f af c8", 4}, {"66 45 0f af c8", 2}, // imul r9, r8
		{"48 6b c1 7f", 8}, {"48 6b c1 80", 8}, {"6b c1 7f", 4}, {"6b c1 80", 4}, {"66 6b c1 7f", 2}, {"66 6b c1 80", 2},
		{"48 69 c1 00 00 00 80", 8}, {"48 69 c1 ff ff ff 7f", 8}, {"48 69 c1 01 00 01 00", 8},
		{"69 c1 00 00 00 80", 4}, {"69 c1 ff ff ff 7f", 4}, {"69 c1 ff ff ff ff", 4}, {"69 c1 01 00 01 00", 4},
		{"66 69 c1 00 80", 2}, {"66 69 c1 ff 7f", 2}, {"66 69 c1 ff ff", 2}, {"66 69 c1 b5 00", 2},
		{"48 6b c0 03", 8}, {"6b c9 fd", 4}, {"66 6b d1 02", 2}, // dst = src; imul ecx, ecx, -3; imul dx, cx, 2
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		vals := qaBounds(tc.sz)
		for i, a := range vals {
			for j, b := range vals {
				s := i*len(vals) + j
				if (cpu.RaceOn || testing.Short()) && s%7 != 0 {
					continue
				}
				set := func(c *cpu.CPU) {
					for r := range c.R {
						if r != cpu.RSP {
							c.R[r] = 0xa5a5_5a5a_c3c3_3c3c ^ uint64(r)<<60
						}
					}
					c.R[cpu.RAX], c.R[cpu.RCX], c.R[8], c.R[9] = a, b, b, a
					c.Flags = flags[s%len(flags)]
					cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[(s/7)%4], a+b, b^0x155)
				}
				c, e, _ := exec(t, x, code, set, 100)
				if e.Retired != 1 || cpu.LazyKind(c) != cpu.LazyNone {
					t.Fatalf("%s a %#x b %#x: exit %+v, record kind %d after imul", tc.code, a, b, e, cpu.LazyKind(c))
				}
				ref := cpu.TMachine(t, cpu.EngineInterp, code, func(c *cpu.CPU) { set(c); cpu.SetPending(c, cpu.LazyNone, 8, 0, 0) })
				ref.Run(1)
				if c.R != ref.R || c.Flags != ref.Flags {
					t.Fatalf("%s a %#x b %#x flags %#x: jit R %x flags %#x, ref R %x flags %#x",
						tc.code, a, b, flags[s%len(flags)], c.R, c.Flags, ref.R, ref.Flags)
				}
				n++
			}
		}
	}
	t.Logf("%d imul cases", n)
}

// The flagsNone state: an op before IMUL left a record (discarded, not
// left pending for a later reader on the handlers), readers after IMUL,
// INC/DEC after IMUL (CF from Flags), writers after IMUL and their readers.
func TestJITQAAfterImul(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 0
	for _, tc := range []struct {
		code   string
		native int // instructions the first native call must retire at least
	}{
		{"48 39 c8 48 0f af c1 0f 92 c2 0f 94 c6 9c 5b", 2},       // cmp; imul; setb dl; setz dh; pushf; pop
		{"48 85 c0 0f af c1 0f 90 c2 9c 5b", 2},                   // test; imul eax, ecx; seto dl
		{"48 ff c0 66 0f af c1 0f 92 c2 9c 5b", 2},                // inc; imul ax, cx; setb
		{"48 c1 e0 03 48 0f af c1 0f 98 c2 9c 5b", 2},             // shl; imul; sets
		{"48 0f af c1 48 ff c2 0f 92 c3 9c 5f", 2},                // imul; inc rdx; setb bl; pushf
		{"0f af c1 ff c9 0f 92 c3 0f 94 c7 9c 5f", 2},             // imul eax, ecx; dec ecx; setb; setz
		{"66 0f af c1 ff c0 48 ff c8 9c 5f", 3},                   // imul ax, cx; inc eax; dec rax; pushf
		{"48 85 c0 48 0f af c1 48 ff c8 9c 5f", 3},                // test (CF 0); imul; dec: CF is imul's
		{"48 0f af c1 48 01 d0 0f 94 c3 0f 92 c7 9c 5f", 3},       // imul; add; setz; setb (native readers again)
		{"0f af c1 84 e0 0f 9c c3 0f 9a c7 9c 5f", 4},             // imul; test al, ah; setl; setp
		{"48 0f af c1 48 39 d0 72 02 90 90", 3},                   // imul; cmp rax, rdx + jb (fused)
		{"48 6b c1 07 85 c0 0f 4e d1 9c 5f", 3},                   // imul; test eax, eax; cmovle edx, ecx
		{"48 0f af c1 48 0f af c1 48 ff c0 0f 92 c3 9c 5f", 3},    // imul twice; inc
		{"48 39 c8 48 0f af c1 48 0f 42 d1 9c 5b", 2},             // cmp; imul; cmovb (reader of imul's CF)
		{"48 0f af c1 f7 d8 0f 92 c3 9c 5f", 3},                   // imul; neg eax; setb
		{"48 0f af c1 48 f7 d0 66 99 48 98 48 ff c0 9c 5f", 5},    // imul; not; cwd; cdqe; inc
		{"48 0f af c1 48 01 43 08 0f 92 c1 9c 5f", 1},             // imul; add [rbx+8], rax; setb
		{"48 0f af c1 48 8b 43 08 48 ff c0 0f 92 c1 9c 5f", 1},    // imul; mov rax, [rbx+8]; inc; setb
		{"48 0f af c1 48 39 43 08 0f 96 c1 0f 9f c5 9c 5f", 1},    // imul; cmp [rbx+8], rax; setbe; setg
		{"48 0f af c1 85 43 08 0f 98 c1 9c 5f", 1},                // imul; test [rbx+8], eax; sets
		{"48 0f af c1 f7 43 08 00 00 00 80 0f 95 c1 9c 5f", 1},    // imul; test dword [rbx+8], 0x80000000; setnz
		{"48 83 6b 08 01 48 0f af c1 48 ff c2 0f 92 c1 9c 5f", 0}, // sub qword [rbx+8], 1; imul; inc; setb
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for i, a := range imulVals {
			for j, b := range imulVals {
				s := int64(i*len(imulVals) + j)
				if (cpu.RaceOn || testing.Short()) && s%5 != 0 {
					continue
				}
				plain := memSetup(s, func(c *cpu.CPU) {
					c.R[0], c.R[1], c.R[2] = a, b, a^b>>1
					c.Flags = 0x202 | uint64(s%4)*0x441 // CF, ZF, DF in turn
				})
				set := func(c *cpu.CPU) {
					plain(c)
					cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[s%4], a^b, b)
				}
				if tc.native > 0 && uint8(s%7) != cpu.LazyShift {
					if _, e, _ := exec(t, x, code, set, 100); e.Retired < tc.native {
						t.Fatalf("%s a %#x b %#x: exit %+v, want at least %d native instructions", tc.code, a, b, e, tc.native)
					}
				}
				for _, warm := range []func(c *cpu.CPU){nil, warmData} {
					if _, d := cpu.CompareDirect(t, x, code, set, 100, warm, false); d != "" {
						t.Fatalf("%s a %#x b %#x: %s", tc.code, a, b, d)
					}
				}
				if s%3 == 0 {
					if d := cpu.CompareCheckJIT(t, x, code, plain, 100); d != "" {
						t.Fatalf("%s a %#x b %#x: checkjit:%s", tc.code, a, b, d)
					}
				}
				n++
			}
		}
	}
	t.Logf("%d cases", n)
}

// Narrow register forms: every source byte register of movzx/movsx (AL..BL,
// AH..BH, SPL..DIL, R8B..) into 16/32/64-bit destinations, 16-bit sources,
// movsxd of the three operand sizes, the cbw/cwd families, NOT and TEST on
// byte registers: upper destination bits kept or cleared as the handlers do.
func TestJITQANarrowForms(t *testing.T) {
	x := newExec(t, 64<<20)
	var codes []string
	for _, op := range []string{"b6", "be"} { // movzx / movsx r, r/m8
		for rm := range 8 {
			m := fmt.Sprintf("%02x", 0xc0|2<<3|rm) // destination (e/r)dx
			codes = append(codes, "0f "+op+" "+m, "66 0f "+op+" "+m, "40 0f "+op+" "+m, "48 0f "+op+" "+m,
				"66 40 0f "+op+" "+m, "41 0f "+op+" "+m, "66 45 0f "+op+" "+m, "4d 0f "+op+" "+m)
		}
		codes = append(codes, "0f "+op+" e4", "0f "+op+" c0", "66 0f "+op+" ff", "48 0f "+op+" f6") // dst = src register
	}
	for _, op := range []string{"b7", "bf"} { // movzx / movsx r, r/m16
		codes = append(codes, "0f "+op+" d1", "66 0f "+op+" d1", "48 0f "+op+" d1", "4d 0f "+op+" c8", "0f "+op+" c0",
			"66 0f "+op+" c0", "48 0f "+op+" e4", "66 41 0f "+op+" d7")
	}
	codes = append(codes,
		"48 63 d1", "63 d1", "66 63 d1", "4d 63 c8", "48 63 c0", "63 c0", "66 63 c0", "66 45 63 c1", // movsxd
		"98", "66 98", "48 98", "99", "66 99", "48 99", // cwde cbw cdqe cdq cwd cqo
		"f6 d0", "f6 d4", "f6 d5", "f6 d6", "f6 d7", "40 f6 d4", "40 f6 d7", "41 f6 d0", "66 f7 d0", "66 41 f7 d1", "f7 d0", "49 f7 d1", // not
		"f7 d8", "48 f7 d9", "41 f7 d8", "49 f7 da", // neg
		"84 ff", "84 f1", "84 ce", "40 84 f1", "40 84 e5", "44 84 c4", "41 84 e0", "84 ed", "84 d2", // test r8, r8
	)
	n := 0
	for _, hx := range codes {
		// then conditions on the flags left (setcc r12b..r15b; pushf; pop r11)
		code := cpu.Cat(hexBytes(hx+" 41 0f 98 c4 41 0f 9a c5 41 0f 9e c6 41 0f 97 c7 9c 41 5b"), cpu.Stop())
		ran := false
		for i, a := range imulVals {
			for j, b := range imulVals {
				s := int64(i*len(imulVals) + j)
				if s%3 != 0 || (cpu.RaceOn || testing.Short()) && s%5 != 0 {
					continue
				}
				set := func(c *cpu.CPU) {
					qaSetup(s, false)(c)
					c.R[0], c.R[1] = a, b
					for r := 2; r < 16; r++ { // every byte of the other registers distinct, sign bits varied
						if r != cpu.RSP {
							c.R[r] = 0x8171_6151_c1b1_2191*uint64(r) ^ a<<8 ^ b
						}
					}
					c.R[cpu.RSP] = c.R[cpu.RSP]&^0xffff | 0x8000 | b&0x80 | a&0x7f00>>4<<4
					cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[s%4], a^b, b)
				}
				c, e, _ := exec(t, x, code, set, 100)
				ran = ran || e.Retired >= 1
				_ = c
				if _, d := cpu.CompareDirect(t, x, code, set, 100, nil, false); d != "" {
					t.Fatalf("%s a %#x b %#x: %s", hx, a, b, d)
				}
				n++
			}
		}
		if !ran {
			t.Errorf("%s: never ran natively", hx)
		}
	}
	t.Logf("%d cases", n)
}

// Narrow stores and loads: mov m8 from every byte register (AH..BH,
// SPL..DIL), mov m16, movzx/movsx/movsxd from memory, and RMW/TEST forms
// with every sub-op, on warm tables: registers, flags and the whole data
// chunk (the bytes next to the access) equal to the reference.
func TestJITQANarrowMem(t *testing.T) {
	x := newExec(t, 64<<20)
	var codes []string
	for r := range 8 {
		m := fmt.Sprintf("%02x 09", 0x43|r<<3) // [rbx+9]
		codes = append(codes, "88 "+m, "40 88 "+m, "44 88 "+m, "66 89 "+m, "66 44 89 "+m)
	}
	for _, sub := range []int{0, 1, 4, 5, 6, 7} { // add or and sub xor cmp
		o := fmt.Sprintf("%02x", sub<<3|1)
		mi := fmt.Sprintf("%02x", 0x43|sub<<3)
		codes = append(codes, "48 "+o+" 43 09", o+" 43 09", "4c "+o+" 7c cb 05", "44 "+o+" 3c 8b", // m, r (B forms and SIB)
			"48 83 "+mi+" 09 80", "83 "+mi+" 09 80", "48 81 "+mi+" 09 00 00 00 80", "81 "+mi+" 09 ff ff ff 7f",
			"48 83 "+mi+" 09 7f", "81 "+mi+" 09 00 00 00 80")
	}
	codes = append(codes, "48 85 43 09", "85 43 09", "48 f7 43 09 00 00 00 80", "f7 43 09 00 00 00 80", "48 f7 43 09 ff ff ff 7f",
		"0f b6 53 09", "0f be 53 09", "66 0f b6 53 09", "66 0f be 53 09", "48 0f b6 53 09", "48 0f be 53 09",
		"0f b7 53 09", "0f bf 53 09", "66 0f b7 53 09", "66 0f bf 53 09", "48 0f b7 53 09", "48 0f bf 53 09",
		"48 63 53 09", "63 53 09", "66 63 53 09")
	n := 0
	for _, hx := range codes {
		code := cpu.Cat(hexBytes(hx+" 0f 92 c2 0f 9c c6 9c 41 5b"), cpu.Stop())
		st0 := x.Stats().NativeInstrs
		for s := range int64(40) {
			if (cpu.RaceOn || testing.Short()) && s%4 != 0 {
				continue
			}
			set := memSetup(s, func(c *cpu.CPU) {
				for r := range c.R {
					if r != cpu.RSP && r != cpu.RBX {
						c.R[r] = 0x8171_6151_c1b1_2191*uint64(r+1) ^ uint64(s)<<7 ^ uint64(s)<<39
					}
				}
				c.R[cpu.RCX] = uint64(s % 5)
				if s%3 == 0 { // boundary values in memory: the qword at [rbx+9]
					v := imulVals[int(s)%len(imulVals)]
					c.Mem.W64(c.R[cpu.RBX]+9, v)
					c.R[cpu.RAX], c.R[15] = v, v
				}
				cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[s%4], uint64(s)*0x9e3779b97f4a7c15, uint64(s))
			})
			if _, d := cpu.CompareDirect(t, x, code, set, 100, warmData, false); d != "" {
				t.Fatalf("%s setup %d: %s", hx, s, d)
			}
			n++
		}
		if x.Stats().NativeInstrs == st0 {
			t.Errorf("%s: never ran natively", hx)
		}
	}
	t.Logf("%d cases", n)
}

// A read-modify-write into the code being executed under EngineJIT: the
// store lookup misses (watched code is never in the store table), the op
// runs on the Go route and the patched instruction runs with its new
// immediate in the next iteration.
func TestJITQAEngineRMWSelfModifying(t *testing.T) {
	x := newExec(t, 64<<20)
	// start: mov eax, imm32 ; add ecx, eax ; add dword [rbx], 3 (rbx = start+1) ; inc edx ; jmp start
	code := cpu.Cat([]byte{0xB8, 1, 0, 0, 0, 0x01, 0xC1, 0x83, 0x03, 0x03, 0xFF, 0xC2, 0xEB, 0xF2}, cpu.Stop())
	setup := func(c *cpu.CPU) { c.R[3] = cpu.TCode + 1; c.R[1], c.R[2] = 0, 5 }
	allBudgets(t, x, "rmw smc", code, setup, 40)
	engineCase(t, x, "rmw smc long", code, setup, []int{1000, 7, 1000})
	// xor [rbx], rax over the imm32 and the next instruction's bytes kept (rax = 2)
	code = cpu.Cat([]byte{0xB8, 2, 0, 0, 0, 0x01, 0xC1, 0x31, 0x03, 0xFF, 0xC2, 0xEB, 0xF3}, cpu.Stop())
	allBudgets(t, x, "rmw smc xor", code, setup, 40)
}
