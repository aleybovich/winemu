package cpu_test

// QA of the native conditions (plan-jit.md J2d1): every flag producer the
// translator knows × the 16 condition codes × jcc (fused and not), setcc
// and cmov, over a dense operand set (all pairs of the boundary values and
// random pairs), each block run natively and compared with the reference
// interpreter after the same number of instructions.

import (
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
)

type condProducer struct {
	code string
	two  bool // the second operand is RCX (or [rbx+8]): all operand pairs
	all  bool // SUB or LOGIC record: every condition is native
	none bool // no expectation on what is native (zero-count shifts)
}

func condProducers() []condProducer {
	p := []condProducer{
		{code: "48 29 c8", two: true, all: true}, {code: "29 c8", two: true, all: true}, // sub
		{code: "48 39 c8", two: true, all: true}, {code: "39 c8", two: true, all: true}, // cmp
		{code: "48 21 c8", two: true, all: true}, {code: "21 c8", two: true, all: true}, // and
		{code: "09 c8", two: true, all: true}, {code: "48 31 c8", two: true, all: true}, // or, xor
		{code: "48 85 c8", two: true, all: true}, {code: "85 c8", two: true, all: true}, // test
		{code: "48 01 c8", two: true}, {code: "01 c8", two: true}, // add
		{code: "3b 43 08", two: true, all: true}, {code: "48 3b 43 08", two: true, all: true}, // cmp r, [rbx+8]
		{code: "48 2b 43 08", two: true, all: true}, {code: "23 43 08", two: true, all: true}, // sub, and r, [rbx+8]
		{code: "03 43 08", two: true}, // add eax, [rbx+8]
		// a fused cmp/test+jcc (far target) followed, when not taken, by the reader
		{code: "48 39 c8 74 7f", two: true, all: true}, {code: "39 c8 7c 7f", two: true, all: true},
		{code: "85 c8 78 7f", two: true, all: true}, {code: "48 85 c8 75 7f", two: true, all: true},
		{code: "48 83 f8 80", all: true}, {code: "83 f8 ff", all: true}, {code: "48 83 e8 01", all: true},
		{code: "83 c0 01"}, {code: "48 83 c0 ff"}, {code: "48 83 e0 80", all: true}, {code: "83 f0 ff", all: true},
		{code: "48 ff c0"}, {code: "ff c0"}, {code: "48 ff c8"}, {code: "ff c8"}, // inc, dec
		{code: "48 c1 e0 01"}, {code: "48 c1 e0 04"}, {code: "48 c1 e0 3f"}, {code: "c1 e0 01"}, {code: "c1 e0 1f"}, // shl
		{code: "48 c1 e8 01"}, {code: "48 c1 e8 3f"}, {code: "c1 e8 01"}, {code: "c1 e8 1f"}, {code: "c1 e8 18"}, // shr
		{code: "48 c1 f8 01"}, {code: "48 c1 f8 3f"}, {code: "c1 f8 01"}, {code: "c1 f8 1f"}, {code: "48 d1 e0"}, // sar, shl 1
		// zero counts leave the record of the sub alone
		{code: "48 29 c8 48 c1 e0 00", two: true, none: true}, {code: "48 29 c8 48 c1 e0 40", two: true, none: true},
		{code: "29 c8 c1 e8 20", two: true, none: true},
		// J2e1: test r8, r8 (a LOGIC record of size 1), neg (SUB with a = 0),
		// read-modify-write ALU on [rbx+8] (= the second operand), test with
		// memory, and imul (eager flags: J2e4 reads them from Flags)
		{code: "84 c8", two: true, all: true}, {code: "84 e5", two: true, all: true}, {code: "84 c4", two: true, all: true},
		{code: "84 c0", all: true}, {code: "40 84 ff", all: true}, // test al, al; test dil, dil
		{code: "48 f7 d8", all: true}, {code: "f7 d8", all: true}, // neg rax, neg eax
		{code: "48 01 43 08", two: true}, {code: "01 43 08", two: true}, // add [rbx+8], r
		{code: "48 29 43 08", two: true, all: true}, {code: "29 43 08", two: true, all: true}, // sub
		{code: "48 39 43 08", two: true, all: true}, {code: "39 43 08", two: true, all: true}, // cmp
		{code: "21 43 08", two: true, all: true}, {code: "48 31 43 08", two: true, all: true}, // and, xor
		{code: "48 83 6b 08 01", two: true, all: true}, {code: "83 7b 08 ff", two: true, all: true}, // sub/cmp m, imm
		{code: "48 83 43 08 01", two: true}, {code: "81 4b 08 00 00 00 80", two: true, all: true}, // add/or m, imm
		{code: "48 85 43 08", two: true, all: true}, {code: "85 43 08", two: true, all: true}, // test m, r
		{code: "48 f7 43 08 00 00 00 80", two: true, all: true}, {code: "f7 43 08 ff 00 00 00", two: true, all: true},
		{code: "48 0f af c1", two: true, all: true}, {code: "0f af c1", two: true, all: true}, // J2e4: readers on Flags
		{code: "66 0f af c1", two: true, all: true}, {code: "48 6b c0 03", all: true}, {code: "69 c0 00 00 01 00", all: true},
		// J2e3: 8/16-bit shifts by an immediate (SHIFT records of size 1, 2),
		// zero counts after a sub, shifts by CL (two: CL = the second operand;
		// the state after them is unknown, so readers end the prefix), inc/dec
		// of memory (INC/DEC records of every size) and test m8/m16
		{code: "66 c1 e8 05"}, {code: "66 c1 e0 01"}, {code: "66 c1 e0 0f"}, {code: "66 c1 e0 11"}, {code: "66 c1 f8 0f"},
		{code: "66 d1 f8"}, {code: "66 c1 e8 1f"}, {code: "c0 e0 03"}, {code: "c0 e0 07"}, {code: "c0 ec 07"},
		{code: "c0 f8 01"}, {code: "c0 fc 09"}, {code: "d0 e8"}, {code: "40 c0 e7 02"}, {code: "c0 e8 1f"},
		{code: "48 29 c8 c0 e0 00", two: true, none: true}, {code: "48 29 c8 66 c1 e8 20", two: true, none: true},
		{code: "48 29 c8 c0 e4 40", two: true, none: true},
		{code: "d3 e0", two: true, none: true}, {code: "48 d3 e8", two: true, none: true}, {code: "66 d3 f8", two: true, none: true},
		{code: "d2 e0", two: true, none: true}, {code: "d2 ec", two: true, none: true}, {code: "48 29 c8 d3 f8", two: true, none: true},
		{code: "ff 43 08", two: true}, {code: "48 ff 4b 08", two: true}, {code: "fe 43 08", two: true}, {code: "66 ff 4b 08", two: true},
		{code: "fe 4b 08", two: true}, {code: "66 ff 43 08", two: true},
		{code: "84 43 08", two: true, all: true}, {code: "84 63 08", two: true, all: true}, {code: "66 85 43 08", two: true, all: true},
		{code: "f6 43 08 80", two: true, all: true}, {code: "f6 43 08 ff", two: true, all: true}, {code: "66 f7 43 08 00 80", two: true, all: true},
		// J2e4: 8/16-bit ALU of registers (ADD/SUB/LOGIC records of size 1, 2;
		// AH..BH, SPL..DIL, R8B..; destination = source), and immediates
		{code: "00 c8", two: true}, {code: "28 c8", two: true, all: true}, {code: "38 c8", two: true, all: true},
		{code: "38 e5", two: true, all: true}, {code: "38 cc", two: true, all: true}, {code: "40 38 cf", two: true, all: true},
		{code: "44 38 c8", two: true, all: true}, {code: "28 e0", two: true, all: true}, {code: "00 e4", two: true},
		{code: "20 c8", two: true, all: true}, {code: "08 e8", two: true, all: true}, {code: "30 c8", two: true, all: true},
		{code: "38 c0", all: true}, {code: "28 c0", all: true}, {code: "00 c0"},
		{code: "66 01 c8", two: true}, {code: "66 29 c8", two: true, all: true}, {code: "66 39 c8", two: true, all: true},
		{code: "66 21 c8", two: true, all: true}, {code: "66 09 c8", two: true, all: true}, {code: "66 31 c8", two: true, all: true},
		{code: "66 39 c0", all: true}, {code: "66 85 c8", two: true, all: true}, {code: "66 85 c0", all: true},
		{code: "3c 80", all: true}, {code: "80 f8 7f", all: true}, {code: "80 fc 80", all: true}, {code: "80 fc ff", all: true},
		{code: "2c 01", all: true}, {code: "04 01"}, {code: "80 c4 80"}, {code: "80 e0 0f", all: true}, {code: "34 ff", all: true},
		{code: "66 83 f8 ff", all: true}, {code: "66 3d 00 80", all: true}, {code: "66 81 e8 ff 7f", all: true},
		{code: "66 83 c0 01"}, {code: "66 05 00 80"}, {code: "66 83 e0 80", all: true},
		{code: "a8 80", all: true}, {code: "f6 c4 01", all: true}, {code: "66 a9 00 80", all: true}, {code: "66 f7 c0 ff 00", all: true},
		{code: "f6 d8", all: true}, {code: "f6 dc", all: true}, {code: "66 f7 d8", all: true}, // neg al, ah, ax
		// read-modify-write ALU on m8 / m16
		{code: "38 43 08", two: true, all: true}, {code: "38 63 08", two: true, all: true}, {code: "66 39 43 08", two: true, all: true},
		{code: "28 43 08", two: true, all: true}, {code: "66 29 43 08", two: true, all: true}, {code: "00 43 08", two: true},
		{code: "66 01 43 08", two: true}, {code: "20 63 08", two: true, all: true}, {code: "66 31 43 08", two: true, all: true},
		{code: "80 7b 08 80", two: true, all: true}, {code: "80 7b 08 7f", two: true, all: true}, {code: "66 83 7b 08 ff", two: true, all: true},
		{code: "66 81 7b 08 00 80", two: true, all: true}, {code: "80 6b 08 01", two: true, all: true}, {code: "80 43 08 ff", two: true},
		{code: "66 83 43 08 01", two: true}, {code: "80 73 08 ff", two: true, all: true},
		// ADC / SBB of 32/64-bit registers: eager flags (readers on Flags);
		// CF before from Flags at entry, from a SUB/ADD/LOGIC/INC record of
		// the block, and after a shift (by an immediate: not native; by CL:
		// run time, a bail-out on a shift record)
		{code: "19 c8", two: true, all: true}, {code: "48 19 c8", two: true, all: true}, {code: "11 c8", two: true, all: true},
		{code: "48 11 c8", two: true, all: true}, {code: "19 c0", all: true}, {code: "48 19 c0", all: true}, {code: "11 c0", all: true},
		{code: "48 83 d0 00", all: true}, {code: "83 d8 01", all: true}, {code: "48 81 d8 00 00 00 80", all: true}, {code: "81 d0 ff ff ff 7f", all: true},
		{code: "39 c8 19 c0", two: true, all: true}, {code: "48 39 c8 48 19 c8", two: true, all: true}, {code: "83 f8 05 19 c0", all: true},
		{code: "48 01 c8 48 11 c8", two: true, all: true}, {code: "85 c0 19 c8", two: true, all: true}, {code: "ff c0 11 c8", two: true, all: true},
		{code: "48 0f af c1 48 19 c0", two: true, all: true}, {code: "38 c8 19 c0", two: true, all: true}, {code: "48 19 c8 48 11 c0", two: true, all: true},
		{code: "48 c1 e0 01 19 c8", two: true, none: true}, {code: "d3 e0 19 c8", two: true, none: true},
	}
	for _, imm := range []uint32{0, 1, 0xffffffff, 0x7fffffff, 0x80000000, 0x80} {
		p = append(p, condProducer{code: "48 81 f8 " + le32(imm), all: true}, condProducer{code: "81 f8 " + le32(imm), all: true},
			condProducer{code: "48 f7 c0 " + le32(imm), all: true}, condProducer{code: "f7 c0 " + le32(imm), all: true})
	}
	return p
}

var condVals = []uint64{0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7f80, 0x7fffffff, 0x80000000, 0xffffffff,
	0x7fffffff_ffffffff, 0x80000000_00000000, 0xffffffff_ffffffff,
	0x1_0000_0000, 0xffffffff_00000000, 0x80000000_7fffffff, 0x7fffffff_80000000}

func condPairs(n int) (two, one [][2]uint64) {
	for _, a := range condVals {
		for _, b := range condVals {
			two = append(two, [2]uint64{a, b})
		}
		one = append(one, [2]uint64{a, ^a})
	}
	r := rand.New(rand.NewSource(77))
	for i := range n {
		a, b := r.Uint64(), r.Uint64()
		switch i % 6 {
		case 1: // equal low halves, different garbage above
			b = a&0xffffffff | b&^0xffffffff
		case 2:
			b = a + uint64(r.Intn(3)) - 1
		case 3:
			a, b = a&0xffffffff, b&0xffffffff
		case 4: // equal low bytes
			b = b&^0xff | a&0xff
		}
		two = append(two, [2]uint64{a, b})
		if i%5 == 0 {
			one = append(one, [2]uint64{a, b})
		}
	}
	return two, one
}

func TestJITCondExhaustive(t *testing.T) {
	x := newExec(t, 64<<20)
	var last *cpu.CPU // the machine of the previous case (its arena is released)
	defer func() {
		if last != nil {
			cpu.ReleaseCode(last.Mem)
		}
	}()
	n := 300
	if testing.Short() {
		n = 30
	}
	two, one := condPairs(n)
	const arith = cpu.FlagCF | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF
	var blocks, runs, native, taken, sideNot int
	for _, p := range condProducers() {
		pairs := one
		if p.two {
			pairs = two
		}
		for cc := range 16 {
			readers := []string{
				fmt.Sprintf("%02x 03", 0x70+cc),                   // jcc (fused after cmp/test)
				fmt.Sprintf("48 89 de %02x 03", 0x70+cc),          // mov rsi, rbx; jcc: never fused
				fmt.Sprintf("0f %02x c2", 0x90+cc),                // setcc dl
				fmt.Sprintf("0f %02x c6", 0x90+cc),                // setcc dh
				fmt.Sprintf("0f %02x d1", 0x40+cc),                // cmovcc edx, ecx
				fmt.Sprintf("48 0f %02x d1", 0x40+cc),             // cmovcc rdx, rcx
				fmt.Sprintf("0f 85 00 01 00 00 %02x 03", 0x70+cc), // an unfused jnz first (reads the record), then jcc
			}
			for ri, rd := range readers {
				// every condition on every record (J2e6: the record is materialised when it has no native form)
				const isNative = true
				code := cpu.Cat(hexBytes(p.code+" "+rd+" 48 89 d3"), cpu.Stop())
				c := cpu.TMachine(t, cpu.EngineBlock, code, nil)
				if last != nil { // one live arena at a time
					cpu.ReleaseCode(last.Mem)
				}
				last = c
				ref := cpu.TMachine(t, cpu.EngineInterp, code, nil)
				b := cpu.DecodeBlock(c)
				warmData(c)
				rop := b.Len() - 3
				strict := !p.none && (ri != 6 || p.all) // reader 6 on other records: the jnz may leave first
				f0 := c.Flags &^ uint64(arith)
				blocks++
				for pi, pr := range pairs {
					regs := c.R
					regs[0], regs[1], regs[2], regs[3], regs[4] = pr[0], pr[1], 0xdeadbeef_cafe1234^uint64(pi), cpu.TData+0x100, cpu.TData+0x8000
					fl := f0
					if pi%2 == 1 {
						fl |= arith
					}
					for _, m := range []*cpu.CPU{c, ref} {
						cpu.MaterialisedFlags(m)
						m.R, m.RIP, m.Flags = regs, cpu.TCode, fl
						m.Mem.W64(cpu.TData+0x108, pr[1])
					}
					e := x.ExecBlock(c, b, 100)
					runs++
					id := fmt.Sprintf("%s | %s (reader %d) a %#x b %#x flags %#x: exit %+v", p.code, rd, ri, pr[0], pr[1], fl, e)
					switch e.Reason {
					case cpu.ExitDeclined, cpu.ExitBudget, cpu.ExitSlowPath:
						t.Fatalf("%s", id)
					case cpu.ExitUntranslated:
						if strict && (isNative || e.Op != rop) {
							t.Fatalf("%s: untranslated, native want %v reader op %d", id, isNative, rop)
						}
					default:
						if strict && !isNative {
							t.Fatalf("%s: a condition that is not native was translated", id)
						}
						native++
						if e.Reason == cpu.ExitLeft {
							taken++
						} else {
							sideNot++
						}
					}
					if d := cpu.LazyRecordDefect(c); d != "" { // every producer's record, exactly as cpu.Lazy* states it
						t.Fatalf("%s: pending record: %s", id, d)
					}
					if e.Retired > 0 {
						ref.Run(e.Retired)
					}
					var d string
					if c.RIP != ref.RIP {
						d += fmt.Sprintf(" RIP %#x/%#x", c.RIP, ref.RIP)
					}
					if g := cpu.MaterialisedFlags(c); g != ref.Flags {
						d += fmt.Sprintf(" RFLAGS %#x/%#x", g, ref.Flags)
					}
					for i := range c.R {
						if c.R[i] != ref.R[i] {
							d += fmt.Sprintf(" R%d %#x/%#x", i, c.R[i], ref.R[i])
						}
					}
					if d != "" {
						t.Fatalf("%s jit/reference:%s", id, d)
					}
				}
			}
		}
	}
	t.Logf("%d blocks, %d executions (%d with the reader native: %d left through a taken jcc), %d pairs / %d single operands",
		blocks, runs, native, taken, len(two), len(one))
	if native < runs/2 || taken == 0 || sideNot == 0 {
		t.Fatalf("too few native readers")
	}
}

// A memory-indirect call with only one of its two lookups warm stops before
// the op with nothing changed (either order of miss); a call after folded
// no-ops pushes its own Next; setcc writes one byte of every byte register.
func TestJITBranchQATransfers(t *testing.T) {
	x := newExec(t, 8<<20)
	set := func(c *cpu.CPU) {
		c.R[0], c.R[1], c.R[3], c.R[4] = 5, 7, cpu.TData+0x100, cpu.TData+0x8000
		c.Mem.W64(cpu.TData+0x100, cpu.TCode+0x40)
	}
	for _, tc := range []struct {
		name, code string
		warm       func(c *cpu.CPU)
		want       cpu.BlockExit
	}{
		{"call [rbx]: load hit, store miss", "48 89 c6 ff 13", func(c *cpu.CPU) { cpu.WarmLoad(c, cpu.TData) }, cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: 1, Retired: 1}},
		{"call [rip+0x100]: load miss, store hit", "48 89 c6 ff 15 00 01 00 00", func(c *cpu.CPU) { cpu.WarmStore(c, cpu.TData) }, cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: 1, Retired: 1}},
		{"call rax: store miss", "ff d0", func(c *cpu.CPU) { cpu.WarmLoad(c, cpu.TData) }, cpu.BlockExit{Reason: cpu.ExitSlowPath}},
		{"call after nops", "90 eb 00 90 e8 00 00 01 00", warmData, cpu.BlockExit{Reason: cpu.ExitLeft, Retired: 4}},
		{"in-page call after nops", "90 90 e8 03 00 00 00 cc cc cc 90 48 89 c3 c3", warmData, cpu.BlockExit{Reason: cpu.ExitLeft, Op: 2, Retired: 6}},
		{"ret 8 after nops", "90 90 c2 08 00", warmData, cpu.BlockExit{Reason: cpu.ExitLeft, Retired: 3}},
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		res, d := cpu.CompareDirect(t, x, code, set, 100, tc.warm, false)
		if d != "" || res.First != tc.want {
			t.Errorf("%s: exit %+v, want %+v; %s", tc.name, res.First, tc.want, d)
		}
	}
	for cc := range 16 {
		for _, rd := range []string{"0f %02x c4", "0f %02x c5", "0f %02x c7", "40 0f %02x c4", "40 0f %02x c5", "40 0f %02x c6", "40 0f %02x c7",
			"41 0f %02x c0", "41 0f %02x c4", "41 0f %02x c7", "0f %02x c0", "48 0f %02x c3"} {
			code := cpu.Cat(hexBytes("48 39 c8 48 89 de "+fmt.Sprintf(rd, 0x90+cc)), cpu.Stop())
			for s := range 6 {
				res, d := cpu.CompareDirect(t, x, code, func(c *cpu.CPU) { setups()[s](c); c.R[0], c.R[1] = uint64(s%3), 1 }, 100, nil, false)
				if d != "" || res.First != (cpu.BlockExit{Reason: cpu.ExitExt, Op: 3, Retired: 3}) {
					t.Fatalf("%s: exit %+v %s", fmt.Sprintf(rd, 0x90+cc), res.First, d)
				}
			}
		}
	}
}
