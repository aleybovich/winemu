package cpu_test

// Tests of the J2e3 forms: SHL/SAL/SHR/SAR of every size by an immediate
// (ShiftR) and by CL (ShiftRCL), INC/DEC of memory (IncDecM) and TEST m8/m16
// (TestMR, TestMI), compared directly with the reference (a record of every
// kind pending at entry, cold and warm tables) and under the checker.

import (
	"fmt"
	"testing"

	"winemu/internal/cpu"
)

// j2e3Vals are operands: 0, 1, -1, the sign bits of every size, alternating
// bits and a few others.
var j2e3Vals = []uint64{0, 1, ^uint64(0), 0x80, 0x8000, 0x80000000, 0x80000000_00000000,
	0x55555555_55555555, 0xaaaaaaaa_aaaaaaaa, 0x12345678_9abcdef0, 0x7f, 0x7fff_ffff}

// shiftForms are the shift encodings of sub-op sub with ModRM byte rm
// (destination register): 8-bit (AL, AH, DIL), 16, 32 and 64 bits, by an
// immediate (count imm) or, with imm < 0, by CL.
func shiftForms(sub byte, imm int) []string {
	m := func(rm byte) string { return fmt.Sprintf("%02x", 0xC0|sub<<3|rm) }
	if imm < 0 {
		return []string{"d2 " + m(0), "d2 " + m(4), "40 d2 " + m(7), "66 d3 " + m(0), "d3 " + m(0), "48 d3 " + m(0),
			"d2 " + m(1), "d3 " + m(1), "48 d3 " + m(1)} // the count register as the destination
	}
	ib := fmt.Sprintf(" %02x", imm)
	f := []string{"c0 " + m(0) + ib, "c0 " + m(4) + ib, "40 c0 " + m(7) + ib, "66 c1 " + m(0) + ib, "c1 " + m(0) + ib, "48 c1 " + m(0) + ib}
	if imm == 1 {
		f = append(f, "d0 "+m(0), "d0 "+m(5), "66 d1 "+m(0))
	}
	return f
}

// The flag states before the op (prefix) and what reads them after it
// (suffix): readers native for SHIFT records, INC (CF before it: the
// run-time path after a shift by CL, a bail-out on a pending shift record)
// register and memory forms.
var (
	j2e3Prefixes = []string{"", "48 29 d8", "48 0f af c3", "48 c1 e3 03", "84 db"} // -, sub, imul, shl, test bl, bl
	j2e3Suffixes = []string{
		"0f 94 c2 0f 98 c6 0f 9a c3 0f 92 c7", // sete dl, sets dh, setp bl, setb bh (not native: ends the prefix)
		"48 ff c3 0f 92 c2",                   // inc rbx; setb dl
		"48 ff 46 08 0f 94 c2 9c 5a",          // inc qword [rsi+8]; sete dl; pushf; pop rdx
		"fe 4e 08 0f 98 c2",                   // dec byte [rsi+8]; sets dl
		"87 ff 0f 94 c2 0f 98 c6 0f 9a c3",    // xchg edi, edi (not translated): the readers run on lcond
	}
)

func j2e3Setup(s int64, a, cl uint64, pending bool) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		qaSetup(s, false)(c)
		c.R[0], c.R[1], c.R[7] = a, cl, a^0x0123456789abcdef
		c.R[6] = cpu.TData + 0x100
		c.Mem.W64(cpu.TData+0x108, a^cl)
		if pending {
			cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[(s/7)%4], a^cl, cl)
		}
	}
}

func TestJITShiftForms(t *testing.T) {
	x := newExec(t, 64<<20)
	cls := []uint64{0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 0x100, 0x1ff}
	counts := make([]int, 0, 72)
	for n := range 64 {
		counts = append(counts, n)
	}
	counts = append(counts, 64, 65, 0x7f, 0x80, 0xff, -1)
	var cases, native int
	for _, sub := range []byte{4, 5, 6, 7} {
		for _, imm := range counts {
			for fi, form := range shiftForms(sub, imm) {
				for si := range len(j2e3Prefixes) * len(j2e3Suffixes) {
					code := cpu.Cat(hexBytes(j2e3Prefixes[si%len(j2e3Prefixes)]+" "+form+" "+j2e3Suffixes[si/len(j2e3Prefixes)]), cpu.Stop())
					s := int64(imm*131 + fi*17 + si + int(sub)*1000)
					v := j2e3Vals[int(s)%len(j2e3Vals)]
					cl := cls[int(s/3)%len(cls)]
					if imm >= 0 {
						cl = uint64(s) & 0xffff_ff00 // CL = 0: the count is the immediate
					}
					warm := warmData
					if si%3 == 0 {
						warm = nil
					}
					res, d := cpu.CompareDirect(t, x, code, j2e3Setup(s, v, cl, si%2 == 0), 100, warm, false)
					if d != "" {
						t.Fatalf("%s (a %#x cl %#x): %s", hexStr(code), v, cl, d)
					}
					cases++
					stopped := res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined
					if !stopped || res.First.Op > 1 {
						native++
					}
					if si%len(j2e3Prefixes) == 0 && res.First.Op == 0 && stopped { // the shift is op 0
						t.Fatalf("%s: the shift was not translated: %+v", hexStr(code), res.First)
					}
					if s%11 == 0 {
						if d := cpu.CompareCheckJIT(t, x, code, j2e3Setup(s, v, cl, false), 100); d != "" {
							t.Fatalf("%s: checkjit:%s", hexStr(code), d)
						}
					}
					recordCheck(t, x, code, j2e3Setup(s, v, cl, si%2 == 0))
					if s%3 == 0 { // the block engine continues on the native record (lcond reads r)
						if d := cpu.CompareEngineJIT(t, x, code, j2e3Setup(s, v, cl, false), []int{100}); d != "" {
							t.Fatalf("%s: engine:%s", hexStr(code), d)
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases, %d past the shift natively: %+v", cases, native, x.Stats())
	if native < cases/2 {
		t.Fatalf("too few native shifts")
	}
}

func hexStr(b []byte) string { return fmt.Sprintf("% x", b) }

// recordCheck runs the block of code once natively (warm tables) and checks
// that the record it leaves pending gives every condition as its
// materialisation does (CompareDirect compares materialised flags only).
func recordCheck(t *testing.T, x cpu.BlockExecutor, code []byte, set func(c *cpu.CPU)) {
	t.Helper()
	c := cpu.TMachine(t, cpu.EngineBlock, code, set)
	defer cpu.ReleaseCode(c.Mem)
	b := cpu.NextBlock(c, c.RIP)
	warmData(c)
	e := x.ExecBlock(c, b, 100)
	if !cpu.LazyCondsConsistent(c) {
		t.Fatalf("%s: exit %+v: the pending record is not exact", hexStr(code), e)
	}
}

// INC/DEC of memory of every size, as the first op (CF from the pending
// record at run time, a bail-out on a shift record), after a record of the
// block (static CF), after imul (Flags), after a shift by CL (run time again)
// and after a shift by an immediate (not native); readers after it; cold,
// load-only and warm tables (a store miss stops before the op).
func TestJITIncDecMem(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	forms := []string{"fe 46 08", "fe 4e 08", "66 ff 46 08", "66 ff 4e 08", "ff 46 08", "ff 4e 08", "48 ff 46 08", "48 ff 4e 08",
		"fe 04 8e", "48 ff 4c 8e 08", "64 ff 46 08", "fe 46 ff"}
	prefixes := []string{"", "48 29 c8", "48 01 c8", "48 85 c0", "48 ff c0", "48 ff c8", "48 0f af c3", "d3 e0", "48 c1 e0 05"}
	suffixes := []string{"0f 94 c2 0f 98 c6 0f 9a c3", "0f 92 c2", "48 ff c3 0f 92 c2", "ff 46 10 0f 92 c2", "87 ff 0f 94 c2 0f 98 c6"}
	loadOnly := func(c *cpu.CPU) { cpu.WarmLoad(c, cpu.TData) }
	var cases, bails, left int
	for _, f := range forms {
		for _, pre := range prefixes {
			for _, suf := range suffixes {
				code := cpu.Cat(hexBytes(pre+" "+f+" "+suf), cpu.Stop())
				for i, v := range j2e3Vals {
					s := int64(i*7 + len(pre) + len(suf)*3 + len(f))
					set := func(c *cpu.CPU) {
						j2e3Setup(s, v, uint64(i)*9, i%2 == 0)(c)
						c.R[1] = uint64(i) * 9 // CL, and the index of [rsi+rcx*4]
						c.Mem.W64(cpu.TData+0x108, v)
						c.Mem.W64(cpu.TData+0x100+36*uint64(i), ^v)
						c.Mem.W64(cpu.TData+0xff, v>>8)
						c.FSBase = 0
					}
					warm := []func(*cpu.CPU){warmData, nil, loadOnly}[i%3]
					res, d := cpu.CompareDirect(t, x, code, set, 100, warm, false)
					if d != "" {
						t.Fatalf("%s (v %#x): %s", hexStr(code), v, d)
					}
					cases++
					switch {
					case res.First.Reason == cpu.ExitUntranslated && res.First.Retired == 0 && pre == "":
						bails++
					case res.First.Reason == cpu.ExitExt:
						left++
					}
					recordCheck(t, x, code, set)
					if i%4 == 2 {
						if d := cpu.CompareEngineJIT(t, x, code, set, []int{100}); d != "" {
							t.Fatalf("%s: engine:%s", hexStr(code), d)
						}
					}
					if i%4 == 1 {
						if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
							t.Fatalf("%s: checkjit:%s", hexStr(code), d)
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases, %d bail-outs at entry, %d whole blocks (ext stop reached): %+v", cases, bails, left, x.Stats())
	// J2e5: CF of a pending shift record is native too: nothing bails out at entry
	if bails != 0 || left < cases/20 || x.Stats().FastStores == 0 {
		t.Fatalf("bail-outs at entry or too few native blocks")
	}
}

// TEST m8 / m16 with a register (AH..BH too) or an immediate.
func TestJITTestMemNarrow(t *testing.T) {
	x := newExec(t, 64<<20)
	forms := []string{"84 46 08", "84 66 08", "40 84 7e 08", "84 4e 08", "66 85 46 08", "66 85 4e 08",
		"f6 46 08 80", "f6 46 08 01", "f6 46 08 ff", "66 f7 46 08 00 80", "66 f7 46 08 ff 00", "f6 04 8e 7f"}
	suffix := " 0f 94 c2 0f 98 c6 0f 9a c3 0f 92 c7 0f 9f c1 0f 90 c5"
	var cases, left int
	for _, f := range forms {
		code := cpu.Cat(hexBytes(f+suffix), cpu.Stop())
		for i, v := range j2e3Vals {
			for _, m := range j2e3Vals {
				s := int64(i*31 + len(f))
				set := func(c *cpu.CPU) {
					j2e3Setup(s, v, 0, i%2 == 0)(c)
					c.R[1] = v >> 3
					c.Mem.W64(cpu.TData+0x108, m)
					c.Mem.W64(cpu.TData+0x100+4*(v>>3&0xff), m)
				}
				warm := warmData
				if i%4 == 0 {
					warm = nil
				}
				recordCheck(t, x, code, set)
				res, d := cpu.CompareDirect(t, x, code, set, 100, warm, true)
				if d != "" {
					t.Fatalf("%s (v %#x m %#x): %s", hexStr(code), v, m, d)
				}
				cases++
				if res.First.Reason == cpu.ExitExt {
					left++
				}
			}
		}
		if d := cpu.CompareCheckJIT(t, x, code, j2e3Setup(5, 0x8080, 0, false), 100); d != "" {
			t.Fatalf("%s: checkjit:%s", hexStr(code), d)
		}
	}
	t.Logf("%d cases, %d whole blocks (ext stop reached): %+v", cases, left, x.Stats())
	if left < cases/2 {
		t.Fatalf("too few native blocks")
	}
}
