package cpu_test

// Tests of the translator's control transfers (plan-jit.md J2d1): fused
// cmp/test+jcc, jcc/setcc/cmov on a record of the same block, jmp, call,
// ret and the indirect forms. Stores of call never run natively under
// checkjit (empty store table), so the transfers are also compared
// directly with warm tables (cpu.CompareDirect).

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

var branchVals = []uint64{0, 1, 2, 0x7f, 0x80, 0x7fffffff, 0x80000000, 0xffffffff, 0x1_0000_0000,
	0x7fffffff_ffffffff, 0x80000000_00000000, 0xffffffff_ffffffff, 0x80000000_7fffffff}

func le32(v uint32) string {
	return fmt.Sprintf("%02x %02x %02x %02x", byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

// fusedForms: a cmp/test of rax with rcx or an immediate (b: the immediate
// as the handler extends it, or 0 for the register forms).
type fusedForm struct {
	kind cpu.OpKind
	code string
	rr   bool // register form: b = RCX
}

func fusedForms() []fusedForm {
	var f []fusedForm
	f = append(f, fusedForm{cpu.KindCmp64RRJ, "48 39 c8", true}, fusedForm{cpu.KindCmp32RRJ, "39 c8", true},
		fusedForm{cpu.KindTest64RRJ, "48 85 c8", true}, fusedForm{cpu.KindTest32RRJ, "85 c8", true})
	for _, imm := range []uint32{0, 1, 0xffffffff, 0x7f, 0x80000000, 0x7fffffff} {
		f = append(f, fusedForm{cpu.KindCmp64RIJ, "48 81 f8 " + le32(imm), false}, fusedForm{cpu.KindCmp32RIJ, "81 f8 " + le32(imm), false},
			fusedForm{cpu.KindTest64RIJ, "48 f7 c0 " + le32(imm), false}, fusedForm{cpu.KindTest32RIJ, "f7 c0 " + le32(imm), false})
	}
	f = append(f, fusedForm{cpu.KindCmp64RIJ, "48 83 f8 80", false}, fusedForm{cpu.KindCmp32RIJ, "83 f8 ff", false})
	return f
}

// compareBoth compares code directly (warm tables) and under checkjit; it
// returns the direct call's exits.
func compareBoth(t *testing.T, x *jit.Executor, code []byte, setup func(c *cpu.CPU), budget int) (cpu.Direct, string) {
	t.Helper()
	res, d := cpu.CompareDirect(t, x, code, setup, budget, warmData, false)
	if d != "" {
		return res, "direct: " + d
	}
	if d := cpu.CompareCheckJIT(t, x, code, setup, budget); d != "" {
		return res, "checkjit:" + d
	}
	return res, ""
}

// Every fused kind, all 16 conditions, boundary operands; the side exit at
// op 0 and after a mov (op 1), taken and not taken.
func TestJITBranchFused(t *testing.T) {
	x := newExec(t, 64<<20)
	for _, f := range fusedForms() {
		for cc := range 16 {
			jcc := fmt.Sprintf("%02x 03", 0x70+cc)
			for _, pre := range []string{"", "48 89 de "} { // mov rsi, rbx
				code := cpu.Cat(hexBytes(pre+f.code+" "+jcc+" 48 89 d3"), cpu.Stop()) // mov rbx, rdx
				op := 0
				if pre != "" {
					op = 1
				}
				if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(op).Kind; k != f.kind {
					t.Fatalf("%s: op %d is %v, want %v", f.code, op, k, f.kind)
				}
				taken, not := 0, 0
				for ai, a := range branchVals {
					if pre != "" && ai >= 3 {
						break
					}
					bs := []uint64{a, 1, 0x80000000, 0x80000000_00000000, ^uint64(0), a + 1}
					if !f.rr {
						bs = bs[:1] // b is the immediate
					}
					for bi, b := range bs {
						setup := func(c *cpu.CPU) {
							setups()[(ai+bi)%6](c)
							c.R[0], c.R[1] = a, b
							c.R[3], c.R[4] = cpu.TData+0x100, cpu.TData+0x8000
						}
						res, d := compareBoth(t, x, code, setup, 100)
						if d != "" {
							t.Fatalf("%s cc %x pre %q a %#x b %#x: %s", f.code, cc, pre, a, b, d)
						}
						cnt := 2 + op
						switch res.First {
						case cpu.BlockExit{Reason: cpu.ExitLeft, Op: op, Retired: cnt}:
							taken++
						case cpu.BlockExit{Reason: cpu.ExitExt, Op: op + 2, Retired: cnt + 1}:
							not++
						default:
							t.Fatalf("%s cc %x a %#x b %#x: exit %+v", f.code, cc, a, b, res.First)
						}
					}
				}
				if f.rr && pre == "" && (taken == 0 || not == 0) && !constCond(f.kind, cc) {
					t.Errorf("%s cc %x: taken %d not taken %d", f.code, cc, taken, not)
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("fused: %+v", st)
	if st.SideExits == 0 || st.SideExits > st.Left {
		t.Fatalf("side exits %d of %d left", st.SideExits, st.Left)
	}
}

// constCond: a condition that is constant for a LOGIC record (O, B false;
// NO, AE true).
func constCond(k cpu.OpKind, cc int) bool {
	switch k {
	case cpu.KindTest64RRJ, cpu.KindTest32RRJ, cpu.KindTest64RIJ, cpu.KindTest32RIJ:
		return cc <= 3
	}
	return false
}

// A fused op as the last op of a block (64 decoded instructions), after
// folded no-ops, and a block with several side exits.
func TestJITBranchPositions(t *testing.T) {
	x := newExec(t, 64<<20)
	var long string
	for range 62 {
		long += "89 db " // mov ebx, ebx
	}
	for cc := range 16 {
		j := fmt.Sprintf("%02x", 0x70+cc)
		for _, tc := range []struct {
			name string
			code string
		}{
			{"last op", long + "48 39 c8 " + j + " 10"},
			{"after nops", "90 eb 00 0f 1f 00 48 39 c8 " + j + " 02 90 90 48 89 c3"},
			{"several", "48 39 c8 " + j + " 20 85 c9 " + fmt.Sprintf("%02x", 0x70+cc^1) + " 30 48 29 c8 " + j + " 40 48 ff c1 " + j + " 50 48 89 c3"},
			{"jcc rel32", "48 39 c8 0f " + fmt.Sprintf("%02x", 0x80+cc) + " 00 01 00 00 48 89 c3"},
			{"backward", "48 89 c3 48 39 c8 " + j + " f9 48 89 c3"},
		} {
			code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
			for ai, a := range branchVals {
				for _, b := range []uint64{0, 1, 0x80000000, 0xffffffff_ffffffff, a} {
					setup := func(c *cpu.CPU) {
						setups()[ai%6](c)
						c.R[0], c.R[1] = a, b
					}
					res, d := compareBoth(t, x, code, setup, 100)
					if d != "" {
						t.Fatalf("%s cc %x a %#x b %#x: %s", tc.name, cc, a, b, d)
					}
					if res.First.Reason == cpu.ExitDeclined || res.First.Reason == cpu.ExitBudget {
						t.Fatalf("%s cc %x: %+v", tc.name, cc, res.First)
					}
				}
			}
		}
	}
	// last op of the block: not taken leaves with ExitLeft at op 62 and RIP = Next
	code := cpu.Cat(hexBytes(long+"48 39 c8 75 10"), cpu.Stop()) // jne
	c, e, _ := exec(t, x, code, func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 5 }, 100)
	if e != (cpu.BlockExit{Reason: cpu.ExitLeft, Op: 62, Retired: 64}) || c.RIP != cpu.TCode+124+5 {
		t.Errorf("last op not taken: %+v rip %#x", e, c.RIP)
	}
	c, e, _ = exec(t, x, code, func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 6 }, 100)
	if e != (cpu.BlockExit{Reason: cpu.ExitLeft, Op: 62, Retired: 64}) || c.RIP != cpu.TCode+124+5+0x10 {
		t.Errorf("last op taken: %+v rip %#x", e, c.RIP)
	}
	// budget: the whole prefix is charged at the head
	c, e, _ = exec(t, x, code, func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 6 }, 63)
	if e.Reason != cpu.ExitBudget || c.RIP != cpu.TCode {
		t.Errorf("budget 63: %+v rip %#x", e, c.RIP)
	}
	// several side exits: the second one taken (cmp equal; test ecx,ecx; jnz)
	code = cpu.Cat(hexBytes("48 39 c8 74 20 85 c9 75 30 48 89 c3"), cpu.Stop())
	c, e, _ = exec(t, x, code, func(c *cpu.CPU) { c.R[0], c.R[1] = 5, 6 }, 100)
	if e != (cpu.BlockExit{Reason: cpu.ExitLeft, Op: 1, Retired: 4}) || c.RIP != cpu.TCode+9+0x30 {
		t.Errorf("second side exit: %+v rip %#x", e, c.RIP)
	}
}

// producers: flag-setting ops (and the record kind they leave) before an
// unfused jcc/setcc/cmov.
var producers = []struct {
	code string
	sub  bool // SUB or LOGIC record: every condition native
}{
	{"48 29 c8", true}, {"29 c8", true}, {"48 83 e8 01", true}, {"48 39 c8 48 89 de", true}, {"3b 43 08", true},
	{"48 21 c8", true}, {"31 c8", true}, {"48 85 c8 48 89 de", true}, {"0b 43 08", true},
	{"48 01 c8", false}, {"01 c8", false}, {"48 ff c0", false}, {"ff c8", false},
	{"48 c1 e0 03", false}, {"d1 f8", false}, {"48 c1 e8 3f", false}, {"c1 e0 1f", false},
}

// Unfused jcc, setcc and cmov (16-bit too) after a producer of the same
// block, and at the block entry (record unknown): native for every
// condition (J2e6: the conditions without a native form on the record
// materialise it; before, the prefix ended there).
func TestJITBranchReaders(t *testing.T) {
	x := newExec(t, 64<<20)
	for _, p := range producers {
		for cc := range 16 {
			readers := []string{
				fmt.Sprintf("%02x 03", 0x70+cc),       // jcc
				fmt.Sprintf("0f %02x c2", 0x90+cc),    // setcc dl
				fmt.Sprintf("0f %02x c6", 0x90+cc),    // setcc dh
				fmt.Sprintf("41 0f %02x c7", 0x90+cc), // setcc r15b
				fmt.Sprintf("48 0f %02x d1", 0x40+cc), // cmovcc rdx, rcx
				fmt.Sprintf("0f %02x d1", 0x40+cc),    // cmovcc edx, ecx
				fmt.Sprintf("66 0f %02x d1", 0x40+cc), // cmovcc dx, cx
			}
			for _, rd := range readers {
				code := cpu.Cat(hexBytes(p.code+" "+rd+" 48 89 c3"), cpu.Stop())
				b := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil))
				op := b.Len() - 3
				for ai, a := range []uint64{0, 0x80000000, ^uint64(0)} {
					for _, bv := range []uint64{1, a} {
						setup := func(c *cpu.CPU) {
							setups()[ai%6](c)
							c.R[0], c.R[1], c.R[2], c.R[3], c.R[4] = a, bv, ^a, cpu.TData+0x100, cpu.TData+0x8000
						}
						res, d := compareBoth(t, x, code, setup, 100)
						if d != "" {
							t.Fatalf("%s | %s a %#x b %#x: %s", p.code, rd, a, bv, d)
						}
						if res.First.Reason == cpu.ExitDeclined {
							t.Fatalf("%s | %s: declined", p.code, rd)
						}
						if res.First.Reason == cpu.ExitSlowPath {
							continue // a memory producer with a cold table (not after warm)
						}
						untr := res.First.Reason == cpu.ExitUntranslated && res.First.Op == op
						if untr {
							t.Fatalf("%s | %s a %#x: exit %+v: the reader was not translated", p.code, rd, a, res.First)
						}
					}
				}
				// at the block entry: native too
				if _, e, _ := exec(t, x, cpu.Cat(hexBytes(rd), cpu.Stop()), nil, 100); e.Reason == cpu.ExitDeclined || e.Reason == cpu.ExitUntranslated {
					t.Fatalf("%s at entry: %+v", rd, e)
				}
			}
		}
	}
	t.Logf("readers: %+v", x.Stats())
}

// Transfers: direct and indirect calls, jumps, returns (also to
// non-canonical addresses), in-page calls continuing the block; with warm
// and cold tables, RSP at chunk edges and unmapped.
func TestJITBranchTransfers(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	cases := []struct {
		kind cpu.OpKind
		code string
		op   int // index of the transfer
	}{
		{cpu.KindJmp, "48 89 c3 e9 00 00 01 00", 1},                     // jmp out of the page
		{cpu.KindJmp, "48 89 c3 eb 80", 1},                              // jmp short backward, other page? no: in page -> folded
		{cpu.KindCall, "48 89 c3 e8 00 00 01 00", 1},                    // call out of the page
		{cpu.KindCallCont, "48 89 c3 e8 02 00 00 00 cc cc 48 01 c8", 1}, // in-page call: continues
		{cpu.KindRet, "48 89 c3 c3", 1},                                 // ret
		{cpu.KindRetN, "48 89 c3 c2 10 00", 1},                          // ret 0x10
		{cpu.KindRetN, "c2 f8 ff", 0},                                   // ret 0xfff8
		{cpu.KindJmpIndR, "48 89 c3 ff e0", 1},                          // jmp rax
		{cpu.KindJmpIndR, "ff e4", 0},                                   // jmp rsp
		{cpu.KindCallIndR, "48 89 c3 ff d0", 1},                         // call rax
		{cpu.KindCallIndR, "ff d4", 0},                                  // call rsp
		{cpu.KindCallIndR, "41 ff d7", 0},                               // call r15
		{cpu.KindJmpIndM, "ff 23", 0},                                   // jmp [rbx]
		{cpu.KindJmpIndM, "ff 24 24", 0},                                // jmp [rsp]
		{cpu.KindJmpIndM, "64 ff 24 25 08 00 00 00", 0},                 // jmp fs:[8]
		{cpu.KindCallIndM, "48 89 c3 ff 13", 1},                         // call [rbx]
		{cpu.KindCallIndM, "ff 14 24", 0},                               // call [rsp]
		{cpu.KindCallIndM, "ff 54 24 f8", 0},                            // call [rsp-8]: the slot the push overwrites
		{cpu.KindCallIndM, "ff 14 cb", 0},                               // call [rbx+rcx*8]
		{cpu.KindCallIndM, "ff 15 00 01 00 00", 0},                      // call [rip+0x100] (code chunk)
	}
	for _, tc := range cases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		b := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil))
		if tc.op < b.Len() && b.Op(tc.op).Kind != tc.kind {
			if tc.code == "48 89 c3 eb 80" && b.Op(tc.op).Kind == cpu.KindNop {
				continue
			}
			t.Fatalf("%s: op %d is %v, want %v", tc.code, tc.op, b.Op(tc.op).Kind, tc.kind)
		}
		left := 0
		for ti, tw := range addrTweaks() {
			for s := range int64(3) {
				setup := memSetup(s, func(c *cpu.CPU) {
					if tw != nil {
						tw(c)
					}
					c.R[0] = []uint64{cpu.TData + 0x40, 0x80000000_00000000, cpu.TCode + 0x20, 0x20000}[s]
					c.Mem.W64(cpu.TData+0x8000, []uint64{0x8000_0000_0000_0000, cpu.TCode, 0x1234}[s]) // [RSP] of memSetup
				})
				for _, warm := range []bool{false, true} {
					var w func(*cpu.CPU)
					if warm {
						w = warmData
					}
					res, d := cpu.CompareDirect(t, x, code, setup, 100, w, false)
					if d != "" {
						t.Fatalf("%v %s tweak %d setup %d warm %v: %s", tc.kind, tc.code, ti, s, warm, d)
					}
					if res.First.Reason == cpu.ExitLeft {
						left++
					}
				}
				if d := cpu.CompareCheckJIT(t, x, code, setup, 100); d != "" {
					t.Fatalf("%v %s tweak %d setup %d: ref/checkjit:%s", tc.kind, tc.code, ti, s, d)
				}
			}
		}
		if left == 0 && tc.kind != cpu.KindCallCont {
			t.Errorf("%v %s: never left natively", tc.kind, tc.code)
		}
	}
	t.Logf("transfers: %+v", x.Stats())

	// exact exits: call pushes Next and leaves at the target, ret pops
	set := func(c *cpu.CPU) {
		c.R[4] = cpu.TData + 0x8000
		c.R[0] = 0x1122_3344_5566_7788
		c.Mem.W64(cpu.TData+0x8000, 0x8000_0000_0000_0001)
	}
	for _, tc := range []struct {
		code string
		want cpu.BlockExit
		rip  uint64
		rsp  uint64
	}{
		{"e8 00 00 01 00", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, cpu.TCode + 5 + 0x10000, cpu.TData + 0x7ff8},
		{"c3", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, 0x8000_0000_0000_0001, cpu.TData + 0x8008},
		{"c2 10 00", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, 0x8000_0000_0000_0001, cpu.TData + 0x8018},
		{"ff d4", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, cpu.TData + 0x8000, cpu.TData + 0x7ff8},
		{"ff 14 24", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, 0x8000_0000_0000_0001, cpu.TData + 0x7ff8},
		{"ff e0", cpu.BlockExit{Reason: cpu.ExitLeft, Op: 0, Retired: 1}, 0x1122_3344_5566_7788, cpu.TData + 0x8000},
		{"e8 02 00 00 00 cc cc 48 89 c3", cpu.BlockExit{Reason: cpu.ExitExt, Op: 2, Retired: 2}, cpu.TCode + 10, cpu.TData + 0x7ff8},
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		c := cpu.TMachine(t, cpu.EngineBlock, code, set)
		releaseLast(c)
		b := cpu.NextBlock(c, cpu.TCode)
		warmData(c)
		e := x.ExecBlock(c, b, 100)
		if e != tc.want || c.RIP != tc.rip || c.R[4] != tc.rsp {
			t.Errorf("%s: exit %+v rip %#x rsp %#x, want %+v %#x %#x", tc.code, e, c.RIP, c.R[4], tc.want, tc.rip, tc.rsp)
		}
	}
}

// A jcc branching on the inverted condition is caught by the checker.
func TestJITBranchBrokenDetected(t *testing.T) {
	for _, code := range [][]byte{
		cpu.Cat(hexBytes("48 39 c8 74 03 48 89 c3"), cpu.Stop()),          // fused
		cpu.Cat(hexBytes("48 29 c8 0f 9c c3 75 03 48 89 c3"), cpu.Stop()), // setl bl (unchanged); jne
	} {
		set := func(c *cpu.CPU) { c.R[0], c.R[1] = 0x1234, 0x10 }
		x := newExec(t, 1<<20)
		x.SetBroken(jit.BrokenCond)
		if d := cpu.CompareCheckJIT(t, x, code, set, 100); !strings.Contains(d, "jit block 0x400000") {
			t.Errorf("% x broken cond: %q, want a divergence", code, d)
		}
		x.SetBroken(jit.BrokenNone)
		if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
			t.Errorf("% x repaired:%s", code, d)
		}
	}
}

// genBranchInstr returns a control-flow form: fused cmp/test+jcc, a
// producer + jcc/setcc/cmov, an in-page call or jmp; end says it ends the
// block (a transfer).
func genBranchInstr(r *rand.Rand) (b []byte, end bool) {
	reg := func() byte { return byte(r.Intn(8)) }
	cc := byte(r.Intn(16))
	rex := []byte{0x48}
	if r.Intn(2) == 0 {
		rex = nil
	}
	if r.Intn(4) == 0 {
		rex = []byte{0x40 | byte(r.Intn(16))}
	}
	jcc := func() []byte {
		if r.Intn(6) == 0 {
			d := uint32(r.Intn(0x40)) - 0x20
			if r.Intn(2) == 0 {
				d = 0x10000
			}
			return []byte{0x0F, 0x80 + cc, byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)}
		}
		return []byte{0x70 + cc, byte(r.Intn(0x30) - 0x10)}
	}
	switch r.Intn(12) {
	case 0, 1, 2: // cmp/test r, r or imm + jcc (fused)
		var f []byte
		switch r.Intn(4) {
		case 0:
			f = cpu.Cat(rex, []byte{0x39, 0xC0 | reg()<<3 | reg()})
		case 1:
			f = cpu.Cat(rex, []byte{0x85, 0xC0 | reg()<<3 | reg()})
		case 2:
			f = cpu.Cat(rex, []byte{0x83, 0xF8 | reg(), byte(r.Intn(256))})
		default:
			v := r.Uint32()
			if r.Intn(2) == 0 {
				v = uint32(r.Intn(3)) - 1
			}
			op, m := byte(0x81), 0xF8|reg() // cmp r, imm32
			if r.Intn(2) == 0 {
				op, m = 0xF7, 0xC0|reg() // test r, imm32
			}
			f = cpu.Cat(rex, []byte{op, m, byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
		}
		return cpu.Cat(f, jcc()), false
	case 3, 4: // jcc
		return jcc(), false
	case 5:
		return cpu.Cat(rex, []byte{0x0F, 0x90 + cc, 0xC0 | reg()}), false // setcc
	case 6:
		p := rex
		if r.Intn(8) == 0 {
			p = []byte{0x66}
		}
		return cpu.Cat(p, []byte{0x0F, 0x40 + cc, 0xC0 | reg()<<3 | reg()}), false // cmovcc
	case 7: // in-page call or jmp (call continues the block; the jmp is folded)
		d := uint32(r.Intn(0x20))
		if r.Intn(2) == 0 {
			return []byte{0xE8, byte(d), 0, 0, 0}, false
		}
		return []byte{0xEB, byte(d)}, false
	case 8: // block-ending direct transfers
		d := uint32(0x10000 + r.Intn(0x100))
		if r.Intn(2) == 0 {
			return []byte{0xE8, byte(d), byte(d >> 8), byte(d >> 16), 0}, true
		}
		return []byte{0xE9, byte(d), byte(d >> 8), byte(d >> 16), 0}, true
	case 9:
		if r.Intn(2) == 0 {
			return []byte{0xC3}, true
		}
		return []byte{0xC2, byte(r.Intn(0x40)), 0}, true
	case 10: // call/jmp r
		return cpu.Cat([]byte{[]byte{0x40, 0x41}[r.Intn(2)]}, []byte{0xFF, 0xC0 | byte(2+2*r.Intn(2))<<3 | reg()}), true
	}
	// call/jmp [base+disp8]
	base := []byte{3, 6, 7, 5}[r.Intn(4)]
	if r.Intn(4) == 0 {
		return []byte{0xFF, 0x54 | byte(2*r.Intn(2))<<3, 0x24, byte(r.Intn(0x20) - 0x10)}, true // [rsp+d8]
	}
	return []byte{0xFF, 0x40 | byte(2+2*r.Intn(2))<<3 | base, byte(r.Intn(256))}, true
}

func genBranchBlock(r *rand.Rand) []byte {
	var code []byte
	for range 1 + r.Intn(14) {
		switch r.Intn(3) {
		case 0:
			b, end := genBranchInstr(r)
			code = append(code, b...)
			if end {
				return cpu.Cat(code, cpu.Stop())
			}
		case 1:
			code = append(code, genMemInstr(r)...)
		default:
			code = append(code, genInstr(r)...)
		}
	}
	return cpu.Cat(code, cpu.Stop())
}

// Random blocks with control transfers compared directly (cold and warm
// tables, normal fast writes) and under checkjit.
func TestJITBranchFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 4000
	if testing.Short() {
		n = 800
	}
	fails := 0
	blocks := 0
	for _, seed := range []int64{11, 22, 33} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			code := genBranchBlock(r)
			setup := fuzzMemSetup(r.Int63(), true)
			var warm func(*cpu.CPU)
			if r.Intn(4) != 0 {
				warm = warmData
			}
			blocks++
			if _, d := cpu.CompareDirect(t, x, code, setup, 1+r.Intn(40), warm, false); d != "" {
				t.Errorf("seed %d case %d code % x: %s", seed, i, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	direct := x.Stats()
	t.Logf("branch fuzz direct (%d blocks): %+v", blocks, direct)
	for _, seed := range []int64{44, 55} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			code := genBranchBlock(r)
			blocks++
			if d := cpu.CompareCheckJIT(t, x, code, fuzzMemSetup(r.Int63(), false), 1+r.Intn(60)); d != "" {
				t.Errorf("checkjit seed %d case %d code % x:%s", seed, i, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("branch fuzz total (%d blocks): %+v; untranslated by kind %v", blocks, st, x.UntranslatedKinds())
	if direct.SideExits == 0 || st.SideExits == direct.SideExits || st.Left < uint64(n) {
		t.Fatalf("too few native side exits or left exits: %+v", st)
	}
}
