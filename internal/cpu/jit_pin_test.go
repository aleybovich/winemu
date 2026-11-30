package cpu_test

// Tests of register pinning (J3a, docs/jit.md "Register pinning"): RAX..R9
// live in host registers while native code runs, so the Call entry must
// load them and every exit to Go must write them back; R10..R15 stay in
// memory. Every case changes or reads all 16 registers and compares with the
// reference interpreter.

import (
	"fmt"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

// pinWrites changes every guest register, with 64-, 32-, 16-, 8-bit and
// high-byte writes, keeping RBX, RSI, RSP pointers into the data chunk of
// memSetup (RBX += 0x308, RSI += 0x10, RSP -= 0x10); flag state after it:
// a SHIFT record. Narrow results of 64-bit computations (movsx, cdq) check
// the zero-extension of 32-bit writes.
var pinWrites = []string{
	"40 f6 ef",                      // imul dil (J2e5: ax = al * dil; rax is set next)
	"48 b8 88 77 66 55 44 33 22 11", // mov rax, 0x1122334455667788
	"80 c4 11",                      // add ah, 0x11
	"b9 78 56 34 12",                // mov ecx, 0x12345678 (zero-extends)
	"80 c1 05",                      // add cl, 5
	"b5 5a",                         // mov ch, 0x5a (J2e5: mov r8, imm)
	"fe c1",                         // inc cl
	"f7 e1",                         // mul ecx (eax, edx zero-extended)
	"66 41 b8 34 12",                // mov r8w, 0x1234
	"66 41 ff cb",                   // dec r11w
	"66 81 c2 34 12",                // add dx, 0x1234 (bits 16..63 kept)
	"80 c6 07",                      // add dh, 7
	"80 c7 03",                      // add bh, 3
	"48 83 c3 08",                   // add rbx, 8
	"48 83 ec 10",                   // sub rsp, 0x10
	"66 81 c5 21 43",                // add bp, 0x4321
	"83 c6 10",                      // add esi, 0x10
	"40 80 c7 09",                   // add dil, 9
	"49 f7 d0",                      // not r8
	"41 b9 ff ff ff ff",             // mov r9d, -1
	"66 41 81 c2 01 02",             // add r10w, 0x201
	"41 80 c3 7f",                   // add r11b, 0x7f
	"4d 01 ec",                      // add r12, r13
	"41 c1 e5 03",                   // shl r13d, 3
	"49 c1 fe 05",                   // sar r14, 5
	"45 89 c7",                      // mov r15d, r8d
	"0f be c4",                      // movsx eax, ah (0x88: sign-extended to 32 bits, then zero-extended)
	"99",                            // cdq (edx = 32 sign bits, zero-extended)
	"44 0f bf cd",                   // movsx r9d, bp
}

// pinWritesNoFlags is pinWrites without flag-setting ops (mov, not, lea), so
// that an INC/DEC after it still sees the entry's flag state.
var pinWritesNoFlags = []string{
	"48 b8 88 77 66 55 44 33 22 11", // mov rax, imm64
	"f6 d4",                         // not ah
	"b9 78 56 34 12",                // mov ecx, imm32
	"f6 d1",                         // not cl
	"66 f7 d2",                      // not dx
	"f6 d7",                         // not bh
	"48 8d 5b 08",                   // lea rbx, [rbx+8]
	"48 8d 64 24 f0",                // lea rsp, [rsp-0x10]
	"66 f7 d5",                      // not bp
	"8d 76 10",                      // lea esi, [rsi+0x10]
	"40 f6 d7",                      // not dil
	"49 f7 d0",                      // not r8
	"41 b9 ff ff ff ff",             // mov r9d, -1
	"66 41 f7 d2",                   // not r10w
	"41 f6 d3",                      // not r11b
	"4f 8d 24 2c",                   // lea r12, [r12+r13]
	"41 f7 d5",                      // not r13d
	"49 f7 d6",                      // not r14
	"45 89 c7",                      // mov r15d, r8d
}

func pinCode(parts ...[]string) []byte {
	var all []string
	for _, p := range parts {
		all = append(all, p...)
	}
	return hexBytes(strings.Join(all, " "))
}

// Register write-back at every exit kind: a block that first changes every
// register and then takes the exit; all registers (and the rest of the
// outcome) equal the reference after Retired instructions, and again after
// the block engine ran the rest of the block.
func TestJITPinWriteBackAtEveryExit(t *testing.T) {
	x := newExec(t, 64<<20)
	n := len(pinWrites)
	h, tl := pinWrites[:n/2], pinWrites[n/2:]
	load, store := []string{"48 8b 43 08"}, []string{"48 89 43 08"} // mov rax, [rbx+8]; mov [rbx+8], rax
	stop := cpu.Stop()
	type tc struct {
		name   string
		code   []byte
		warm   bool
		reason cpu.ExitReason
		op     int // -1: any
		pend   bool
	}
	cases := []tc{
		{"final stub (jmp)", pinCode(pinWrites, []string{"e9 00 20 00 00"}), false, cpu.ExitLeft, n, false}, // to another page: not followed
		{"final stub (fall-through, 64 ops)", pinCode(pinWrites, pinWrites, pinWrites, pinWrites[:4]), false, cpu.ExitLeft, 63, false},
		{"side exit", pinCode(pinWrites, []string{"48 85 c0 75 02 cc cc"}), false, cpu.ExitLeft, n, false},
		{"ext", pinCode(pinWrites), false, cpu.ExitExt, n, false},
		{"untranslated", pinCode(pinWrites, []string{"48 87 c8"}), false, cpu.ExitUntranslated, n, false},
		{"ret miss", pinCode(pinWrites, []string{"c3"}), true, cpu.ExitLeft, n, false},
		{"jmp rax miss", pinCode(pinWrites, []string{"ff e0"}), false, cpu.ExitLeft, n, false},
		{"call", pinCode(pinWrites, []string{"e8 00 20 00 00"}), true, cpu.ExitLeft, n, false},
		// inc / adc on a shift record pending at entry: CF natively (J2e5; they bailed out before), the bail-out stub unused
		{"inc on a pending shift", pinCode(pinWritesNoFlags, []string{"ff c0"}), true, cpu.ExitExt, len(pinWritesNoFlags) + 1, true},
		{"adc on a pending shift", pinCode(pinWritesNoFlags, []string{"48 11 c8"}), true, cpu.ExitExt, len(pinWritesNoFlags) + 1, true},
		{"bail div by zero", pinCode(pinWrites, []string{"45 31 e4", "41 f7 f4"}), false, cpu.ExitUntranslated, n + 1, false},            // xor r12d, r12d; div r12d
		{"bail div overflow", pinCode(pinWrites, []string{"48 83 ca ff", "48 f7 f1"}), false, cpu.ExitUntranslated, n + 1, false},        // or rdx, -1; div rcx
		{"bail idiv r8", pinCode(pinWrites, []string{"41 b0 01", "66 b8 00 40", "41 f6 f8"}), false, cpu.ExitUntranslated, n + 2, false}, // 0x4000 / 1
		{"cmov m slow", pinCode(pinWrites, []string{"48 0f 42 43 08"}), false, cpu.ExitSlowPath, n, false},
		{"div native, untranslated after", pinCode(pinWrites, []string{"31 d2", "f7 f1", "48 99", "48 f7 f9", "48 87 c8"}), false, cpu.ExitUntranslated, n + 4, false},
	}
	for _, m := range []struct {
		name string
		op   []string
	}{{"load", load}, {"store", store}, {"push", []string{"41 57"}}, {"pop", []string{"5d"}}, {"rmw", []string{"48 01 43 08"}}} {
		cases = append(cases,
			tc{"slow " + m.name + " at op 0", pinCode(m.op, pinWrites), false, cpu.ExitSlowPath, 0, false},
			tc{"slow " + m.name + " in the middle", pinCode(h, m.op, tl), false, cpu.ExitSlowPath, len(h), false},
			tc{"slow " + m.name + " last", pinCode(pinWrites, m.op), false, cpu.ExitSlowPath, n, false})
	}
	for _, c := range cases {
		code := cpu.Cat(c.code, stop)
		for s := range int64(6) {
			setup := memSetup(s, nil)
			if c.pend {
				setup = memSetup(s, func(c *cpu.CPU) { cpu.SetPending(c, cpu.LazyShift, 4, 0x80000001, 3) })
			}
			var warm func(*cpu.CPU)
			if c.warm {
				warm = warmData
			}
			res, d := cpu.CompareDirect(t, x, code, setup, 1000, warm, false)
			if d != "" || res.First.Reason != c.reason || c.op >= 0 && res.First.Op != c.op {
				t.Errorf("%s seed %d: %+v %s", c.name, s, res.First, d)
			}
		}
	}
	// the budget exit at the head, with every budget below the block's
	// charge (the registers as loaded), and the whole block
	code := cpu.Cat(pinCode(pinWrites), stop)
	for budget := 1; budget <= n+1; budget++ {
		res, d := cpu.CompareDirect(t, x, code, memSetup(int64(budget), nil), budget, nil, false)
		want := cpu.ExitBudget
		if budget >= n {
			want = cpu.ExitExt
		}
		if d != "" || res.First.Reason != want {
			t.Errorf("budget %d: %+v %s", budget, res.First, d)
		}
	}
}

// pinReads reads every guest register in the ways the translator reads
// them: 64-bit ALU operands, EA base and index registers, shift counts (CL),
// byte (also AH..BH) and word operands, cqo/cdqe, push, cmov, setcc.
var pinReads = []string{
	"4c 31 ff",    // xor rdi, r15
	"49 31 c7",    // xor r15, rax
	"49 31 cf",    // xor r15, rcx
	"49 31 d7",    // xor r15, rdx
	"49 31 df",    // xor r15, rbx
	"49 31 e7",    // xor r15, rsp
	"49 31 ef",    // xor r15, rbp
	"49 31 f7",    // xor r15, rsi
	"49 31 ff",    // xor r15, rdi
	"4d 31 c7",    // xor r15, r8
	"4d 31 cf",    // xor r15, r9
	"4d 31 d7",    // xor r15, r10
	"4d 31 df",    // xor r15, r11
	"4d 31 e7",    // xor r15, r12
	"4d 31 ef",    // xor r15, r13
	"4d 31 f7",    // xor r15, r14
	"48 8d 04 4e", // lea rax, [rsi+rcx*2]
	"4b 8d 04 c4", // lea rax, [r12+r8*8]
	"4c 8b 14 d3", // mov r10, [rbx+rdx*8]
	"4c 8b 5e f8", // mov r11, [rsi-8]
	"49 d3 e5",    // shl r13, cl
	"48 d3 ef",    // shr rdi, cl
	"00 e7",       // add bh, ah
	"66 45 01 d9", // add r9w, r11w
	"44 00 f2",    // add dl, r14b
	"66 01 ea",    // add dx, bp
	"0f b6 ef",    // movzx ebp, bh
	"48 99",       // cqo
	"98",          // cwde
	"41 54",       // push r12
	"48 0f af c3", // imul rax, rbx
	"4c 0f 44 c5", // cmove r8, rbp
	"0f 94 c4",    // sete ah
	"45 01 e8",    // add r8d, r13d
	"41 5e",       // pop r14
	"4c 89 7b 10", // mov [rbx+0x10], r15
}

// The entry side: random values in all 16 registers (pointers and small
// indices where memSetup puts them), a block reading each; cold and warm
// tables (slow-path stops anywhere, and the whole block natively).
func TestJITPinEntryReads(t *testing.T) {
	x := newExec(t, 64<<20)
	code := cpu.Cat(pinCode(pinReads), cpu.Stop())
	for s := range int64(12) {
		for _, warm := range []func(*cpu.CPU){nil, warmData} {
			res, d := cpu.CompareDirect(t, x, code, memSetup(s, nil), 1000, warm, false) // it reads its own stores: no rerun
			if d != "" || warm != nil && res.First.Reason != cpu.ExitExt {
				t.Errorf("seed %d warm %v: %+v %s", s, warm != nil, res, d)
			}
		}
	}
}

// Slow-path stops have no effect, also on the pinned registers: every
// memory kind with cold tables after pinWrites (address registers set
// again: RCX, RDX small indices), so the registers at the exit are the
// pre-op values (compared with the reference after Retired, before the
// block engine runs the op).
func TestJITPinSlowPathNoEffect(t *testing.T) {
	x := newExec(t, 64<<20)
	repoint := []string{"b9 01 00 00 00", "ba 02 00 00 00"} // mov ecx, 1; mov edx, 2
	for _, mc := range memCases {
		if strings.Contains(mc.code, "05") && strings.HasPrefix(mc.code, "48 8b 05") || strings.Contains(mc.code, "48 89 05") || strings.Contains(mc.code, "48 01 05") {
			continue // RIP-relative: the prefix moves it
		}
		code := cpu.Cat(pinCode(pinWrites, repoint, []string{mc.code}), cpu.Stop())
		for s := range int64(3) {
			res, d := cpu.CompareDirect(t, x, code, memSetup(s, nil), 1000, nil, false)
			if d != "" || res.First.Reason != cpu.ExitSlowPath || res.First.Op != len(pinWrites)+2 {
				t.Errorf("%v %s seed %d: %+v %s", mc.kind, mc.code, s, res.First, d)
			}
		}
	}
}

// Chained execution: a loop through linked stubs (jmp, call, jcc) and
// indirect-table hits (ret) whose blocks keep changing every register, cut
// by every budget (one slice, and five equal slices): the state is exact at
// every stop.
func TestJITPinChained(t *testing.T) {
	x := newExec(t, 64<<20)
	// A (page 0): pinWrites without sub rsp; test rax, rax; jnz +0 (a taken
	// side exit, linked); call B (linked); jmp A (the block the ret returns
	// to: an indirect-table hit)
	// B (page 1): add r9, rax; add ch, 1; add r14w, 3; ret
	var a []string
	for _, w := range pinWrites {
		if w != "48 83 ec 10" {
			a = append(a, w)
		}
	}
	a = append(a, "48 85 c0 75 00")
	code := pinCode(a)
	const bAt = 0x1000
	rel := bAt - (len(code) + 5)
	code = cpu.Cat(code, []byte{0xE8, byte(rel), byte(rel >> 8), 0, 0})
	back := -(len(code) + 5)
	code = cpu.Cat(code, []byte{0xE9, byte(back), byte(back >> 8), byte(back >> 16), byte(back >> 24)})
	code = cpu.Cat(code, make([]byte, bAt-len(code)), hexBytes("49 01 c1 80 c5 01 66 41 83 c6 03 c3"), cpu.Stop())
	max := 300
	if cpu.RaceOn || testing.Short() {
		max = 120
	}
	allBudgets(t, x, "pinned loop", code, memSetup(4, nil), max)
	// longer runs: many iterations through the links and the table
	for _, bs := range [][]int{{10000}, {997, 1, 4093, 77}, {250001}} {
		engineCase(t, x, fmt.Sprintf("pinned loop %v", bs), code, memSetup(5, nil), bs)
	}
	if st := x.Stats(); st.Links == 0 || st.IndFills == 0 || st.ChainedCalls == 0 {
		t.Errorf("the loop did not chain: %+v", st)
	}
}

// A maximal block of side exits and read-modify-write memory ops (the most
// stubs and the longest bodies, with access counting): translated (not
// declined: the branches of the larger stubs still reach) and exact.
func TestJITPinMaxBlockStubs(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	var code []byte
	for i := range 63 {
		if i%2 == 0 {
			code = append(code, hexBytes(fmt.Sprintf("66 81 83 %02x 01 00 00 34 92", i%16*8))...) // add word [rbx+0x1NN], 0x9234
		} else {
			code = append(code, hexBytes("49 39 c0 74 00")...) // cmp r8, rax; je +0 (a side exit)
		}
	}
	code = cpu.Cat(code, cpu.Stop())
	for s := range int64(3) {
		res, d := cpu.CompareDirect(t, x, code, memSetup(s, nil), 1000, warmData, false) // read-modify-write: no rerun
		if d != "" || res.First.Reason == cpu.ExitDeclined {
			t.Errorf("seed %d: %+v %s", s, res, d)
		}
	}
}
