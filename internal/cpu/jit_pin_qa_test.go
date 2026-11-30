package cpu_test

// QA tests of register pinning (J3a): readers of a pinned register that was
// changed earlier in the same native run must see the host register, not
// the stale copy in the CPU struct.

import (
	"strings"
	"testing"

	"winemu/internal/cpu"
)

// pinRepoint (after pinWrites, which leaves RBX, RSI, RSP pointers into the
// data chunk) gives the other address registers values that differ from the
// ones the block was entered with: RCX, RDX small indices, R8, R9 pointers.
var pinRepoint = []string{
	"b9 01 00 00 00", // mov ecx, 1
	"ba 02 00 00 00", // mov edx, 2
	"4c 8d 43 10",    // lea r8, [rbx+0x10]
	"4c 8d 4e 20",    // lea r9, [rsi+0x20]
}

// pinStaleReaders read registers written natively just before: every
// address form (ea's general path with base and index, the base + disp
// kinds, lea, the stack ops), with RSP, R8, R9 as base and RCX, RDX as index.
var pinStaleReaders = []string{
	"48 8b 04 cc",       // mov rax, [rsp+rcx*8] (general EA, base RSP)
	"48 8b 44 24 08",    // mov rax, [rsp+8]
	"48 89 44 d4 08",    // mov [rsp+rdx*8+8], rax
	"48 8d 04 4c",       // lea rax, [rsp+rcx*2]
	"8d 44 14 03",       // lea eax, [rsp+rdx+3]
	"49 8b 04 c8",       // mov rax, [r8+rcx*8]
	"49 8b 40 08",       // mov rax, [r8+8]
	"49 8b 04 d1",       // mov rax, [r9+rdx*8]
	"49 8b 41 08",       // mov rax, [r9+8]
	"4d 89 0c c8",       // mov [r8+rcx*8], r9
	"49 01 04 d1",       // add [r9+rdx*8], rax
	"66 41 ff 04 c8",    // inc word [r8+rcx*8]
	"49 0f bf 04 c8",    // movsx rax, word [r8+rcx*8]
	"41 0f b6 44 d1 01", // movzx eax, byte [r9+rdx*8+1]
	"54",                // push rsp
	"41 50",             // push r8
	"5c",                // pop rsp
	"41 59",             // pop r9
	"ff 34 cc",          // push qword [rsp+rcx*8]: not translated or a stop, still exact
	"48 87 0c 24",       // xchg [rsp], rcx: likewise
	"48 d3 e7",          // shl rdi, cl
	"d3 e8",             // shr eax, cl
	"c2 10 00",          // ret 0x10
	"c3",                // ret
	"41 ff e0",          // jmp r8
	"41 ff d1",          // call r9
	"ff 24 cc",          // jmp [rsp+rcx*8]
	"41 ff 14 d1",       // call [r9+rdx*8]
}

// With warm tables the whole block runs natively (no slow-path stop hides a
// wrong address): pinWrites, the repointing, then one reader. A reader that
// took a register from the CPU struct would compute with the entry value.
func TestJITPinStaleReads(t *testing.T) {
	x := newExec(t, 64<<20)
	run := func(name, op string, native bool) {
		t.Helper()
		code := cpu.Cat(pinCode(pinWrites, pinRepoint, []string{op}), cpu.Stop())
		for s := range int64(4) {
			res, d := cpu.CompareDirect(t, x, code, memSetup(s, nil), 1000, warmData, false)
			if d != "" || res.First.Reason == cpu.ExitDeclined || native && res.First.Reason == cpu.ExitSlowPath {
				t.Errorf("%s %s seed %d: %+v %s", name, op, s, res.First, d)
			}
		}
	}
	for i, op := range pinStaleReaders {
		run("reader", op, i < 14) // the plain address forms: no stop before them
	}
	for _, mc := range memCases {
		if mc.fast == 0 || strings.HasPrefix(mc.code, "48 8b 05") || strings.HasPrefix(mc.code, "48 01 05") {
			continue // never fast, or RIP-relative (the prefix moves it)
		}
		run(mc.kind.String(), mc.code, false)
	}
}
