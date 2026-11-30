package jit

import (
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"winemu/internal/jit/a64"
)

// exitState is the test state block (heap-allocated by every test, §3.1).
type exitState struct {
	Reason, Op, Retired, Pad uint32
	Aux                      uint64
	Budget                   int64
	Counter                  uint64
}

var testLayout = ExitLayout{
	Reason:  int32(unsafe.Offsetof(exitState{}.Reason)),
	Op:      int32(unsafe.Offsetof(exitState{}.Op)),
	Retired: int32(unsafe.Offsetof(exitState{}.Retired)),
	Aux:     int32(unsafe.Offsetof(exitState{}.Aux)),
	Budget:  int32(unsafe.Offsetof(exitState{}.Budget)),
}

var counterOff = int64(unsafe.Offsetof(exitState{}.Counter))

// pinLayout is testLayout with pins: X20, X21 at 64, 72 (one pair), X14 at
// 88 (alone: 80 is not pinned), X22, X15 at 496, 504 (the last pair LDP/STP
// reach) — the assembler sources of fragments assume these.
var pinLayout = func() ExitLayout {
	l := testLayout
	for _, p := range []Pin{{a64.X20, 64}, {a64.X21, 72}, {a64.X14, 88}, {a64.X22, 496}, {a64.X15, 504}} {
		l.Pins.P[l.Pins.N] = p
		l.Pins.N++
	}
	return l
}()

// fragment is one emitter case and its assembler source. testLayout puts
// Reason at 0, Op at 4, Retired at 8, Aux at 16, Budget at 24.
type fragment struct {
	name string
	emit func(a *a64.Asm) error
	asm  string
}

func fragments() []fragment {
	l := testLayout
	return []fragment{
		{"stub", func(a *a64.Asm) error { _, err := EmitStub(a, l, 3, 5, 0); return err }, `
Lstub: nop
	adr x16, Lstub
	str x16, [x19, #16]
	movz w16, #1
	str w16, [x19]
	movz w16, #3
	str w16, [x19, #4]
	movz w16, #5
	str w16, [x19, #8]
	ret`},
		{"stub with refund", func(a *a64.Asm) error {
			start := a.Offset()
			off, err := EmitStub(a, l, 3, 5, 9)
			if err == nil && off-start != StubRefundSize {
				err = fmt.Errorf("refund prefix is %d bytes, want %d", off-start, StubRefundSize)
			}
			return err
		}, `
	ldr x16, [x19, #24]
	add x16, x16, #9
	str x16, [x19, #24]
Lstub2: nop
	adr x16, Lstub2
	str x16, [x19, #16]
	movz w16, #1
	str w16, [x19]
	movz w16, #3
	str w16, [x19, #4]
	movz w16, #5
	str w16, [x19, #8]
	ret`},
		{"refund", func(a *a64.Asm) error { return EmitRefund(a, l, 4095) }, `
	ldr x16, [x19, #24]
	add x16, x16, #4095
	str x16, [x19, #24]`},
		{"head+budget exit", func(a *a64.Asm) error {
			h, err := EmitHead(a, l, 7)
			if err != nil {
				return err
			}
			return EmitBudgetExit(a, l, h)
		}, `
	mov x19, x0
Lchain: ldr x16, [x19, #24]
	sub x16, x16, #7
	tbnz x16, #63, Lbudget
	str x16, [x19, #24]
Lbudget: adr x16, Lchain
	str x16, [x19, #16]
	str wzr, [x19, #4]
	str wzr, [x19, #8]
	movz w16, #2
	str w16, [x19]
	ret`},
		{"exit imm", func(a *a64.Asm) error { return EmitExitImm(a, l, 9, 0x12345, 0, 0x1234) }, `
	movz x16, #0x1234
	str x16, [x19, #16]
	movz w16, #0x2345
	movk w16, #1, lsl #16
	str w16, [x19, #4]
	str wzr, [x19, #8]
	movz w16, #9
	str w16, [x19]
	ret`},
		{"pinned stub with refund", func(a *a64.Asm) error {
			start := a.Offset()
			off, err := EmitStub(a, pinLayout, 3, 5, 9)
			if err == nil && (off-start != StubRefundSize || a.Offset()-off != StubSizeOf(pinLayout) || StubSizeOf(pinLayout) != StubSize+12) {
				err = fmt.Errorf("pinned stub: refund %d, stub %d bytes", off-start, a.Offset()-off)
			}
			return err
		}, `
	ldr x16, [x19, #24]
	add x16, x16, #9
	str x16, [x19, #24]
Lstub3: nop
	adr x16, Lstub3
	stp x20, x21, [x19, #64]
	str x14, [x19, #88]
	stp x22, x15, [x19, #496]
	str x16, [x19, #16]
	movz w16, #1
	str w16, [x19]
	movz w16, #3
	str w16, [x19, #4]
	movz w16, #5
	str w16, [x19, #8]
	ret`},
		{"pinned head+budget exit", func(a *a64.Asm) error {
			h, err := EmitHead(a, pinLayout, 7)
			if err != nil {
				return err
			}
			if h.Entry != 0 || h.Chain != 4+pinLayout.WriteBackSize() {
				return fmt.Errorf("pinned head: entry %d chain %d", h.Entry, h.Chain)
			}
			return EmitBudgetExit(a, pinLayout, h)
		}, `
	mov x19, x0
	ldp x20, x21, [x19, #64]
	ldr x14, [x19, #88]
	ldp x22, x15, [x19, #496]
Lchain2: ldr x16, [x19, #24]
	sub x16, x16, #7
	tbnz x16, #63, Lbudget2
	str x16, [x19, #24]
Lbudget2: adr x16, Lchain2
	str x16, [x19, #16]
	stp x20, x21, [x19, #64]
	str x14, [x19, #88]
	stp x22, x15, [x19, #496]
	str wzr, [x19, #4]
	str wzr, [x19, #8]
	movz w16, #2
	str w16, [x19]
	ret`},
		{"pinned exit reg", func(a *a64.Asm) error { return EmitExitReg(a, pinLayout, 4, 1, 2, a64.X16) }, `
	str x16, [x19, #16]
	stp x20, x21, [x19, #64]
	str x14, [x19, #88]
	stp x22, x15, [x19, #496]
	movz w16, #1
	str w16, [x19, #4]
	movz w16, #2
	str w16, [x19, #8]
	movz w16, #4
	str w16, [x19]
	ret`},
		{"exit reg", func(a *a64.Asm) error { return EmitExitReg(a, l, 4, 1, 2, a64.X5) }, `
	str x5, [x19, #16]
	movz w16, #1
	str w16, [x19, #4]
	movz w16, #2
	str w16, [x19, #8]
	movz w16, #4
	str w16, [x19]
	ret`},
	}
}

// TestFragmentsAgainstClang compares the emitted words of every fragment
// with the system assembler's output for the listed source.
func TestFragmentsAgainstClang(t *testing.T) {
	if l := testLayout; l != (ExitLayout{Reason: 0, Op: 4, Retired: 8, Aux: 16, Budget: 24}) {
		t.Fatalf("test layout %+v: the assembler sources assume 0/4/8/16/24", l)
	}
	clang, err := exec.LookPath("clang")
	if err != nil || runtime.GOOS != "darwin" {
		t.Skip("needs clang with the arm64-apple-macos target (darwin)")
	}
	frs := fragments()
	var src strings.Builder
	for _, f := range frs {
		src.WriteString(f.asm + "\n.long 0\n")
	}
	dir := t.TempDir()
	s, o := filepath.Join(dir, "f.s"), filepath.Join(dir, "f.o")
	if err := os.WriteFile(s, []byte(src.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(clang, "-target", "arm64-apple-macos", "-c", s, "-o", o).CombinedOutput(); err != nil {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	words := machoText(t, o)
	var chunks [][]uint32
	cur := []uint32{}
	for _, w := range words {
		if w == 0 {
			chunks = append(chunks, cur)
			cur = []uint32{}
			continue
		}
		cur = append(cur, w)
	}
	if len(chunks) != len(frs) {
		t.Fatalf("assembler produced %d fragments, want %d", len(chunks), len(frs))
	}
	for i, f := range frs {
		var a a64.Asm
		if err := f.emit(&a); err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		got, err := a.Finish()
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if fmt.Sprintf("%08x", got) != fmt.Sprintf("%08x", chunks[i]) {
			t.Errorf("%s:\n got   %08x\n clang %08x", f.name, got, chunks[i])
		}
	}
}

func machoText(t *testing.T, path string) []uint32 {
	t.Helper()
	f, err := macho.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := f.Section("__text")
	if s == nil || len(s.Relocs) != 0 {
		t.Fatal("no __text section, or unresolved relocations")
	}
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	ws := make([]uint32, len(data)/4)
	for i := range ws {
		ws[i] = binary.LittleEndian.Uint32(data[4*i:])
	}
	return ws
}

func TestStubPatchWords(t *testing.T) {
	// The patch site toggles between NOP and B only (the concurrency
	// argument in stub.go); check those words against the encoder.
	var a a64.Asm
	a.NOP()
	w, _ := a.Finish()
	if stubNOP != w[0] {
		t.Fatalf("stubNOP %08x, NOP %08x", stubNOP, w[0])
	}
	b, err := a64.EncodeB(-1 << 20)
	if err != nil || !isStub(b, stubADR) || isStub(stubADR, stubADR) {
		t.Fatalf("isStub: B=%08x err=%v", b, err)
	}
}

func TestEmitterErrors(t *testing.T) {
	var a a64.Asm
	bad := []ExitLayout{
		{Reason: 0, Op: 0, Retired: 8, Aux: 16, Budget: 24},  // overlap
		{Reason: 0, Op: 4, Retired: 8, Aux: 12, Budget: 24},  // misaligned aux
		{Reason: -4, Op: 4, Retired: 8, Aux: 16, Budget: 24}, // negative
		{Reason: 0, Op: 4, Retired: 8, Aux: 16, Budget: 8 * 4096},
		{Reason: 0, Op: 4, Retired: 8, Aux: 16, Budget: 12}, // misaligned budget
	}
	pin := func(ps ...Pin) ExitLayout {
		l := testLayout
		l.Pins.N = copy(l.Pins.P[:], ps)
		return l
	}
	bad = append(bad,
		pin(Pin{a64.X16, 64}),                   // ScratchReg
		pin(Pin{a64.X17, 64}),                   // the probe's scratch
		pin(Pin{a64.X19, 64}),                   // StateReg
		pin(Pin{a64.X28, 64}),                   // g
		pin(Pin{a64.W20, 64}),                   // a W register
		pin(Pin{a64.X20, 68}),                   // misaligned
		pin(Pin{a64.X20, 16}),                   // overlaps Aux
		pin(Pin{a64.X20, 64}, Pin{a64.X20, 72}), // one register twice
		pin(Pin{a64.X20, 64}, Pin{a64.X21, 64}), // one word twice
		pin(Pin{a64.X20, 8 * 4096}),             // beyond LDR/STR reach
	)
	if l := (ExitLayout{Reason: 0, Op: 4, Retired: 8, Aux: 16, Budget: 24, Pins: PinSet{N: MaxPins + 1}}); l.Validate() == nil {
		t.Error("Validate accepted too many pins")
	}
	if err := pinLayout.Validate(); err != nil {
		t.Errorf("pinLayout: %v", err)
	}
	for _, l := range bad {
		if l.Validate() == nil {
			t.Errorf("%+v: Validate accepted", l)
		}
		if _, err := EmitStub(&a, l, 0, 0, 0); err == nil {
			t.Errorf("%+v: EmitStub accepted", l)
		}
	}
	if _, err := EmitStub(&a, testLayout, MaxStubField+1, 0, 0); err == nil {
		t.Error("EmitStub accepted op > MaxStubField")
	}
	if _, err := EmitStub(&a, testLayout, 0, MaxStubField+1, 0); err == nil {
		t.Error("EmitStub accepted retired > MaxStubField")
	}
	if _, err := EmitStub(&a, testLayout, 0, 0, MaxBlockInsns+1); err == nil {
		t.Error("EmitStub accepted a refund above MaxBlockInsns")
	}
	if err := EmitRefund(&a, testLayout, MaxBlockInsns+1); err == nil {
		t.Error("EmitRefund accepted more than MaxBlockInsns")
	}
	if err := EmitRefund(&a, testLayout, 0); err != nil {
		t.Errorf("EmitRefund(0): %v", err)
	}
	if _, err := EmitHead(&a, testLayout, 0); err == nil {
		t.Error("EmitHead accepted 0 instructions")
	}
	if _, err := EmitHead(&a, testLayout, MaxBlockInsns+1); err == nil {
		t.Error("EmitHead accepted too many instructions")
	}
	if err := EmitExitReg(&a, testLayout, 1, 0, 0, a64.W5); err == nil {
		t.Error("EmitExitReg accepted a W register")
	}
	if a.Len() != 0 {
		t.Errorf("rejected calls emitted %d words", a.Len())
	}
	// A TBNZ beyond 32 KiB is reported by Finish.
	h, err := EmitHead(&a, testLayout, 1)
	if err != nil {
		t.Fatal(err)
	}
	for range 9000 {
		a.NOP()
	}
	if err := EmitBudgetExit(&a, testLayout, h); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Finish(); !errors.Is(err, a64.ErrRange) {
		t.Errorf("far budget exit: %v, want ErrRange", err)
	}
}

func TestStubSize(t *testing.T) {
	var a a64.Asm
	for _, v := range []uint32{0, 1, MaxStubField} {
		off, err := EmitStub(&a, testLayout, v, v, 0)
		if err != nil || a.Offset()-off != StubSize {
			t.Fatalf("stub(%d): off %d len %d err %v", v, off, a.Offset()-off, err)
		}
		off, err = EmitStub(&a, pinLayout, v, v, 0)
		if err != nil || a.Offset()-off != StubSizeOf(pinLayout) {
			t.Fatalf("pinned stub(%d): off %d len %d err %v", v, off, a.Offset()-off, err)
		}
	}
}

// The layout of an assembled block with pins: stubs of StubSize bytes
// (signature words unchanged, B tail last), the budget exit ending in B
// tail, then the one shared tail (write-back, RET), then the block's Tail.
func TestBlockSharedTailLayout(t *testing.T) {
	ar, err := NewArena(1 << 14)
	if err != nil {
		t.Skip(err) // no executable memory on this host
	}
	defer ar.Close()
	l := pinLayout
	blk, err := AssembleBlock(ar, l, BlockSpec{Insns: 7, Stubs: []StubSpec{{1, 7}, {2, 3}},
		Body: func(a *a64.Asm, _ []a64.Label) { a.NOP() },
		Tail: func(a *a64.Asm) { a.BRK(1) }})
	if err != nil {
		t.Fatal(err)
	}
	var w []uint32
	if err := ar.Write(blk.Base, blk.Size, func(b []byte) {
		for i := 0; i < len(b); i += 4 {
			w = append(w, binary.LittleEndian.Uint32(b[i:]))
		}
	}); err != nil {
		t.Fatal(err)
	}
	var wa a64.Asm
	emitWriteBack(&wa, l)
	wa.RET()
	tailWords, _ := wa.Finish()
	// head: MOV, 3 loads, LDR, SUB, TBNZ, STR; body NOP; stub 0; refund + stub 1;
	// budget exit: ADR, STR aux, STR WZR ×2, MOVZ, STR, B; tail; BRK
	stub0 := 4 + l.WriteBackSize() + 16 + 4
	stub1 := stub0 + StubSize + StubRefundSize
	budget := stub1 + StubSize
	tail := budget + 28
	if got := []int{int(blk.Stubs[0].Addr - blk.Base), int(blk.Stubs[1].Addr - blk.Base)}; got[0] != stub0 || got[1] != stub1 {
		t.Fatalf("stubs at %v, want %d %d", got, stub0, stub1)
	}
	if want := tail + SharedTailSize(l) + 4; blk.Size != want || SharedTailSize(l) != 4*len(tailWords) {
		t.Fatalf("block of %d bytes, want %d (tail %d)", blk.Size, want, SharedTailSize(l))
	}
	for i, tw := range tailWords {
		if w[tail/4+i] != tw {
			t.Fatalf("tail word %d: %#x, want %#x", i, w[tail/4+i], tw)
		}
	}
	bTo := func(off int) uint32 { v, _ := a64.EncodeB(int64(tail - off)); return v }
	for _, off := range []int{stub0 + StubSize - 4, stub1 + StubSize - 4, tail - 4} {
		if w[off/4] != bTo(off) {
			t.Errorf("word at %d: %#x, want B tail", off, w[off/4])
		}
	}
	for _, s := range []int{stub0, stub1} {
		if !isStub(w[s/4], w[s/4+1]) || w[s/4] != stubNOP {
			t.Errorf("stub at %d: signature %#x %#x", s, w[s/4], w[s/4+1])
		}
	}
	n := 0
	for i, v := range w {
		if v == tailWords[len(tailWords)-1] { // RET
			n++
		}
		if v == tailWords[0] && i != tail/4 {
			t.Errorf("write-back outside the tail at %d", 4*i)
		}
	}
	if n != 1 {
		t.Errorf("%d RET, want 1", n)
	}
	// a layout without pins has no shared tail: every exit returns itself
	blk, err = AssembleBlock(ar, testLayout, BlockSpec{Insns: 1, Stubs: []StubSpec{{1, 1}}})
	if err != nil || blk.Size != 20+StubSize+28 || SharedTailSize(testLayout) != 0 {
		t.Fatalf("block without pins: %d bytes, %v", blk.Size, err)
	}
}
