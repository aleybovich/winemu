package cpu_test

// Audit of the JIT's host register conventions (plan-jit.md H1; the review of
// base-31 found them enforced by comments only). The conventions, from
// internal/jit/translate.go, exit.go, deadrec.go, reuse.go, indirect.go and
// docs/jit.md "Register conventions (audit)":
//
//   - X19 (StateReg) is written once, by the Call entry's MOV X19, X0.
//   - X18, X28, X29, X30 and SP are never written (no BL/BLR either: R30
//     points into Call until the one RET of the shared write-back tail).
//   - The pinned guest registers (X20..X27, X14, X15) are loaded by the Call
//     entry (LDP from the state) and otherwise written only as complete
//     64-bit guest register writes: MOV Xp, Xs (store, storeRaw) and the
//     in-place update Xp = Xp + constant (bump).
//   - X16 (ScratchReg) belongs to the head (budget), the refunds, the exits
//     (ADR self, exit fields), the anchor of probe reuse (ADD X16, X8, X10 and
//     MOV X16, #0) and the indirect probe; no body temporary.
//   - X7, X17 and X5 hold the fields of a deferred lazy-flag record between
//     ops: written only by MOV Xh, Xs (X17 also by the indirect probe, after
//     the last op; X5 also by the deliberate bug of a Broken executor).
//
// The test translates a broad corpus, decodes every emitted instruction for
// the general registers it writes, and fails on a write outside the
// sanctioned forms above. An encoding the decoder does not know fails the
// test too, so a new instruction class of the encoder must be entered here
// (with its destination) before it can be emitted.

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/jit/a64"
)

const a64SP = 32 // the stack pointer in a64Writes' results (0..30: X0..X30)

// a64Writes returns the general registers instruction w writes, for the
// instruction classes internal/jit/a64 emits; ok is false for any other
// encoding. Writes to V registers, to memory and to NZCV are not reported.
func a64Writes(w uint32) (regs []uint8, ok bool) {
	rd, rn, rt2 := uint8(w&31), uint8(w>>5&31), uint8(w>>10&31)
	gp := func(rs ...uint8) ([]uint8, bool) { // 31: the zero register
		var out []uint8
		for _, r := range rs {
			if r != 31 {
				out = append(out, r)
			}
		}
		return out, true
	}
	sp := func(r uint8) ([]uint8, bool) { // 31: SP
		if r == 31 {
			return []uint8{a64SP}, true
		}
		return []uint8{r}, true
	}
	none := func() ([]uint8, bool) { return nil, true }
	switch {
	// system, exceptions, branches
	case w == 0xd503201f, w == 0xd500401f: // NOP, CFINV
		return none()
	case w&0xffffffe0 == 0xd53b4200: // MRS Xt, NZCV
		return gp(rd)
	case w&0xffffffe0 == 0xd51b4200: // MSR NZCV, Xt
		return none()
	case w&0xffe0001f == 0xd4200000: // BRK
		return none()
	case w == 0xd65f03c0, w&0xfffffc1f == 0xd61f0000: // RET, BR
		return none()
	case w&0xfffffc1f == 0xd63f0000, w&0xfc000000 == 0x94000000: // BLR, BL
		return []uint8{30}, true
	case w&0xfc000000 == 0x14000000, w&0xff000010 == 0x54000000: // B, B.cond
		return none()
	case w&0x7e000000 == 0x34000000, w&0x7e000000 == 0x36000000: // CBZ/CBNZ, TBZ/TBNZ
		return none()

	// data processing, immediate
	case w&0x1f000000 == 0x10000000: // ADR, ADRP
		return gp(rd)
	case w&0x1f800000 == 0x11000000: // ADD/SUB(S) immediate
		if w>>29&1 != 0 {
			return gp(rd)
		}
		return sp(rd)
	case w&0x1f800000 == 0x12000000: // AND/ORR/EOR/ANDS immediate
		if w>>29&3 == 3 {
			return gp(rd)
		}
		return sp(rd)
	case w&0x1f800000 == 0x12800000 && w>>29&3 != 1: // MOVN, MOVZ, MOVK
		return gp(rd)
	case w&0x1f800000 == 0x13000000 && w>>29&3 != 3: // SBFM, BFM, UBFM
		return gp(rd)
	case w&0x7f800000 == 0x13800000: // EXTR
		return gp(rd)

	// loads and stores
	case w&0x3fbffc00 == 0x089ffc00: // STLR*, LDAR* (bit 22: load)
		if w>>22&1 != 0 {
			return gp(rd)
		}
		return none()
	case w&0x3a000000 == 0x28000000 && w>>23&3 != 0: // LDP/STP (offset, pre-, post-index)
		var out []uint8
		if w>>26&1 == 0 && w>>22&1 != 0 {
			out, _ = gp(rd, rt2)
		}
		if w>>23&3 != 2 { // writeback
			b, _ := sp(rn)
			out = append(out, b...)
		}
		return out, true
	case w&0x3b000000 == 0x39000000, // LDR/STR [Xn, #imm] (scaled)
		w&0x3b200c00 == 0x38200800, // [Xn, Xm, ext]
		w&0x3b200c00 == 0x38000000, // LDUR/STUR
		w&0x3b200400 == 0x38000400: // pre- / post-index
		var out []uint8
		simd, opc, size := w>>26&1 != 0, w>>22&3, w>>30
		switch {
		case simd:
		case size == 3 && opc == 2: // PRFM
			return nil, false
		case opc != 0:
			out, _ = gp(rd)
		}
		if w&0x3b200400 == 0x38000400 { // writeback
			b, _ := sp(rn)
			out = append(out, b...)
		}
		return out, true

	// data processing, register
	case w&0x1f000000 == 0x0a000000, // AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS shifted register
		w&0x1f200000 == 0x0b000000: // ADD/SUB(S) shifted register
		return gp(rd)
	case w&0x1f200000 == 0x0b200000: // ADD/SUB(S) extended register
		if w>>29&1 != 0 {
			return gp(rd)
		}
		return sp(rd)
	case w&0x1fe0fc00 == 0x1a000000: // ADC(S), SBC(S)
		return gp(rd)
	case w&0x3fe00410 == 0x3a400000: // CCMN, CCMP (register, immediate)
		return none()
	case w&0x1fe00000 == 0x1a800000, // CSEL, CSINC, CSINV, CSNEG
		w&0x5fe00000 == 0x1ac00000, // UDIV, SDIV, LSLV.., CRC32C*
		w&0x5fe00000 == 0x5ac00000, // RBIT, REV*, CLZ, CLS
		w&0x1f000000 == 0x1b000000: // MADD, MSUB, SMADDL, UMADDL, SMULH, UMULH
		return gp(rd)

	// scalar floating point
	case w&0xff3ffc00 == 0x1e204000, // FMOV Vd, Vn
		w&0xff200c00 == 0x1e200800, // FADD, FSUB, FMUL, FDIV
		w&0xff20fc1f == 0x1e202000: // FCMP
		return none()
	case w&0x7f20fc00 == 0x1e200000: // conversions between FP and general registers
		switch rmode, opc := w>>19&3, w>>16&7; {
		case rmode == 0 && (opc == 2 || opc == 7): // SCVTF, FMOV Vd, Xn
			return none()
		case rmode == 3 && opc == 0, rmode == 0 && opc == 6: // FCVTZS, FMOV Xd, Vn
			return gp(rd)
		}
		return nil, false

	// advanced SIMD
	case w&0x9fe08400 == 0x0e000400: // copies: DUP, INS, UMOV, SMOV
		switch op, imm4 := w>>29&1, w>>11&15; {
		case op == 1, imm4 == 1, imm4 == 3: // INS (element), DUP (general), INS (general)
			return none()
		case imm4 == 7, imm4 == 5: // UMOV, SMOV
			return gp(rd)
		}
		return nil, false
	case w&0xbf208c00 == 0x0e000800, // ZIP1, ZIP2 (permutes)
		w&0x9f200400 == 0x0e200400, // three registers of the same type
		w&0x9f3e0c00 == 0x0e200800, // two-register miscellaneous
		w&0x9f3e0c00 == 0x0e300800, // across lanes
		w&0x9ff80400 == 0x0f000400: // MOVI
		return none()
	}
	return nil, false
}

// auditStats counts the sanctioned forms an audit met (so that the corpus is
// known to exercise every convention).
type auditStats struct {
	blocks, words                  int
	pinMov, pinBump                int
	holdA, holdB, holdR            int // MOV X7 / X17 / X5
	anchors, anchorClears          int
	probes, refunds, exitADR, bugs int
}

// auditInfo is what an audit knows about a block besides its code.
type auditInfo struct {
	wb       []uint32 // the write-back of the pinned registers (Executor.WriteBack)
	pinned   [32]bool
	indirect bool // the block probes the indirect table before its final stub
	final    int  // word index of the final stub's patch site
	broken   bool // translated by a Broken executor (X5 is rBug)
}

const (
	wMovX19X0  = 0xaa0003f3 // MOV X19, X0
	wBRX16     = 0xd61f0200 // BR X16
	wBRX11     = 0xd61f0160 // BR X11: the call of the executor's paged probe (emitWay)
	wRET       = 0xd65f03c0
	wAnchor    = 0x8b0a0110 // ADD X16, X8, X10
	indProbeLn = 8          // instructions of the indirect probe (emitIndProbe)
)

// movX reports whether w is MOV Xd, Xm (ORR Xd, XZR, Xm): a complete 64-bit
// register move.
func movX(w uint32) bool { return w&0xffe0ffe0 == 0xaa0003e0 }

// inPlaceConst reports whether w is Xd = Xd +/- constant: ADD/SUB Xd, Xd,
// #imm, or ADD Xd, Xd, X4 (addConst with the constant in rT).
func inPlaceConst(w uint32) bool {
	rd, rn := w&31, w>>5&31
	return rd == rn && (w&0xbf800000 == 0x91000000 || w&0xffe0fc00 == 0x8b000000 && w>>16&31 == 4)
}

// auditBlock checks the register conventions on the code of one translation
// and returns the violations.
func auditBlock(words []uint32, in auditInfo, st *auditStats) (bad []string) {
	fail := func(i int, format string, args ...any) {
		bad = append(bad, fmt.Sprintf("word %d (%08x): %s", i, words[i], fmt.Sprintf(format, args...)))
	}
	nwb := len(in.wb)
	probeLo, probeHi := -1, -1 // the indirect probe: the words before the final stub
	if in.indirect {
		probeLo, probeHi = in.final-indProbeLn, in.final
		if probeLo < 1+nwb+4 || words[probeHi-1] != wBRX16 {
			return []string{fmt.Sprintf("no indirect probe ending in BR X16 before the final stub at word %d", in.final)}
		}
		st.probes++
	}
	var loaded [32]bool
	rets := 0
	st.blocks++
	st.words += len(words)
	for i, w := range words {
		regs, ok := a64Writes(w)
		if !ok {
			fail(i, "encoding unknown to the audit's decoder (enter its class and destination in a64Writes)")
			continue
		}
		inProbe := i >= probeLo && i < probeHi
		switch {
		case w == wRET:
			rets++
			if i < nwb || !equalWords(words[i-nwb:i], in.wb) {
				fail(i, "RET not preceded by the write-back of the pinned registers")
			}
		case w == wBRX11: // the call of the paged probe, which returns into its translation
			if inProbe {
				fail(i, "BR X11 inside the indirect probe")
			}
		case w&0xfffffc1f == 0xd61f0000: // BR
			if !inProbe || i != probeHi-1 || w != wBRX16 {
				fail(i, "BR outside the indirect probe")
			}
		}
		for _, r := range regs {
			switch {
			case r == 19:
				if i != 0 || w != wMovX19X0 {
					fail(i, "writes X19 (StateReg) other than by the Call entry's MOV X19, X0")
				}
			case r == a64SP, r == 18, r >= 28 && r <= 30:
				fail(i, "writes a register generated code must preserve (X18, X28..X30, SP: %d)", r)
			case in.pinned[r]:
				switch {
				case i >= 1 && i <= nwb: // the Call entry's load from the state
					if w&0xffc003e0 != 0xa9400260 && w&0xffc003e0 != 0xf9400260 {
						fail(i, "the Call entry's pin load is not LDP/LDR from [X19]")
					}
					loaded[r] = true
				case movX(w):
					st.pinMov++
				case inPlaceConst(w):
					st.pinBump++
				default:
					fail(i, "writes pinned register X%d other than by MOV X%d, Xs or an in-place constant add", r, r)
				}
			case r == 16:
				switch {
				case inProbe:
				case w&0xffc003ff == 0xf9400270: // LDR X16, [X19, #off]: budget (head, refund)
				case w&0xbf8003ff == 0x91000210: // ADD/SUB X16, X16, #imm: charge, refund
					st.refunds++
				case w&0x9f00001f == 0x10000010: // ADR X16, self / chain
					st.exitADR++
				case w&0x1f80001f == 0x12800010 && w>>29&3 != 1: // MOVZ/MOVN/MOVK: exit fields, anchor = 0
					if w == 0xd2800010 {
						st.anchorClears++
					}
				case w == wAnchor:
					st.anchors++
				default:
					fail(i, "writes X16 (ScratchReg) outside the head, refund, exit, anchor and probe forms")
				}
			case r == 17:
				switch {
				case inProbe:
				case movX(w):
					st.holdB++
				default:
					fail(i, "writes X17 other than by the hold MOV of a deferred record or the indirect probe")
				}
			case r == 7:
				if !movX(w) {
					fail(i, "writes X7 other than by the hold MOV of a deferred record")
				}
				st.holdA++
			case r == 5:
				switch {
				case movX(w):
					st.holdR++
				case in.broken && w&0xff800000 == 0xd2000000: // EOR X5, Xs, #imm: rBug
					st.bugs++
				default:
					fail(i, "writes X5 other than by the hold MOV of a deferred record")
				}
			}
		}
	}
	if len(words) == 0 || words[0] != wMovX19X0 {
		bad = append(bad, "the code does not start with MOV X19, X0")
	}
	for r, p := range in.pinned {
		if p && !loaded[r] {
			bad = append(bad, fmt.Sprintf("the Call entry does not load pinned register X%d", r))
		}
	}
	if rets != 1 {
		bad = append(bad, fmt.Sprintf("%d RET instructions, want the one of the shared write-back tail", rets))
	}
	return bad
}

func equalWords(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func codeWords(code []byte) []uint32 {
	w := make([]uint32, len(code)/4)
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(code[4*i:])
	}
	return w
}

// auditCorpus is the corpus of the audit: the translator tests' corpus
// (control transfers, memory forms, register forms) and blocks of every
// other generator of the JIT tests (the J2e6 integer forms, SSE moves and
// logic, SSE2, probe reuse, the combined fuzz), alone and mixed, and the
// blocks of reuseProgram (every kind of exit).
func auditCorpus(t testing.TB) []*cpu.Block {
	t.Helper()
	blocks := translateCorpus(t, 600)
	r := rand.New(rand.NewSource(77))
	gens := []func(*rand.Rand) []byte{genInstr, genMemInstr, genJ2e6Instr, genSseInstr, genSse2Instr, genReuseInstr, genComboInstr}
	for i := range 2100 {
		var code []byte
		for range 1 + r.Intn(20) {
			g := gens[i%len(gens)]
			if i%3 == 0 { // mixed
				g = gens[r.Intn(len(gens))]
			}
			code = append(code, g(r)...)
		}
		if i%5 == 0 { // ends in ret: the indirect probe
			code = append(code, 0xc3)
		}
		c := cpu.TMachine(t, cpu.EngineBlock, cpu.Cat(code, cpu.Stop()), nil)
		if b := cpu.DecodeBlock(c); b != nil && b.Len() != 0 {
			blocks = append(blocks, b)
		}
	}
	code, starts := reuseProgram()
	c := cpu.TMachine(t, cpu.EngineBlock, code, nil)
	for _, ip := range starts {
		if b := cpu.NextBlock(c, ip); b != nil && b.Len() != 0 {
			blocks = append(blocks, b)
		}
	}
	return blocks
}

// auditInfoOf is the auditInfo of the block p translated last.
func auditInfoOf(t testing.TB, x *jit.Executor, p *jit.Probe, broken bool) auditInfo {
	t.Helper()
	in := auditInfo{wb: x.WriteBack(), broken: broken}
	for _, r := range []uint8{20, 21, 22, 23, 24, 25, 26, 27, 14, 15} {
		in.pinned[r] = true
	}
	exits, _, indirect := p.Exits()
	if len(exits) == 0 || exits[0].Kind != jit.ProbeFinal {
		t.Fatalf("no final stub: %+v", exits)
	}
	in.indirect, in.final = indirect, exits[0].Off/4
	return in
}

func TestJITRegisterConventions(t *testing.T) {
	x := newExec(t, 1<<20)
	blocks := auditCorpus(t)
	// the write-back stores exactly the pinned registers the audit assumes
	// (docs/jit.md "Register pinning": RAX..R9 in X20..X27, X14, X15)
	var stored [32]bool
	for _, w := range x.WriteBack() {
		if w&0xffc003e0 != 0xa9000260 { // STP Xt, Xt2, [X19, #off]
			t.Fatalf("write-back word %08x is not STP to [X19]", w)
		}
		stored[w&31], stored[w>>10&31] = true, true
	}
	for r := range stored {
		if want := r >= 20 && r <= 27 || r == 14 || r == 15; stored[r] != want {
			t.Fatalf("pinned set changed: X%d written back %v; update the audit and docs/jit.md", r, stored[r])
		}
	}
	type setting struct {
		name   string
		broken jit.Broken
		count  bool
	}
	var total auditStats
	failures := 0
	for _, s := range []setting{{"plain", jit.BrokenNone, false}, {"count", jit.BrokenNone, true},
		{"BrokenFlags", jit.BrokenFlags, false}, {"BrokenResult", jit.BrokenResult, false}, {"BrokenCond", jit.BrokenCond, false}} {
		x.SetBroken(s.broken)
		x.SetCountMem(s.count)
		p := newProbe(t, x)
		var st auditStats
		for i, b := range blocks {
			code, err := p.Translate(b)
			if err != nil {
				t.Fatalf("%s: block %d (%#x): %v", s.name, i, b.IP(), err)
			}
			if code == nil {
				continue
			}
			for _, v := range auditBlock(codeWords(code), auditInfoOf(t, x, p, s.broken != jit.BrokenNone), &st) {
				t.Errorf("%s: block %d (%d ops): %s", s.name, i, b.Len(), v)
				if failures++; failures > 20 {
					t.Fatal("too many violations")
				}
			}
		}
		t.Logf("%s: %d blocks, %d instructions: pinned MOV %d, in-place %d; hold X7 %d X17 %d X5 %d; anchors %d (+%d cleared); indirect probes %d; X5 bug writes %d",
			s.name, st.blocks, st.words, st.pinMov, st.pinBump, st.holdA, st.holdB, st.holdR, st.anchors, st.anchorClears, st.probes, st.bugs)
		if s.broken == jit.BrokenNone && !s.count {
			total = st
		}
		if (s.broken == jit.BrokenResult || s.broken == jit.BrokenFlags) && st.bugs == 0 {
			t.Errorf("%s: no write of X5 by the deliberate bug", s.name)
		}
	}
	x.SetBroken(jit.BrokenNone)
	x.SetCountMem(false)
	// the corpus exercises every convention the audit knows
	if total.blocks < 1500 || total.pinMov == 0 || total.pinBump == 0 || total.holdA == 0 || total.holdB == 0 || total.holdR == 0 ||
		total.anchors == 0 || total.anchorClears == 0 || total.probes == 0 || total.refunds == 0 || total.exitADR == 0 {
		t.Errorf("the corpus does not reach every sanctioned form: %+v", total)
	}
}

// The audit itself: a block with one body instruction replaced by a
// violation of each convention is reported, the block as translated is not.
func TestJITRegisterAuditDetects(t *testing.T) {
	x := newExec(t, 1<<20)
	p := newProbe(t, x)
	// add rax, 2 ; mov [rbx], rax ; ret: a body, a memory op, the indirect probe
	c := cpu.TMachine(t, cpu.EngineBlock, cpu.Cat(hexBytes("48 83 c0 02 48 89 03 c3"), cpu.Stop()), nil)
	code, err := p.Translate(cpu.DecodeBlock(c))
	if err != nil || code == nil {
		t.Fatalf("not translated: %v", err)
	}
	words := codeWords(code)
	in := auditInfoOf(t, x, p, false)
	if !in.indirect {
		t.Fatal("no indirect probe")
	}
	var st auditStats
	if bad := auditBlock(words, in, &st); len(bad) != 0 {
		t.Fatalf("the unmodified block: %v", bad)
	}
	at := 1 + len(in.wb) + 4 // the first body instruction (after MOV X19, the pin load and the head)
	if at >= in.final-indProbeLn {
		t.Fatalf("body of %d words too short", in.final)
	}
	one := func(f func(a *a64.Asm)) uint32 {
		var a a64.Asm
		f(&a)
		w, err := a.Finish()
		if err != nil || len(w) != 1 {
			t.Fatalf("assembling a violation: %v (%d words)", err, len(w))
		}
		return w[0]
	}
	for _, v := range []struct {
		name string
		w    uint32
	}{
		{"32-bit write of a pinned register", one(func(a *a64.Asm) { a.MOV(a64.W20, a64.W0) })},
		{"load into a pinned register", one(func(a *a64.Asm) { a.LDR(a64.X21, a64.Off(a64.X19, 8)) })},
		{"pinned register computed from another", one(func(a *a64.Asm) { a.ADDImm(a64.X22, a64.X0, 1) })},
		{"pinned register as an ALU destination", one(func(a *a64.Asm) { a.ADD(a64.X14, a64.X14, a64.X0) })},
		{"pinned register by LDP outside the entry", one(func(a *a64.Asm) { a.LDP(a64.X26, a64.X27, a64.Off(a64.X19, 16)) })},
		{"StateReg", one(func(a *a64.Asm) { a.MOV(a64.X19, a64.X1) })},
		{"X16 as a temporary", one(func(a *a64.Asm) { a.LDR(a64.X16, a64.Off(a64.X8, 0)) })},
		{"X16 by MOV", one(func(a *a64.Asm) { a.MOV(a64.X16, a64.X3) })},
		{"X7 as a temporary", one(func(a *a64.Asm) { a.ADDImm(a64.X7, a64.X7, 1) })},
		{"X17 as a temporary", one(func(a *a64.Asm) { a.MOV(a64.W17, a64.W0) })},
		{"X5 as a temporary", one(func(a *a64.Asm) { a.ADDImm(a64.X5, a64.X0, 1) })},
		{"X18", one(func(a *a64.Asm) { a.MOV(a64.X18, a64.X0) })},
		{"X28", one(func(a *a64.Asm) { a.MovImm(a64.X28, 1) })},
		{"X29", one(func(a *a64.Asm) { a.MOV(a64.X29, a64.X0) })},
		{"X30", one(func(a *a64.Asm) { a.MOV(a64.X30, a64.X0) })},
		{"SP", one(func(a *a64.Asm) { a.ADDImm(a64.SP, a64.SP, 16) })},
		{"SP by writeback", one(func(a *a64.Asm) { a.STP(a64.X0, a64.X1, a64.PreIndex(a64.SP, -16)) })},
		{"BLR", one(func(a *a64.Asm) { a.BLR(a64.X0) })},
		{"BL", 0x94000001},
		{"BR outside the probe", wBRX16},
		{"a second RET", wRET},
		{"unknown encoding (UDF)", 0x00000000},
		{"unknown encoding (CLREX)", 0xd503305f},
		{"unknown encoding (LDXR)", 0xc85f7c00},
		{"unknown encoding (PRFM)", 0xf9800000},
	} {
		mod := append([]uint32(nil), words...)
		mod[at] = v.w
		var st auditStats
		if bad := auditBlock(mod, in, &st); len(bad) == 0 {
			t.Errorf("%s (%08x): not reported", v.name, v.w)
		}
	}
	// positional rules: the entry and the tail
	for _, v := range []struct {
		name string
		at   int
		w    uint32
	}{
		{"the Call entry's MOV X19, X0 missing", 0, 0xd503201f},
		{"a pin load missing", 1, 0xd503201f},
	} {
		mod := append([]uint32(nil), words...)
		mod[v.at] = v.w
		var st auditStats
		if bad := auditBlock(mod, in, &st); len(bad) == 0 {
			t.Errorf("%s: not reported", v.name)
		}
	}
}
