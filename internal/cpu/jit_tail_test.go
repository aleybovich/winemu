package cpu_test

// The shared write-back tail (T1): every exit to Go of a translated block
// stores its own fields and branches to one write-back-and-return sequence.

import (
	"encoding/binary"
	"strings"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

const (
	wordRET = 0xd65f03c0
	wordNOP = 0xd503201f
	// ADR X16, .-4: the second word of every stub (its own patch site)
	wordADRSelf = 0x10fffff0
)

// bTarget decodes an unconditional B at byte offset off: its target offset.
func bTarget(w uint32, off int) (int, bool) {
	if w&0xfc000000 != 0x14000000 {
		return 0, false
	}
	return off + int(int32(w<<6)>>6)*4, true
}

// checkSharedTail decodes the code of the block p translated last: exactly
// one write-back sequence (followed by the only RET), and every exit —
// each stub, each slow-path exit, the budget exit — ends in B to it without
// a write-back or a return of its own; conditional branches stay in the
// block. It returns the number of exits per kind.
func checkSharedTail(t *testing.T, x *jit.Executor, p *jit.Probe, code []byte) (kinds [5]int, indirect bool) {
	t.Helper()
	w := make([]uint32, len(code)/4)
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(code[4*i:])
	}
	wb := x.WriteBack()
	if len(wb) != 5 {
		t.Fatalf("write-back of %d words, want 5 STP", len(wb))
	}
	tail, nret := -1, 0
	for i, v := range w {
		if v == wordRET {
			nret++
		}
		// any store of a pinned pair counts, wherever it is
		for j, s := range wb {
			if v != s {
				continue
			}
			if j != 0 && (tail < 0 || i != tail/4+j) {
				t.Fatalf("write-back word %d at %#x outside the tail", j, 4*i)
			}
			if j == 0 {
				if tail >= 0 {
					t.Fatalf("second write-back at %#x (first at %#x)", 4*i, tail)
				}
				tail = 4 * i
			}
		}
	}
	if tail < 0 || tail/4+len(wb) >= len(w) {
		t.Fatalf("no write-back tail in %d bytes", len(code))
	}
	for j, s := range wb {
		if w[tail/4+j] != s {
			t.Fatalf("tail at %#x: word %d is %#x, want %#x", tail, j, w[tail/4+j], s)
		}
	}
	if nret != 1 || w[tail/4+len(wb)] != wordRET {
		t.Fatalf("%d RET in the block, want one, right after the write-back at %#x", nret, tail)
	}
	exits, chain, indirect := p.Exits()
	toTail := 0
	for i, v := range w {
		if to, ok := bTarget(v, 4*i); ok && to == tail {
			toTail++
		}
	}
	if toTail != len(exits) {
		t.Fatalf("%d branches to the tail, %d exits", toTail, len(exits))
	}
	// the head's TBNZ X16, #63 leads to the budget exit
	tbnz := w[chain/4+2]
	if tbnz&0xfff8001f != 0xb7f80010 {
		t.Fatalf("no TBNZ at %#x: %#x", chain+8, tbnz)
	}
	budget := chain + 8 + int(int32(tbnz<<13)>>18)*4
	for _, e := range exits {
		kinds[e.Kind]++
		o := e.Off / 4
		switch e.Kind {
		case jit.ProbeBudget:
			if e.Off != budget {
				t.Fatalf("budget exit at %#x, the head branches to %#x", e.Off, budget)
			}
		case jit.ProbeSlow:
		default: // a stub: the signature Link/Unlink check, a fixed size, B tail last
			if w[o] != wordNOP || w[o+1] != wordADRSelf {
				t.Fatalf("stub at %#x: first words %#x %#x", e.Off, w[o], w[o+1])
			}
			if to, ok := bTarget(w[o+jit.StubSize/4-1], e.Off+jit.StubSize-4); !ok || to != tail {
				t.Fatalf("stub at %#x does not end in B tail (%#x)", e.Off, w[o+jit.StubSize/4-1])
			}
		}
		// straight-line code from the exit's first instruction to B tail
		for i := o; ; i++ {
			if i >= len(w) {
				t.Fatalf("exit at %#x runs off the block", e.Off)
			}
			if to, ok := bTarget(w[i], 4*i); ok {
				if to != tail {
					t.Fatalf("exit at %#x (kind %d) ends in B %#x, want the tail %#x", e.Off, e.Kind, to, tail)
				}
				break
			}
			if w[i] == wordRET || i >= tail/4 && i <= tail/4+len(wb) {
				t.Fatalf("exit at %#x (kind %d) reaches %#x without a branch to the tail", e.Off, e.Kind, 4*i)
			}
		}
	}
	// every PC-relative branch stays inside the block (Finish checked the
	// ranges; this checks the targets)
	for i, v := range w {
		var to int
		switch {
		case v&0x7c000000 == 0x14000000: // B, BL
			if v>>31 != 0 {
				t.Fatalf("BL at %#x", 4*i)
			}
			to, _ = bTarget(v, 4*i)
		case v&0xff000010 == 0x54000000, v&0x7e000000 == 0x34000000: // B.cond, CBZ/CBNZ
			to = 4*i + int(int32(v<<8)>>13)*4
		case v&0x7e000000 == 0x36000000: // TBZ/TBNZ
			to = 4*i + int(int32(v<<13)>>18)*4
		default:
			continue
		}
		if to < 0 || to >= len(code) {
			t.Fatalf("branch at %#x leaves the block: target %#x of %#x", 4*i, to, len(code))
		}
	}
	return kinds, indirect
}

// Every exit kind of every block of the corpus reaches the one shared tail.
func TestJITSharedTail(t *testing.T) {
	x := newExec(t, 1<<20)
	blocks := translateCorpus(t, 600)
	// blocks with a bail stub (ADC before any flag-setting op) and with an
	// indirect probe (ret): not relied on from the generators; blocks of the
	// SSE kinds (register forms, loads and stores with slow-path exits):
	// the generators make none
	for _, code := range [][]byte{
		{0x48, 0x11, 0xd8, 0x48, 0xff, 0xc1, 0xf4},       // adc rax, rbx; inc rcx; hlt
		{0x48, 0x8b, 0x03, 0xc3},                         // mov rax, [rbx]; ret
		{0x48, 0x85, 0xc0, 0x74, 0x02, 0x48, 0x89, 0x03}, // test rax, rax; jz +2; mov [rbx], rax
		// movups xmm0, [rbx]; xorps xmm0, xmm1; movups [rbx+16], xmm0
		{0x0f, 0x10, 0x03, 0x0f, 0x57, 0xc1, 0x0f, 0x11, 0x43, 0x10},
		// movq xmm0, rax; movq xmm1, xmm0; movsd [rbx], xmm1; ret
		{0x66, 0x48, 0x0f, 0x6e, 0xc0, 0xf3, 0x0f, 0x7e, 0xc8, 0xf2, 0x0f, 0x11, 0x0b, 0xc3},
	} {
		c := cpu.TMachine(t, cpu.EngineBlock, cpu.Cat(code, cpu.Stop()), nil)
		b := cpu.DecodeBlock(c)
		if b == nil || b.Len() == 0 {
			t.Fatalf("% x: not decoded", code)
		}
		blocks = append(blocks, b)
	}
	for _, count := range []bool{false, true} {
		x.SetCountMem(count)
		p := newProbe(t, x)
		var total [5]int
		translated, bytes, ind, sse := 0, 0, 0, 0
		for i, b := range blocks {
			code, err := p.Translate(b)
			if err != nil {
				t.Fatalf("block %d: %v", i, err)
			}
			if code == nil {
				continue
			}
			translated++
			bytes += len(code)
			kinds, indirect := checkSharedTail(t, x, p, code)
			if t.Failed() {
				t.Fatalf("block %d (%#x)", i, b.IP())
			}
			if kinds[jit.ProbeFinal] != 1 || kinds[jit.ProbeBudget] != 1 {
				t.Fatalf("block %d: %d final stubs, %d budget exits", i, kinds[jit.ProbeFinal], kinds[jit.ProbeBudget])
			}
			if indirect {
				ind++
			}
			if strings.HasPrefix(b.Op(0).Kind.String(), "Sse") { // translated from its first op: SSE code was emitted
				sse++
			}
			for k, n := range kinds {
				total[k] += n
			}
		}
		t.Logf("count %v: %d blocks, %d bytes (%.1f per block); exits: final %d (indirect probe before %d), side %d, bail %d, slow %d, budget %d",
			count, translated, bytes, float64(bytes)/float64(translated), total[jit.ProbeFinal], ind, total[jit.ProbeSide], total[jit.ProbeBail], total[jit.ProbeSlow], total[jit.ProbeBudget])
		for k, n := range total {
			if n == 0 {
				t.Errorf("count %v: no exit of kind %d in the corpus", count, k)
			}
		}
		if ind == 0 {
			t.Errorf("count %v: no block with an indirect probe in the corpus", count)
		}
		if sse != 2 {
			t.Errorf("count %v: %d translated blocks starting with an SSE kind, want the 2 directed ones", count, sse)
		}
	}
	x.SetCountMem(false)
}

// A maximal block — 64 read-modify-write memory ops, each with a shared
// variant and a slow-path exit — assembles, and all its branches are in
// range and reach the shared tail.
func TestJITSharedTailMaxBlock(t *testing.T) {
	x := newExec(t, 1<<20)
	var code []byte
	for i := range 64 {
		code = append(code, 0x48, 0x01, 0x43, byte(i)) // add [rbx+i], rax
	}
	c := cpu.TMachine(t, cpu.EngineBlock, cpu.Cat(code, cpu.Stop()), nil)
	b := cpu.DecodeBlock(c)
	if b == nil || b.Len() != 64 {
		t.Fatalf("block of %d ops, want 64", b.Len())
	}
	for _, count := range []bool{false, true} {
		x.SetCountMem(count)
		p := newProbe(t, x)
		bc, err := p.Translate(b)
		if err != nil || bc == nil {
			t.Fatalf("count %v: maximal block not translated: %v", count, err)
		}
		kinds, _ := checkSharedTail(t, x, p, bc)
		if kinds[jit.ProbeSlow] != 64 || kinds[jit.ProbeFinal] != 1 || kinds[jit.ProbeBudget] != 1 {
			t.Fatalf("count %v: exits %v, want 64 slow-path exits, one final stub, one budget exit", count, kinds)
		}
		t.Logf("count %v: %d bytes", count, len(bc))
	}
	x.SetCountMem(false)
}
