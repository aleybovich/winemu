package cpu_test

// Tests of the dead lazy-flag record stores (J3b, internal/jit/deadrec.go):
// a record that a later op of the block overwrites is not stored on the hot
// path; every exit between the producer and the overwriting op stores it.
// At every return to Go the CPU must hold the record the block engine's
// handlers leave at the same point, field by field (cpu.LazyRecordOf), and
// the complete state of the reference (cpu.CompareDirect).

import (
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// deadrecSetup: random registers (s), RSI = a mapped data pointer, RDI = an
// unmapped one, RSP inside the data chunk, RAX/RBX equal or not, optionally
// a pending record at entry.
func deadrecSetup(s int64, equal, pending bool) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		qaSetup(s, pending)(c)
		c.R[cpu.RSI] = cpu.TData + 0x100
		c.R[cpu.RDI] = cpu.TData + mem.ChunkSize + 0x40
		c.R[cpu.RSP] = cpu.TData + 0x8000
		c.FSBase, c.GSBase = 0, 0
		if equal {
			c.R[cpu.RBX] = c.R[cpu.RAX]
		} else if c.R[cpu.RBX] == c.R[cpu.RAX] {
			c.R[cpu.RBX]++
		}
		r := rand.New(rand.NewSource(s))
		for o := uint64(0); o < 0x40; o += 8 {
			c.Mem.W64(cpu.TData+0x100+o, r.Uint64()>>uint(r.Intn(64)))
		}
	}
}

// deadrecExit runs the block of code once natively and compares the flag
// state it returns with (cpu.LazyRecordOf) with that of the block engine's
// handlers after the same ops. With loose, one side may have materialised
// a record the other leaves pending (a condition reader: docs/jit.md,
// equivalent states); the materialised flags must then be equal.
func deadrecExit(t *testing.T, x cpu.BlockExecutor, code []byte, set, warm func(c *cpu.CPU), budget int, loose bool) (cpu.BlockExit, string) {
	t.Helper()
	c := cpu.TMachine(t, cpu.EngineBlock, code, set)
	defer cpu.ReleaseCode(c.Mem)
	b := cpu.NextBlock(c, c.RIP)
	if b == nil {
		return cpu.BlockExit{}, "no block"
	}
	if warm != nil {
		warm(c)
	}
	e := x.ExecBlock(c, b, budget)
	n := 0
	switch e.Reason {
	case cpu.ExitDeclined, cpu.ExitBudget:
	case cpu.ExitLeft:
		n = e.Op + 1
	default: // a stop before the op
		n = e.Op
	}
	g := cpu.TMachine(t, cpu.EngineBlock, code, set)
	gb := cpu.NextBlock(g, g.RIP)
	if warm != nil {
		warm(g)
	}
	cpu.RunOps(g, gb, n)
	got, want := cpu.LazyRecordOf(c), cpu.LazyRecordOf(g)
	if got == want {
		return e, ""
	}
	if loose && (got.Kind == cpu.LazyNone) != (want.Kind == cpu.LazyNone) {
		if gf, wf := cpu.MaterialisedFlags(c), cpu.MaterialisedFlags(g); gf == wf {
			return e, ""
		}
	}
	return e, fmt.Sprintf("exit %+v: flag state %+v, the handlers leave %+v after %d ops", e, got, want, n)
}

var deadrecWarms = []struct {
	name string
	warm func(c *cpu.CPU)
}{
	{"cold", nil},
	{"loads", func(c *cpu.CPU) { cpu.WarmLoad(c, cpu.TData); cpu.WarmLoad(c, cpu.TCode) }},
	{"warm", warmData},
}

// jccOver is code "pre jcc L; body; stop; L: stop" (jcc: one opcode byte).
func jccOver(pre string, jcc byte, body string) []byte {
	rest := cpu.Cat(hexBytes(body), cpu.Stop())
	return cpu.Cat(hexBytes(pre), []byte{jcc, byte(len(rest))}, rest, cpu.Stop())
}

// Every way out of a block between a record's producer and the op that
// overwrites it: the slow-path exit of a load, of a store and of the
// overwriting op itself (stops before the op: the producer's record), the
// taken exit of a fused jcc (its own record), a fault of the Go handler
// after the slow-path exit, the budget exit (the record of the entry), and
// the block end (the last record) — cold, load-only and warm tables, jcc
// taken and not, a record of any kind pending at the entry.
func TestJITDeadRecordExits(t *testing.T) {
	x := newExec(t, 64<<20)
	type tc struct {
		name string
		code []byte
		// exit wanted with cold tables and RAX != RBX; with RAX == RBX
		cold, coldEq cpu.BlockExit
	}
	slow := func(op int) cpu.BlockExit { return cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: op} }
	side := func(op int) cpu.BlockExit { return cpu.BlockExit{Reason: cpu.ExitLeft, Op: op} }
	anyExit := cpu.BlockExit{Op: -1}
	st := func(s string) []byte { return cpu.Cat(hexBytes(s), cpu.Stop()) }
	cases := []tc{
		// cmp rax, rbx; mov rcx, [rsi]; add rdx, rsi
		{"load in span", st("48 39 d8  48 8b 0e  48 01 f2"), slow(1), slow(1)},
		// cmp; mov [rsi], rcx; add rdx, rsi
		{"store in span", st("48 39 d8  48 89 0e  48 01 f2"), slow(1), slow(1)},
		// cmp; add rdx, [rsi]: the overwriting op's own slow path
		{"overwriter load", st("48 39 d8  48 03 16"), slow(1), slow(1)},
		// sub rax, rbx; add [rsi], rdx; test [rsi+8], eax
		{"overwriter rmw", st("48 29 d8  48 01 16  85 46 08"), slow(1), slow(1)},
		// cmp; mov rcx, rdx; lea rdx, [rcx+8]; add rdx, rsi; sete dl: no exit in the span
		{"elided", st("48 39 d8  48 89 d1  48 8d 51 08  48 01 f2  0f 94 c2"), anyExit, anyExit},
		// cmp rax, rbx; je L; mov rcx, rdx; add rdx, rsi
		{"fused side", jccOver("48 39 d8", 0x74, "48 89 d1  48 01 f2"), anyExit, side(0)},
		// test eax, eax; jne L; mov rcx, rdx; xor edx, edx
		{"fused test side", jccOver("85 c0", 0x75, "48 89 d1  31 d2"), anyExit, anyExit},
		// cmp; je L; mov rcx, [rsi]; add rdx, rsi: the side exit and a slow path
		{"fused side and load", jccOver("48 39 d8", 0x74, "48 8b 0e  48 01 f2"), slow(1), side(0)},
		// cmp; jb L; push rax; pop rcx; sub rdx, [rsi+8]
		{"fused, push, pop, alu m", jccOver("48 39 d8", 0x72, "50  59  48 2b 56 08"), slow(1), slow(1)},
		// sub rax, rbx; mov rcx, [rdi] (unmapped: the handler faults); add rdx, rsi
		{"fault in span", st("48 29 d8  48 8b 0f  48 01 f2"), slow(1), slow(1)},
		// and eax, ebx; mov [rdi], rcx (faults); or rdx, rsi
		{"store fault in span", st("21 d8  48 89 0f  48 09 f2"), slow(1), slow(1)},
		// test eax, eax; push rax; shl eax, 3; pop rcx; neg rax; mov [rsi], rcx; imul rax, rbx; xor ecx, ecx; mov rdx, [rsi+8]; add dx, cx; cmp al, bl; mov [rsi+16], rdx; and rax, rbx
		{"producer chain", st("85 c0  50  c1 e0 03  59  48 f7 d8  48 89 0e  48 0f af c3  31 c9  48 8b 56 08  66 01 ca  38 d8  48 89 56 10  48 21 d8"), slow(1), slow(1)},
		// add al, bl; mov rcx, [rsi]; sub ax, bx; mov rdx, [rsi+8]; shr rax, 5; mov [rsi], rdx; sar eax, 1; mov rcx, [rsi+16]; test bl, al
		{"narrow and shifts", st("00 d8  48 8b 0e  66 29 d8  48 8b 56 08  48 c1 e8 05  48 89 16  d1 f8  48 8b 4e 10  84 c3"), slow(1), slow(1)},
		// cmp; mov rcx, [rsi]; inc rdx: a reader ends the span (the record stays inline)
		{"reader", st("48 39 d8  48 8b 0e  48 ff c2  48 01 f2"), slow(1), slow(1)},
	}
	n := 0
	for _, c := range cases {
		for wi, w := range deadrecWarms {
			for s := range int64(12) {
				equal, pending := s%2 == 1, s%3 != 0
				set := deadrecSetup(s, equal, pending)
				name := fmt.Sprintf("%s/%s/seed %d (% x)", c.name, w.name, s, c.code)
				if _, d := cpu.CompareDirect(t, x, c.code, set, 100, w.warm, false); d != "" {
					t.Fatalf("%s: %s", name, d)
				}
				e, d := deadrecExit(t, x, c.code, set, w.warm, 100, false)
				if d != "" {
					t.Fatalf("%s: %s", name, d)
				}
				if want := map[bool]cpu.BlockExit{false: c.cold, true: c.coldEq}[equal]; wi == 0 && want.Op >= 0 &&
					(e.Reason != want.Reason || e.Op != want.Op) {
					t.Fatalf("%s: exit %+v, want reason %d at op %d", name, e, want.Reason, want.Op)
				}
				// the budget exit: nothing ran, the record of the entry
				if e, d := deadrecExit(t, x, c.code, set, w.warm, 1, false); d != "" || e.Reason != cpu.ExitBudget {
					t.Fatalf("%s: budget 1: exit %+v %s", name, e, d)
				}
				if s%4 == 0 {
					if d := cpu.CompareCheckJIT(t, x, c.code, deadrecSetup(s, equal, false), 100); d != "" {
						t.Fatalf("%s: checkjit:%s", name, d)
					}
				}
				n++
			}
		}
	}
	t.Logf("%d cases: %+v", n, x.Stats())
}

// A loop whose blocks defer records across a load (cmp; je out; mov rcx,
// [rsi]; add rdx, rcx; add rax, 1; jmp loop) on the engine: linked side
// exits and block ends, budget exits at any head of the chain, in random
// slices, against the reference.
func TestJITDeadRecordChain(t *testing.T) {
	x := newExec(t, 64<<20)
	// L: cmp rax, rbx; je out; mov rcx, [rsi]; add rdx, rcx; add rax, 1; jmp L; out: sete dl; setb cl; stop
	code := cpu.Cat(hexBytes("48 39 d8  74 0c  48 8b 0e  48 01 ca  48 83 c0 01  eb ef  0f 94 c2  0f 92 c1"), cpu.Stop())
	r := rand.New(rand.NewSource(2611))
	for i := range 300 {
		iters := uint64(r.Intn(60))
		set := func(c *cpu.CPU) {
			deadrecSetup(int64(i), false, false)(c)
			c.R[cpu.RBX] = c.R[cpu.RAX] + iters
		}
		budgets := cpu.RandBudgets(r)
		if i%3 == 0 {
			budgets = append(budgets, 1000)
		}
		if d := cpu.CompareEngineJIT(t, x, code, set, budgets); d != "" {
			t.Fatalf("case %d (%d iterations): %s", i, iters, d)
		}
	}
	if s := x.Stats(); s.Links == 0 || s.ChainedCalls == 0 {
		t.Fatalf("nothing chained: %+v", s)
	}
}

// deadrecOps are the pieces of the random blocks: producers of every record
// kind and size, ops without flags (register, load, store, push/pop, a
// faulting load), readers (setcc, cmov, adc, sbb, inc/dec, rotates, bt, jcc
// over the next piece) and eager flag writers.
var deadrecOps = []string{
	// producers
	"48 39 d8", "48 01 f2", "48 29 d8", "31 c9", "85 c0", "48 85 d2", "21 d8", "48 09 f2", "39 c8", "83 c0 07", "48 83 e8 01",
	"00 d8", "66 01 d8", "66 29 ca", "38 d8", "84 c3", "66 85 c0", "48 f7 d8", "f6 d8", "c1 e0 03", "48 c1 e8 05", "d1 f8", "66 c1 e0 02",
	"4d 01 d3", "4d 29 e5", "45 85 f6", "4c 39 f8",
	"48 03 16", "48 2b 56 08", "3b 46 10", "48 01 16", "29 4e 08", "85 46 08", "48 39 5e 18", "80 46 20 05", "66 83 6e 28 01", "f6 46 08 01",
	// no flags
	"48 89 d1", "89 c2", "48 8d 51 08", "8d 04 0a", "b9 05 00 00 00", "48 0f b6 c3", "48 63 c8", "48 f7 d2", "4d 89 d3", "4c 89 e0", "49 89 c5",
	"48 8b 0e", "8b 56 08", "48 89 0e", "89 46 10", "0f b6 46 08", "0f b7 4e 18", "48 63 56 20", "c7 46 28 78 56 34 12", "88 46 30", "66 89 4e 38",
	"4c 8b 56 08", "4c 89 5e 10", "50", "59", "51", "5a", "6a 11", "41 52", "41 5b",
	// readers and eager writers
	"0f 94 c2", "0f 92 c1", "0f 9c c2", "0f 9a c1", "48 0f 44 d1", "0f 42 c8", "0f 4f 46 08", "11 d8", "48 19 ca", "48 ff c2", "ff c9", "fe c0",
	"ff 46 08", "d1 c0", "48 d3 e0", "d3 ea", "0f a3 c8", "48 0f af c3", "0f af 46 08", "f7 e3", "48 f7 eb",
}

// Random blocks of producers, flag-free ops, memory ops and readers: the
// complete state against the reference (direct, cold / load-only / warm
// tables, resumed after a stop), the flag state at the exit against the
// handlers, the checker and the engine in random slices.
func TestJITDeadRecordRandom(t *testing.T) {
	x := newExec(t, 64<<20)
	r := rand.New(rand.NewSource(2612))
	iters := 3000
	if testing.Short() || cpu.RaceOn {
		iters = 400
	}
	exits := map[cpu.ExitReason]int{}
	for i := range iters {
		var code []byte
		for range 2 + r.Intn(10) {
			piece := hexBytes(deadrecOps[r.Intn(len(deadrecOps))])
			switch r.Intn(12) {
			case 0: // jcc over the piece
				code = append(code, byte(0x70+r.Intn(16)), byte(len(piece)))
			case 1: // a faulting load in front of it: mov rcx, [rdi]
				if r.Intn(4) == 0 {
					code = append(code, 0x48, 0x8b, 0x0f)
				}
			}
			code = append(code, piece...)
		}
		code = cpu.Cat(code, cpu.Stop())
		s := r.Int63n(1 << 20)
		equal := r.Intn(3) == 0
		w := deadrecWarms[r.Intn(len(deadrecWarms))]
		set := deadrecSetup(s, equal, i%2 == 0)
		name := fmt.Sprintf("case %d seed %d %s equal %v (% x)", i, s, w.name, equal, code)
		if _, d := cpu.CompareDirect(t, x, code, set, 100, w.warm, false); d != "" {
			t.Fatalf("%s: %s", name, d)
		}
		e, d := deadrecExit(t, x, code, set, w.warm, 100, true)
		if d != "" {
			t.Fatalf("%s: %s", name, d)
		}
		exits[e.Reason]++
		plain := deadrecSetup(s, equal, false)
		if i%4 == 0 {
			if d := cpu.CompareCheckJIT(t, x, code, plain, 100); d != "" {
				t.Fatalf("%s: checkjit:%s", name, d)
			}
		}
		if i%2 == 0 {
			if d := cpu.CompareEngineJIT(t, x, code, plain, cpu.RandBudgets(r)); d != "" {
				t.Fatalf("%s: engine: %s", name, d)
			}
		}
	}
	t.Logf("exits by reason %v: %+v", exits, x.Stats())
	if exits[cpu.ExitSlowPath] < iters/20 || exits[cpu.ExitLeft] < iters/20 {
		t.Fatalf("too few slow-path or side exits: %v", exits)
	}
}
