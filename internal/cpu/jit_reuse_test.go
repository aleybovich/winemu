package cpu_test

// Reuse of translations across address spaces (plan-jit.md R2,
// internal/jit/template.go): a space whose block has the key of a stored
// template installs a copy instead of translating.

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"sync"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
)

// reuseExec is an executor whose template store is configured by cfg.
func reuseExec(t *testing.T, size int, cfg jit.ReuseConfig) *jit.Executor {
	t.Helper()
	x := newExec(t, size)
	x.SetReuse(cfg)
	return x
}

// reuseProgram has blocks with every kind of exit: final stubs (linkable,
// not linkable, indirect), side exits, bail-outs, slow paths, the budget
// exit; starts lists its blocks.
func reuseProgram() (code []byte, starts []uint64) {
	a := newX86(0x4000, cpu.TCode)
	a.org(0).raw(0x48, 0x83, 0xC0, 0x02, 0x48, 0x89, 0x03).jmp(a.addr(0x1000))        // add rax, 2 ; mov [rbx], rax ; jmp B
	a.org(0x1000).raw(0xFF, 0xC0, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)           // B: inc eax (bail: CF unknown) ; dec ecx ; jnz A ; stop
	a.org(0x1100).raw(0x48, 0x83, 0xC2, 0x01, 0x48, 0x87, 0xC0, 0xFF, 0xC9, 0xC3)     // add rdx, 1 ; xchg rax, rax (not translated) ; ...
	a.org(0x1200).raw(0x48, 0x8B, 0x06, 0x48, 0x03, 0x46, 0x08, 0x89, 0x16, 0xC3)     // mov rax, [rsi] ; add rax, [rsi+8] ; mov [rsi], edx ; ret
	a.org(0x1300).raw(0x31, 0xD2, 0xF7, 0xF1, 0x48, 0x85, 0xC0, 0x75, 0x02, 0xC3)     // xor edx, edx ; div ecx (bail) ; test rax, rax ; jnz +2 ; ret
	a.org(0x1400).raw(0xFF, 0xD7)                                                     // call rdi
	a.org(0x1500).raw(0xFF, 0xE7)                                                     // jmp rdi
	a.org(0x1600).call(a.addr(0x2000))                                                // call F
	a.org(0x1700).raw(0x48, 0x01, 0xC2).hyper(5).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)) // add rdx, rax ; hyper 5 (ext) ; ...
	a.org(0x2000).raw(0x48, 0x01, 0xC2, 0xC3)                                         // F: add rdx, rax ; ret
	a.org(0x2100).raw(0x48, 0x01, 0xC2, 0xC2, 0x08, 0x00)                             // add rdx, rax ; ret 8
	a.org(0x2200).raw(0x48, 0x39, 0xC8, 0x0F, 0x42, 0xC1, 0x48, 0x83, 0xC0, 0x01)     // cmp rax, rcx ; cmovb eax, ecx ; add rax, 1 ; (falls through)
	for _, o := range []int{0, 0x1000, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600, 0x1700, 0x2000, 0x2100, 0x2200} {
		starts = append(starts, a.addr(o))
	}
	return a.bytes(), starts
}

type reuseSnap struct {
	base         uintptr
	entry, chain int
	code         []byte
	exits        []jit.ExitEntry
}

// translateAll translates the blocks at starts (in the given order) in a new
// address space holding code and returns their translations by address.
func translateAll(t *testing.T, x *jit.Executor, code []byte, starts []uint64) (*cpu.CPU, map[uint64]reuseSnap) {
	t.Helper()
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
	t.Cleanup(func() { cpu.ReleaseCode(c.Mem) })
	out := map[uint64]reuseSnap{}
	for _, ip := range starts {
		b := cpu.NextBlock(c, ip)
		if b == nil || !x.Translate(c, b) {
			t.Fatalf("block %#x not translated", ip)
		}
		var s reuseSnap
		var ok bool
		if s.base, s.entry, s.chain, s.code, ok = x.TranslationCode(c, b); !ok {
			t.Fatalf("block %#x has no translation", ip)
		}
		s.exits = x.ExitTable(c, b)
		out[ip] = s
	}
	return c, out
}

// A second space installs every block from the first one's templates: the
// same bytes a fresh translation produces (here at other arena offsets: the
// blocks are translated in reverse order, and in another arena), the same
// entry offsets, and the same exit records of every kind.
func TestJITReuseSecondSpaceAllHits(t *testing.T) {
	code, starts := reuseProgram()
	x := reuseExec(t, 16<<20, jit.ReuseConfig{})
	_, first := translateAll(t, x, code, starts)
	st := x.Stats()
	if st.Translated != uint64(len(starts)) || st.TemplatesStored != uint64(len(starts)) || st.TemplateHits != 0 {
		t.Fatalf("first space: %+v", st)
	}
	rev := append([]uint64(nil), starts...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	_, second := translateAll(t, x, code, rev)
	st = x.Stats()
	if st.Translated != 2*uint64(len(starts)) || st.TemplateHits != uint64(len(starts)) || st.TemplatesStored != uint64(len(starts)) {
		t.Fatalf("second space: not all hits: %+v", st)
	}
	// the reference: the same blocks translated by an executor without reuse
	y := reuseExec(t, 16<<20, jit.ReuseConfig{Mode: jit.ReuseOff})
	_, fresh := translateAll(t, y, code, rev)
	if s := y.Stats(); s.TemplateHits != 0 || s.TemplatesStored != 0 || s.TemplateBytes != 0 {
		t.Fatalf("reuse off: %+v", s)
	}
	kinds := map[string]int{}
	moved := 0
	for _, ip := range starts {
		a, b, f := first[ip], second[ip], fresh[ip]
		if a.base == b.base {
			t.Errorf("block %#x: both spaces at %#x", ip, a.base)
		}
		if a.base&0xffffff != b.base&0xffffff {
			moved++
		}
		for name, s := range map[string]reuseSnap{"first": a, "installed": b} {
			if !bytes.Equal(s.code, f.code) || s.entry != f.entry || s.chain != f.chain || !reflect.DeepEqual(s.exits, f.exits) {
				t.Errorf("block %#x: %s translation differs from a fresh one:\n% x\n% x\n%+v\n%+v", ip, name, s.code, f.code, s.exits, f.exits)
			}
		}
		for i, e := range b.exits {
			switch {
			case e.Native == jit.ExitReasonBudget:
				kinds["budget"]++
			case e.Native == jit.ExitReasonSlow:
				kinds["slow"]++
			case e.Side:
				kinds["side"]++
			case e.Ind:
				kinds["indirect"]++
			case e.Exit.Reason == cpu.ExitUntranslated && e.Exit.Op < 2 && (ip == cpu.TCode+0x1000 || ip == cpu.TCode+0x1300):
				kinds["bail"]++
			case e.Exit.Reason == cpu.ExitUntranslated:
				kinds["untranslated"]++
			case e.Exit.Reason == cpu.ExitExt:
				kinds["ext"]++
			case e.Link:
				kinds["final link"]++
			default:
				t.Errorf("block %#x exit %d: unexpected %+v", ip, i, e)
			}
			if e.Link != (e.Target != 0) {
				t.Errorf("block %#x exit %d: link without target: %+v", ip, i, e)
			}
		}
	}
	for _, k := range []string{"budget", "slow", "side", "indirect", "bail", "untranslated", "ext", "final link"} {
		if kinds[k] == 0 {
			t.Errorf("no %s exit among the installed translations: %v", k, kinds)
		}
	}
	if moved == 0 {
		t.Error("every block at the same arena offset in both spaces")
	}
	info := x.ReuseInfo()
	t.Logf("%d templates: %d bytes (%d key, %d code), %.0f bytes per template; exits %v", info.Templates, info.Bytes, info.KeyBytes, info.CodeBytes,
		float64(info.Bytes)/float64(info.Templates), kinds)
	if info.Templates != len(starts) || uint64(info.Bytes) != st.TemplateBytes || info.KeyBytes >= info.CodeBytes/4 {
		t.Fatalf("store: %+v, stats %+v", info, st)
	}
}

// With StoreSecond a template is stored at the second translation of its
// key and used from the third on.
func TestJITReuseStoresAtSecondSighting(t *testing.T) {
	code, starts := reuseProgram()
	x := reuseExec(t, 16<<20, jit.ReuseConfig{Mode: jit.ReuseVerify, StoreSecond: true})
	n := uint64(len(starts))
	for i, want := range [][2]uint64{{0, 0}, {n, 0}, {n, n}, {n, 2 * n}} {
		translateAll(t, x, code, starts)
		if st := x.Stats(); st.TemplatesStored != want[0] || st.TemplateHits != want[1] || st.Translated != uint64(i+1)*n {
			t.Fatalf("space %d: stored %d hits %d translated %d, want %d %d", i, st.TemplatesStored, st.TemplateHits, st.Translated, want[0], want[1])
		}
	}
	if info := x.ReuseInfo(); info.Verified != 2*n || info.Unchecked != 0 {
		t.Fatalf("verified %+v", info)
	}
}

// Different code at the same address misses, and so does the same code at
// another address.
func TestJITReuseMisses(t *testing.T) {
	x := reuseExec(t, 16<<20, jit.ReuseConfig{Mode: jit.ReuseVerify})
	prog := func(imm byte) []byte {
		a := newX86(0x1000, cpu.TCode)
		a.org(0).raw(0x48, 0x83, 0xC0, imm, 0x48, 0x89, 0x03, 0xC3)     // add rax, imm ; mov [rbx], rax ; ret
		a.org(0x100).raw(0x48, 0x83, 0xC0, imm, 0x48, 0x89, 0x03, 0xC3) // the same code at another address
		return a.bytes()
	}
	at := []uint64{cpu.TCode}
	_, s1 := translateAll(t, x, prog(1), at)
	_, s2 := translateAll(t, x, prog(2), at) // other bytes at the same IP
	if st := x.Stats(); st.TemplateHits != 0 || st.TemplatesStored != 2 {
		t.Fatalf("other code at the same address: %+v", st)
	}
	if bytes.Equal(s1[cpu.TCode].code, s2[cpu.TCode].code) {
		t.Fatal("the two programs translate to the same code")
	}
	_, s3 := translateAll(t, x, prog(1), []uint64{cpu.TCode + 0x100}) // the same bytes at another IP
	if st := x.Stats(); st.TemplateHits != 0 || st.TemplatesStored != 3 {
		t.Fatalf("the same code at another address: %+v", st)
	}
	if bytes.Equal(s1[cpu.TCode].code, s3[cpu.TCode+0x100].code) {
		t.Fatal("code at another address translates to the same bytes (the stops' RIP differ)")
	}
	// and each of the three is found again, as itself
	_, r1 := translateAll(t, x, prog(1), []uint64{cpu.TCode, cpu.TCode + 0x100})
	_, r2 := translateAll(t, x, prog(2), at)
	if st := x.Stats(); st.TemplateHits != 3 || st.TemplatesStored != 3 {
		t.Fatalf("second round: %+v", st)
	}
	if !bytes.Equal(r1[cpu.TCode].code, s1[cpu.TCode].code) || !bytes.Equal(r1[cpu.TCode+0x100].code, s3[cpu.TCode+0x100].code) ||
		!bytes.Equal(r2[cpu.TCode].code, s2[cpu.TCode].code) {
		t.Fatal("a hit installed another block's code")
	}
}

// Broken and count are part of the key: code translated under one setting
// is never installed under another.
func TestJITReuseSettingsKeyedApart(t *testing.T) {
	x := reuseExec(t, 16<<20, jit.ReuseConfig{})
	withExecutor(t, x)
	code := cpu.Cat(hexBytes("48 01 c8 48 89 03 48 39 c8 72 00"), cpu.Stop()) // add rax, rcx ; mov [rbx], rax ; cmp rax, rcx ; jb +0
	run := func() (rax uint64, text []byte) {
		c := cpu.TMachine(t, cpu.EngineJIT, code, func(c *cpu.CPU) { c.R[cpu.RAX], c.R[cpu.RCX], c.R[cpu.RBX] = 0x1234, 0x10, cpu.TData })
		defer cpu.ReleaseCode(c.Mem)
		b := cpu.NextBlock(c, cpu.TCode)
		x.ExecBlock(c, b, 100)
		_, _, _, text, _ = x.TranslationCode(c, b)
		return c.R[cpu.RAX], text
	}
	type variant struct {
		broken jit.Broken
		count  bool
	}
	seen := map[variant][]byte{}
	hits := uint64(0)
	for round := range 2 {
		for _, v := range []variant{{jit.BrokenNone, false}, {jit.BrokenNone, true}, {jit.BrokenResult, false}, {jit.BrokenResult, true}, {jit.BrokenCond, false}, {jit.BrokenFlags, false}} {
			x.SetBroken(v.broken)
			x.SetCountMem(v.count)
			rax, text := run()
			if want := uint64(0x1244) ^ uint64(b2i(v.broken == jit.BrokenResult)); rax != want {
				t.Errorf("round %d %+v: rax %#x, want %#x", round, v, rax, want)
			}
			if round == 0 {
				for u, other := range seen {
					if bytes.Equal(other, text) {
						t.Errorf("%+v and %+v translate to the same code", u, v)
					}
				}
				seen[v] = text
			} else {
				hits++
				if !bytes.Equal(seen[v], text) {
					t.Errorf("round 1 %+v: installed code differs from the code translated under the same settings", v)
				}
			}
			if st := x.Stats(); st.TemplateHits != hits || st.TemplatesStored != uint64(len(seen)) {
				t.Fatalf("round %d %+v: %+v", round, v, st)
			}
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// The checker checks an installed translation like a fresh one: a broken
// translator's templates are caught every time they are reused, and the
// sound translator's blocks never get them.
func TestJITReuseCheckJITDetectsBroken(t *testing.T) {
	code := cpu.Cat(hexBytes("48 01 c8 48 89 c3"), cpu.Stop()) // add rax, rcx; mov rbx, rax
	set := func(c *cpu.CPU) { c.R[0], c.R[1] = 0x1234, 0x10 }
	for _, tc := range []struct {
		b    jit.Broken
		want string
	}{
		{jit.BrokenFlags, "jit/reference: RFLAGS="},
		{jit.BrokenResult, "jit/reference: R0=0x1245/0x1244"},
	} {
		x := reuseExec(t, 1<<20, jit.ReuseConfig{})
		for i := range 3 {
			x.SetBroken(tc.b)
			d := cpu.CompareCheckJIT(t, x, code, set, 100)
			if !strings2Contain(d, "jit block 0x400000", tc.want) {
				t.Errorf("broken %d, space %d: %q, want a divergence containing %q", tc.b, i, d, tc.want)
			}
			x.SetBroken(jit.BrokenNone)
			if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
				t.Errorf("repaired %d, space %d:%s", tc.b, i, d)
			}
		}
		// per setting: one translation, then two installed copies
		if st := x.Stats(); st.TemplateHits != 4 || st.TemplatesStored != 2 || st.Translated != 6 {
			t.Errorf("broken %d: %+v", tc.b, st)
		}
	}
}

func strings2Contain(s string, subs ...string) bool {
	for _, sub := range subs {
		if !bytes.Contains([]byte(s), []byte(sub)) {
			return false
		}
	}
	return true
}

// Identical execution: the differential harness (reference interpreter
// against EngineJIT, in slices) with every translation after a block's first
// one installed from a template and verified against a fresh translation.
func TestJITReuseEngineDifferential(t *testing.T) {
	x := reuseExec(t, 64<<20, jit.ReuseConfig{Mode: jit.ReuseVerify})
	code, _ := reuseProgram()
	setup := func(c *cpu.CPU) {
		c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RSI], c.R[cpu.RDI] = cpu.TData+0x100, 5, cpu.TData+0x200, cpu.TCode+0x2000
	}
	allBudgets(t, x, "reuse program", code, setup, 30)
	for _, name := range []string{"target", "self"} { // self-modifying loops (TestJITChainSelfModifying)
		a := newX86(0x2000, cpu.TCode)
		rdi := uint64(cpu.TCode + 0x1001)
		if name == "target" {
			a.org(0).raw(0x89, 0x0F).jmp(a.addr(0x1000))
			a.org(0x1000).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		} else {
			rdi = cpu.TCode + 1
			a.org(0).raw(0xB8, 1, 0, 0, 0, 0x01, 0xC2, 0xF7, 0xC1, 7, 0, 0, 0, 0x75, 0x02, 0x89, 0x0F, 0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		}
		set := func(c *cpu.CPU) { c.R[cpu.RCX], c.R[cpu.RDX], c.R[cpu.RDI] = 9, 0, rdi }
		allBudgets(t, x, name, a.bytes(), set, 30)
		engineCase(t, x, name+" long", a.bytes(), func(c *cpu.CPU) { set(c); c.R[cpu.RCX] = 300 }, []int{1 << 20})
	}
	{ // call / ret: the indirect lookup of installed translations
		a := newX86(0x3000, cpu.TCode)
		a.org(0).raw(0x48, 0x83, 0xC0, 0x02, 0x48, 0x89, 0x03).jmp(a.addr(0x1000))
		a.org(0x1000).call(a.addr(0x2000)).raw(0xFF, 0xC9).jcc(ccNZ, a.addr(0)).hyper(0)
		a.org(0x2000).raw(0x48, 0x01, 0xC2, 0xC3)
		set := func(c *cpu.CPU) { c.R[cpu.RBX], c.R[cpu.RCX] = cpu.TData+0x100, 5 }
		allBudgets(t, x, "ret", a.bytes(), set, 30)
		engineCase(t, x, "ret long", a.bytes(), func(c *cpu.CPU) { set(c); c.R[cpu.RCX] = 3000 }, []int{1 << 20, 1 << 20})
	}
	mid := x.Stats()
	// the block fuzz corpus twice: the second pass finds every block stored
	n := 400
	if cpu.RaceOn {
		n = 100
	}
	for range 2 {
		cpu.JITEngineFuzz(t, x, n, 9009)
	}
	st, info := x.Stats(), x.ReuseInfo()
	t.Logf("%+v; %+v", st, info)
	if mid.TemplateHits < 100 || st.TemplateHits-mid.TemplateHits < uint64(n)/2 || info.Verified != st.TemplateHits || info.Unchecked != 0 ||
		st.Links == 0 || st.Unlinks == 0 || st.IndFills == 0 {
		t.Fatalf("too little reuse: %+v, %+v", st, info)
	}
}

// Self-modifying code in one address space does not reach another: the
// space that rewrote its code translates the new code, a space with the
// original code still gets the original translation, and a space that has
// the new code from the start gets the rewriter's.
func TestJITReuseSelfModifyingIsolation(t *testing.T) {
	x := reuseExec(t, 16<<20, jit.ReuseConfig{Mode: jit.ReuseVerify})
	withExecutor(t, x)
	code := cpu.Cat(hexBytes("b8 01 00 00 00 01 c2"), cpu.Stop()) // mov eax, 1 ; add edx, eax ; stop
	machine := func(code []byte) *cpu.CPU {
		c := cpu.TMachine(t, cpu.EngineJIT, code, func(c *cpu.CPU) { c.R[cpu.RDX] = 100 })
		t.Cleanup(func() { cpu.ReleaseCode(c.Mem) })
		return c
	}
	run := func(c *cpu.CPU) uint64 {
		c.RIP, c.Stop = cpu.TCode, false
		c.R[cpu.RDX] = 100
		c.Run(100)
		return c.R[cpu.RDX]
	}
	want := func(step string, got, rdx uint64, hits, stored uint64) {
		t.Helper()
		if st := x.Stats(); got != rdx || st.TemplateHits != hits || st.TemplatesStored != stored {
			t.Fatalf("%s: rdx %d, want %d; hits %d stored %d, want %d %d", step, got, rdx, st.TemplateHits, st.TemplatesStored, hits, stored)
		}
	}
	a, b := machine(code), machine(code)
	want("a", run(a), 101, 0, 1)
	want("b", run(b), 101, 1, 1)
	a.Mem.Write(cpu.TCode+1, []byte{7}) // a rewrites its immediate: its block dies, the new code is other ops
	want("a rewritten", run(a), 107, 1, 2)
	want("b unchanged", run(b), 101, 1, 2)
	modified := append([]byte(nil), code...)
	modified[1] = 7
	want("c, original code", run(machine(code)), 101, 2, 2)
	want("d, new code", run(machine(modified)), 107, 3, 2)
	a.Mem.Write(cpu.TCode+1, []byte{1}) // and back: the original template again, in the same space
	want("a restored", run(a), 101, 4, 2)
	want("b still unchanged", run(b), 101, 4, 2)
}

// A tiny arena (one host page): the space is flushed whenever it is full,
// installs flush like translations do, and everything still runs exactly.
func TestJITReuseFlushAndReinstall(t *testing.T) {
	for _, mode := range []jit.ReuseMode{jit.ReuseOn, jit.ReuseVerify} {
		x := reuseExec(t, 1, jit.ReuseConfig{Mode: mode})
		code := ringOfPages(14, 64)
		setup := func(c *cpu.CPU) { c.R[cpu.RCX] = 30 }
		engineCase(t, x, "ring of 14 in one page", code, setup, []int{1 << 20})
		for _, n := range []int{1, 13, 77, 500} {
			engineCase(t, x, fmt.Sprintf("ring slices %d", n), code, setup, []int{n, n, n, n, n, n, n, n})
		}
		st, info := x.Stats(), x.ReuseInfo()
		linkStats(t, "reuse exhaustion", st)
		t.Logf("mode %d: %+v; %+v", mode, st, info)
		// every translation after a block's first is installed (a slice that
		// ends inside a block makes a block of the rest)
		if st.Flushes == 0 || st.Links == 0 || st.Retranslated == 0 || st.TemplatesStored < 15 || st.TemplateHits != st.Translated-st.TemplatesStored ||
			st.TemplateHits < st.Translated/2 ||
			st.MaxArenaHighWater == 0 || st.MaxArenaHighWater > 1<<14 {
			t.Fatalf("mode %d: flush or reuse counters: %+v", mode, st)
		}
		if mode == jit.ReuseVerify && (info.Verified == 0 || info.Verified+info.Unchecked != st.TemplateHits) {
			t.Fatalf("verify: %+v of %d hits", info, st.TemplateHits)
		}
	}
}

// manyBlocks is n one-instruction blocks (mov eax, i ; ret), 16 bytes apart,
// after a dispatcher.
func manyBlocks(n int) []byte {
	a := newX86(0x10000, cpu.TCode)
	for i := range n {
		a.org(i*16).raw(0xB8, byte(i), byte(i>>8), 0, 0, 0xC3)
	}
	return a.bytes()
}

// The byte cap: the store never holds more, evicts for it, and a space
// translates what is gone.
func TestJITReuseCapEviction(t *testing.T) {
	const n, maxBytes = 2000, 256 << 10
	x := reuseExec(t, 16<<20, jit.ReuseConfig{Mode: jit.ReuseVerify, MaxBytes: maxBytes})
	code := manyBlocks(n)
	starts := make([]uint64, n)
	for i := range starts {
		starts[i] = cpu.TCode + uint64(i)*16
	}
	_, first := translateAll(t, x, code, starts)
	st, info := x.Stats(), x.ReuseInfo()
	if st.TemplatesStored != n || st.TemplateEvictions == 0 || st.TemplateBytes > maxBytes || uint64(info.Bytes) != st.TemplateBytes ||
		uint64(info.Templates) != n-st.TemplateEvictions {
		t.Fatalf("first space: %+v, %+v", st, info)
	}
	// newest first: what the second space stores evicts the oldest templates
	rev := append([]uint64(nil), starts...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	_, second := translateAll(t, x, code, rev)
	st2 := x.Stats()
	t.Logf("%d blocks, cap %d: %d templates of %d bytes left, %d evictions; second space %d hits; %.0f bytes per template", n, maxBytes, info.Templates, info.Bytes,
		st.TemplateEvictions, st2.TemplateHits, float64(info.Bytes)/float64(info.Templates))
	if st2.TemplateHits == 0 || st2.TemplateHits > uint64(info.Templates) || st2.TemplateBytes > maxBytes ||
		st2.TemplatesStored != 2*n-st2.TemplateHits || st2.Translated != 2*n {
		t.Fatalf("second space: %+v", st2)
	}
	for _, ip := range starts {
		if !bytes.Equal(first[ip].code, second[ip].code) || !reflect.DeepEqual(first[ip].exits, second[ip].exits) {
			t.Fatalf("block %#x differs between the spaces", ip)
		}
	}
}

// Eight address spaces at a time on eight goroutines share the executor's
// store (run under -race): every run matches the reference, with a large
// store and with one that evicts all the time.
func TestJITReuseConcurrentSpaces(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  jit.ReuseConfig
	}{
		{"large store", jit.ReuseConfig{Mode: jit.ReuseVerify, StoreSecond: true}},
		{"constant eviction", jit.ReuseConfig{Mode: jit.ReuseVerify, MaxBytes: 48 << 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := reuseExec(t, 16<<20, tc.cfg)
			withExecutor(t, x)
			type prog struct {
				code    []byte
				setup   func(c *cpu.CPU)
				budgets []int
			}
			var progs []prog
			r := rand.New(rand.NewSource(77))
			for i := range 40 {
				if code, setup := cpu.BlockFuzzCase(int64(1000 + i)); code != nil {
					progs = append(progs, prog{code, setup, cpu.RandBudgets(r)})
				}
			}
			for kind := range 3 {
				for range 6 {
					progs = append(progs, prog{loopProgram(r, kind), fuzzMemSetup(r.Int63(), true), []int{40, 300, 7}})
				}
			}
			rc, _ := reuseProgram()
			progs = append(progs, prog{rc, func(c *cpu.CPU) {
				c.R[cpu.RBX], c.R[cpu.RCX], c.R[cpu.RSI], c.R[cpu.RDI] = cpu.TData+0x100, 5, cpu.TData+0x200, cpu.TCode+0x2000
			}, []int{3, 50, 1000}})
			progs = append(progs, prog{ringOfPages(14, 64), func(c *cpu.CPU) { c.R[cpu.RCX] = 20 }, []int{100, 1 << 20}})
			rounds := 6
			if cpu.RaceOn {
				rounds = 3
			}
			var wg sync.WaitGroup
			errs := make([]string, 8)
			for g := range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					order := rand.New(rand.NewSource(int64(g)))
					for range rounds {
						for _, i := range order.Perm(len(progs)) {
							p := progs[i]
							if d := cpu.EngineJITDiff(t, p.code, p.setup, p.budgets); d != "" {
								errs[g] = fmt.Sprintf("goroutine %d program %d: %s", g, i, d)
								return
							}
						}
					}
				}()
			}
			wg.Wait()
			for _, e := range errs {
				if e != "" {
					t.Error(e)
				}
			}
			st, info := x.Stats(), x.ReuseInfo()
			t.Logf("%+v; %+v", st, info)
			if st.TemplateHits == 0 || info.Verified != st.TemplateHits || info.Unchecked != 0 || st.Released != uint64(8*rounds*len(progs)) {
				t.Fatalf("hits %d, %+v, released %d", st.TemplateHits, info, st.Released)
			}
			if tc.cfg.MaxBytes != 0 && (st.TemplateEvictions == 0 || st.TemplateBytes > uint64(tc.cfg.MaxBytes)) {
				t.Fatalf("no eviction or over the cap: %+v", st)
			}
			if tc.cfg.MaxBytes == 0 && st.TemplateHits < st.Translated/2 {
				t.Fatalf("few hits: %+v", st)
			}
		})
	}
}
