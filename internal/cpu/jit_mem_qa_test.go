package cpu_test

// QA of the translator's memory forms (plan-jit.md J2c): addresses that
// alias a cached chunk in the lookup tables, the chunk-end boundary of every
// store kind, and table entries that went stale (code decoded on the chunk,
// memory decommitted or unmapped by a hypercall, another CPU of the address
// space), which the engine's Cache.Sync points must drop before native code
// runs again.

import (
	"encoding/binary"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// An address whose chunk number differs from a cached chunk's only above
// the table index (bit 22 up to bit 63) must miss: the tag compare is on the
// whole chunk number.
func TestJITMemQAAlias(t *testing.T) {
	x := newExec(t, 4<<20)
	x.SetCountMem(true)
	for _, code := range []string{
		"48 8b 43 08",                // mov rax, [rbx+8]
		"8b 43 08",                   // mov eax, [rbx+8]
		"0f b6 43 08",                // movzx eax, byte [rbx+8]
		"48 03 43 08",                // add rax, [rbx+8]
		"48 89 43 08",                // mov [rbx+8], rax
		"89 43 08",                   // mov [rbx+8], eax
		"48 c7 43 08 01 00 00 00",    // mov qword [rbx+8], 1
		"50",                         // push rax
		"58",                         // pop rax
		"65 48 8b 04 25 08 00 00 00", // mov rax, gs:[8]
		"64 48 89 04 25 08 00 00 00", // mov fs:[8], rax
	} {
		c := cpu.Cat(hexBytes(code), cpu.Stop())
		for _, delta := range []uint64{1 << 22, 1 << 31, 1 << 32, 1 << 40, 1 << 47, 1 << 48, 1 << 56, 1 << 63, 0xffff << 48, 0xffffffff << 32} {
			tw := func(c *cpu.CPU) {
				c.R[3], c.R[4] = cpu.TData+0x100+delta, cpu.TData+0x8000+delta
				c.FSBase, c.GSBase = cpu.TData+0x200+delta, cpu.TData+0x300+delta
			}
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, c, memSetup(1, tw), 100, warmData, false)
			st := x.Stats()
			if d != "" || res.First != (cpu.BlockExit{Reason: cpu.ExitSlowPath}) || st.FastLoads != st0.FastLoads || st.FastStores != st0.FastStores {
				t.Errorf("%s delta %#x: %+v %s (fast loads %d stores %d)", code, delta, res.First, d,
					st.FastLoads-st0.FastLoads, st.FastStores-st0.FastStores)
			}
		}
	}
}

// Every store kind at the chunk end: fast exactly when the last byte is
// inside the chunk, and then only the bytes of the store change (the whole
// data chunk is compared with the reference).
func TestJITMemQAStoreEdges(t *testing.T) {
	x := newExec(t, 4<<20)
	x.SetCountMem(true)
	for _, tc := range []struct {
		code string
		n    uint64
	}{
		{"48 89 43 08", 8},             // mov [rbx+8], rax
		{"89 43 08", 4},                // mov [rbx+8], eax
		{"48 89 04 cb", 8},             // mov [rbx+rcx*8], rax (rcx = 1)
		{"89 04 cb", 4},                // mov [rbx+rcx*8], eax
		{"48 c7 43 08 80 ff ff ff", 8}, // mov qword [rbx+8], -0x80
		{"c7 43 08 80 ff ff ff", 4},    // mov dword [rbx+8], -0x80
		{"50", 8},                      // push rax
		{"54", 8},                      // push rsp
		{"6a 80", 8},                   // push -0x80
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for _, off := range []uint64{0, 1, 0xfff0, 0xfff7, 0xfff8, 0xfff9, 0xfffa, 0xfffb, 0xfffc, 0xfffd, 0xfffe, 0xffff} {
			ea := cpu.TData + off
			tw := func(c *cpu.CPU) { c.R[3], c.R[1], c.R[4] = ea-8, 1, ea+8 }
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, code, memSetup(2, tw), 100, warmData, true)
			fast := x.Stats().FastStores - st0.FastStores
			want, wantFast := cpu.BlockExit{Reason: cpu.ExitSlowPath}, uint64(0)
			if off <= 0x10000-tc.n {
				want, wantFast = cpu.BlockExit{Reason: cpu.ExitExt, Op: 1, Retired: 1}, 2 // the call and its rerun
			}
			if d != "" || res.First != want || fast != wantFast {
				t.Errorf("%s at offset %#x: %+v %s (fast stores %d, want %d)", tc.code, off, res.First, d, fast, wantFast)
			}
		}
	}
}

const tExtra = 0x700000 // a second data region of the stale-table tests

// Table entries that went stale between two native executions: the engine
// path that removed the chunk from the chunk tables syncs the cache, so the
// native access misses and the Go slow path gives the reference's outcome.
func TestJITMemQAStale(t *testing.T) {
	x := newExec(t, 4<<20)
	x.SetCountMem(true)
	hyper := func(n byte) string { return string([]byte{0x0f, 0x04, n, 0, 0, 0}) }
	raw := func(parts ...any) []byte {
		var b []byte
		for _, p := range parts {
			switch v := p.(type) {
			case string:
				b = append(b, v...)
			case []byte:
				b = append(b, v...)
			}
		}
		return b
	}
	jmp := func(to uint64) []byte { // jmp rel32 at TCode
		return binary.LittleEndian.AppendUint32([]byte{0xe9}, uint32(to-(cpu.TCode+5)))
	}
	const load, store = "\x48\x8b\x43\x08", "\x48\x89\x43\x10" // mov rax, [rbx+8]; mov [rbx+0x10], rax
	movEDI := func(v uint32) []byte { return binary.LittleEndian.AppendUint32([]byte{0xbf}, v) }
	slow := cpu.BlockExit{Reason: cpu.ExitSlowPath}
	fastExit := cpu.BlockExit{Reason: cpu.ExitExt, Op: 1, Retired: 1}
	codeAt := func(a uint64, code []byte, set func(c *cpu.CPU)) func(c *cpu.CPU) {
		return func(c *cpu.CPU) {
			if a != 0 {
				c.Mem.Write(a, code)
			}
			if set != nil {
				set(c)
			}
		}
	}
	extra := func(c *cpu.CPU) {
		if _, err := c.Mem.Map(tExtra, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "extra"); err != nil {
			panic(err)
		}
		c.Mem.W64(tExtra+8, 0x1122334455667788)
		c.R[3] = tExtra
	}
	warmExtra := func(c *cpu.CPU) {
		warmData(c)
		cpu.WarmLoad(c, tExtra)
		cpu.WarmStore(c, tExtra)
	}
	block2 := cpu.Cat([]byte(store), cpu.Stop())
	for _, tc := range []struct {
		name   string
		code   []byte
		pre    int
		tweak  func(c *cpu.CPU)
		warm   func(c *cpu.CPU)
		want   cpu.BlockExit
		fl, fs uint64 // fast loads and stores of the native call
	}{
		// controls: a hypercall that leaves the chunk tables alone, code decoded on another chunk
		{"control: Go store, load", raw(movEDI(cpu.TData), hyper(1), load, cpu.Stop()), 2, nil, warmData, fastExit, 1, 0},
		{"control: Go store, store", raw(movEDI(cpu.TData), hyper(1), store, cpu.Stop()), 2, nil, warmData, fastExit, 0, 1},
		{"control: code on the code chunk", jmp(cpu.TCode + 0x100), 1, codeAt(cpu.TCode+0x100, block2, nil), warmData, fastExit, 0, 1},

		// decommit (the chunk is dropped: a stale load reads the old bytes, a stale store is lost)
		{"zero, load", raw(movEDI(cpu.TData), hyper(3), load, cpu.Stop()), 2, nil, warmData, slow, 0, 0},
		{"zero, store", raw(movEDI(cpu.TData), hyper(3), store, cpu.Stop()), 2, nil, warmData, slow, 0, 0},
		{"zero, push", raw(movEDI(cpu.TData), hyper(3), "\x50", cpu.Stop()), 2, nil, warmData, slow, 0, 0},
		{"zero, pop", raw(movEDI(cpu.TData), hyper(3), "\x58", cpu.Stop()), 2, nil, warmData, slow, 0, 0},
		// unmap: the access faults as the reference's
		{"unmap, load", raw(movEDI(tExtra), hyper(2), load, cpu.Stop()), 2, extra, warmExtra, slow, 0, 0},
		{"unmap, store", raw(movEDI(tExtra), hyper(2), store, cpu.Stop()), 2, extra, warmExtra, slow, 0, 0},

		// the store entry of the data chunk is cached, then code on that chunk is decoded
		// through the block cache: a store to another page of the chunk and to the code's page
		{"code decoded on the chunk, other page", jmp(cpu.TData + 0x4000), 1, codeAt(cpu.TData+0x4000, block2, nil), warmData, slow, 0, 0},
		{"code decoded on the chunk, same page", jmp(cpu.TData + 0x4000), 1,
			codeAt(cpu.TData+0x4000, block2, func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x4800 }), warmData, slow, 0, 0},

		// another CPU of the address space decodes code on the chunk: this CPU's entry stays
		// until its next Run entry (the blocks are decoded before, so that is the only Sync)
		{"sibling CPU decodes code on the chunk", raw("\x90", store, cpu.Stop()), 1, codeAt(cpu.TData+0x4000, cpu.Stop(), nil),
			func(c *cpu.CPU) {
				cpu.NextBlock(c, cpu.TCode)
				cpu.NextBlock(c, cpu.TCode+1)
				warmData(c)
				cpu.SiblingDecode(c, cpu.TData+0x4000)
				if !cpu.StoreCached(c, cpu.TData+0x100) {
					t.Error("sibling: the stale store entry is gone before Run (the test does not test Run's Sync)")
				}
			}, slow, 0, 0},
	} {
		st0 := x.Stats()
		e, d := cpu.CompareDirectAfter(t, x, tc.code, memSetup(4, tc.tweak), tc.pre, 100, tc.warm)
		st := x.Stats()
		if d != "" || e != tc.want || st.FastLoads-st0.FastLoads != tc.fl || st.FastStores-st0.FastStores != tc.fs {
			t.Errorf("%s: exit %+v, want %+v; fast loads %d stores %d, want %d %d; %s", tc.name, e, tc.want,
				st.FastLoads-st0.FastLoads, st.FastStores-st0.FastStores, tc.fl, tc.fs, d)
		}
	}
}
