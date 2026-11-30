package cpu_test

// Tests of the translator's memory forms (plan-jit.md J2c). Native stores
// never run under checkjit (it disables fast writes, so the store table is
// empty), so every form is also compared directly: ExecBlock on a machine
// with normal fast writes against the reference (cpu.CompareDirect), with
// cold and pre-warmed lookup tables.

import (
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

const tShared = 0x600000 // a shared-section chunk mapped by sharedSetup

// warmData pre-fills the load and store tables for the data chunk and the
// load table for the code chunk (stores into it must always miss).
func warmData(c *cpu.CPU) {
	cpu.WarmLoad(c, cpu.TData)
	cpu.WarmStore(c, cpu.TData)
	cpu.WarmLoad(c, cpu.TCode)
}

// memSetup: random data chunk contents, RBX/RSI pointers, small RCX/RDX
// indices, FS/GS bases inside the data chunk, then the caller's tweak.
func memSetup(s int64, tweak func(c *cpu.CPU)) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		setups()[s%6](c)
		r := rand.New(rand.NewSource(s))
		buf := make([]byte, mem.ChunkSize)
		r.Read(buf)
		c.Mem.Write(cpu.TData, buf)
		c.R[3], c.R[6] = cpu.TData+0x100, cpu.TData+0x2000
		c.R[1], c.R[2] = uint64(r.Intn(8)), uint64(r.Intn(8))
		c.R[4] = cpu.TData + 0x8000
		c.FSBase, c.GSBase = cpu.TData+0x200, cpu.TData+0x300
		if tweak != nil {
			tweak(c)
		}
	}
}

func sharedSetup(c *cpu.CPU) {
	if _, err := c.Mem.MapSection(tShared, mem.NewSection(mem.ChunkSize), 0, mem.ChunkSize, mem.PageReadWrite, mem.MemMapped, "shared"); err != nil {
		panic(err)
	}
	c.Mem.W64(tShared+8, 0x1122334455667788)
}

type memCase struct {
	kind cpu.OpKind
	code string
	fast byte // the access that must have run on the fast path: 'l' load, 's' store, 0 none (never fast)
}

var memCases = []memCase{
	{cpu.KindMovRM64B, "48 8b 43 08", 'l'},                        // mov rax, [rbx+8]
	{cpu.KindMovRM64B, "4c 8b 7e f8", 'l'},                        // mov r15, [rsi-8]
	{cpu.KindMovRM64B, "48 8b 24 24", 'l'},                        // mov rsp, [rsp]
	{cpu.KindMovRM32B, "8b 43 08", 'l'},                           // mov eax, [rbx+8]
	{cpu.KindMovRM32B, "44 8b 8e 00 01 00 00", 'l'},               // mov r9d, [rsi+0x100]
	{cpu.KindMovRM64, "48 8b 04 cb", 'l'},                         // mov rax, [rbx+rcx*8]
	{cpu.KindMovRM64, "48 8b 44 53 f0", 'l'},                      // mov rax, [rbx+rdx*2-0x10]
	{cpu.KindMovRM64, "48 8b 05 10 00 00 00", 'l'},                // mov rax, [rip+0x10] (code chunk)
	{cpu.KindMovRM64, "48 8b 04 8d 00 00 50 00", 'l'},             // mov rax, [rcx*4+TData]
	{cpu.KindMovRM64, "64 48 8b 04 25 10 00 00 00", 'l'},          // mov rax, fs:[0x10]
	{cpu.KindMovRM64, "65 48 8b 04 cd 08 00 00 00", 'l'},          // mov rax, gs:[rcx*8+8]
	{cpu.KindMovRM32, "8b 04 8b", 'l'},                            // mov eax, [rbx+rcx*4]
	{cpu.KindMovRM32, "65 8b 04 25 40 00 00 00", 'l'},             // mov eax, gs:[0x40]
	{cpu.KindMovzxM8B, "0f b6 43 07", 'l'},                        // movzx eax, byte [rbx+7]
	{cpu.KindMovzxM8B, "48 0f b6 63 ff", 'l'},                     // movzx rsp, byte [rbx-1]
	{cpu.KindMovzxM8, "0f b6 04 0b", 'l'},                         // movzx eax, byte [rbx+rcx]
	{cpu.KindMovzxM8, "64 0f b6 04 25 ff 00 00 00", 'l'},          // movzx eax, byte fs:[0xff]
	{cpu.KindMovzxM16, "0f b7 04 4b", 'l'},                        // movzx eax, word [rbx+rcx*2]
	{cpu.KindMovzxM16, "48 0f b7 43 03", 'l'},                     // movzx rax, word [rbx+3]
	{cpu.KindPop, "58", 'l'},                                      // pop rax
	{cpu.KindPop, "5c", 'l'},                                      // pop rsp
	{cpu.KindPop, "41 5f", 'l'},                                   // pop r15
	{cpu.KindAluRM64, "48 03 43 08", 'l'},                         // add rax, [rbx+8]
	{cpu.KindAluRM64, "48 2b 04 cb", 'l'},                         // sub rax, [rbx+rcx*8]
	{cpu.KindAluRM64, "48 3b 43 08", 'l'},                         // cmp rax, [rbx+8]
	{cpu.KindAluRM64, "48 23 43 08", 'l'},                         // and rax, [rbx+8]
	{cpu.KindAluRM64, "4c 0b 43 08", 'l'},                         // or r8, [rbx+8]
	{cpu.KindAluRM64, "48 33 63 08", 'l'},                         // xor rsp, [rbx+8]
	{cpu.KindAluRM32, "03 43 08", 'l'},                            // add eax, [rbx+8]
	{cpu.KindAluRM32, "2b 04 8b", 'l'},                            // sub eax, [rbx+rcx*4]
	{cpu.KindAluRM32, "3b 43 08", 'l'},                            // cmp eax, [rbx+8]
	{cpu.KindAluRM32, "23 43 08", 'l'},                            // and eax, [rbx+8]
	{cpu.KindAluRM32, "0b 43 08", 'l'},                            // or eax, [rbx+8]
	{cpu.KindAluRM32, "65 33 04 25 08 00 00 00", 'l'},             // xor eax, gs:[8]
	{cpu.KindMovMR64B, "48 89 43 08", 's'},                        // mov [rbx+8], rax
	{cpu.KindMovMR64B, "48 89 64 24 f8", 's'},                     // mov [rsp-8], rsp
	{cpu.KindMovMR32B, "89 43 08", 's'},                           // mov [rbx+8], eax
	{cpu.KindMovMR32B, "44 89 7e fd", 's'},                        // mov [rsi-3], r15d
	{cpu.KindMovMR64, "48 89 04 cb", 's'},                         // mov [rbx+rcx*8], rax
	{cpu.KindMovMR64, "64 48 89 04 25 10 00 00 00", 's'},          // mov fs:[0x10], rax
	{cpu.KindMovMR64, "48 89 05 f0 ff 00 00", 0},                  // mov [rip+0xfff0], rax (code chunk: never fast)
	{cpu.KindMovMR32, "89 04 8b", 's'},                            // mov [rbx+rcx*4], eax
	{cpu.KindMovMR32, "65 89 04 25 08 00 00 00", 's'},             // mov gs:[8], eax
	{cpu.KindMovMI64, "48 c7 43 08 80 ff ff ff", 's'},             // mov qword [rbx+8], -0x80
	{cpu.KindMovMI64, "48 c7 04 cb 01 02 03 04", 's'},             // mov qword [rbx+rcx*8], 0x04030201
	{cpu.KindMovMI32, "c7 43 08 ff ff ff ff", 's'},                // mov dword [rbx+8], -1
	{cpu.KindMovMI32, "64 c7 04 25 20 00 00 00 78 56 34 12", 's'}, // mov dword fs:[0x20], 0x12345678
	{cpu.KindPush, "50", 's'},                                     // push rax
	{cpu.KindPush, "54", 's'},                                     // push rsp
	{cpu.KindPush, "41 57", 's'},                                  // push r15
	{cpu.KindPushI, "6a 80", 's'},                                 // push -0x80
	{cpu.KindPushI, "68 78 56 34 12", 's'},                        // push 0x12345678
	// J2e1: read-modify-write ALU forms, test with memory, narrow stores, sign-extending loads
	{cpu.KindAluMR64B, "48 01 43 08", 's'},                // add [rbx+8], rax
	{cpu.KindAluMR64B, "48 29 43 08", 's'},                // sub [rbx+8], rax
	{cpu.KindAluMR64B, "48 39 43 08", 'l'},                // cmp [rbx+8], rax
	{cpu.KindAluMR64B, "48 31 63 08", 's'},                // xor [rbx+8], rsp
	{cpu.KindAluMR64B, "4c 09 7e f8", 's'},                // or [rsi-8], r15
	{cpu.KindAluMR64B, "48 21 5b 08", 's'},                // and [rbx+8], rbx (the base register)
	{cpu.KindAluMR32B, "01 43 08", 's'},                   // add [rbx+8], eax
	{cpu.KindAluMR32B, "21 43 08", 's'},                   // and [rbx+8], eax
	{cpu.KindAluMR32B, "39 43 08", 'l'},                   // cmp [rbx+8], eax
	{cpu.KindAluMR32B, "29 4e fd", 's'},                   // sub [rsi-3], ecx
	{cpu.KindAluMR, "48 01 04 cb", 's'},                   // add [rbx+rcx*8], rax
	{cpu.KindAluMR, "29 04 8b", 's'},                      // sub [rbx+rcx*4], eax
	{cpu.KindAluMR, "64 48 31 04 25 10 00 00 00", 's'},    // xor fs:[0x10], rax
	{cpu.KindAluMR, "48 39 04 cb", 'l'},                   // cmp [rbx+rcx*8], rax
	{cpu.KindAluMR, "65 01 04 25 08 00 00 00", 's'},       // add gs:[8], eax
	{cpu.KindAluMR, "48 01 05 00 10 00 00", 'l'},          // add [rip+0x1000], rax (code chunk: the store never fast)
	{cpu.KindAluMI, "48 83 43 08 05", 's'},                // add qword [rbx+8], 5
	{cpu.KindAluMI, "83 6b 08 ff", 's'},                   // sub dword [rbx+8], -1
	{cpu.KindAluMI, "48 81 7b 08 00 00 00 80", 'l'},       // cmp qword [rbx+8], -0x80000000
	{cpu.KindAluMI, "83 7b 08 00", 'l'},                   // cmp dword [rbx+8], 0
	{cpu.KindAluMI, "81 64 8b 04 ff 00 ff 00", 's'},       // and dword [rbx+rcx*4+4], 0xff00ff
	{cpu.KindAluMI, "64 48 83 34 25 20 00 00 00 7f", 's'}, // xor qword fs:[0x20], 0x7f
	{cpu.KindAluMI, "83 4b 08 80", 's'},                   // or dword [rbx+8], -0x80
	{cpu.KindTestMR, "48 85 43 08", 'l'},                  // test [rbx+8], rax
	{cpu.KindTestMR, "85 04 8b", 'l'},                     // test [rbx+rcx*4], eax
	{cpu.KindTestMI, "48 f7 43 08 00 00 00 80", 'l'},      // test qword [rbx+8], -0x80000000
	{cpu.KindTestMI, "f7 43 08 ff 00 00 00", 'l'},         // test dword [rbx+8], 0xff
	{cpu.KindMovMR8, "88 43 08", 's'},                     // mov [rbx+8], al
	{cpu.KindMovMR8, "88 63 08", 's'},                     // mov [rbx+8], ah
	{cpu.KindMovMR8, "40 88 63 08", 's'},                  // mov [rbx+8], spl
	{cpu.KindMovMR8, "44 88 3c 8b", 's'},                  // mov [rbx+rcx*4], r15b
	{cpu.KindMovMR8, "64 88 04 25 ff 00 00 00", 's'},      // mov fs:[0xff], al
	{cpu.KindMovMR16, "66 89 43 08", 's'},                 // mov [rbx+8], ax
	{cpu.KindMovMR16, "66 44 89 7e fd", 's'},              // mov [rsi-3], r15w
	{cpu.KindMovxM, "0f be 43 08", 'l'},                   // movsx eax, byte [rbx+8]
	{cpu.KindMovxM, "48 0f bf 43 08", 'l'},                // movsx rax, word [rbx+8]
	{cpu.KindMovxM, "66 0f b6 43 08", 'l'},                // movzx ax, byte [rbx+8]
	{cpu.KindMovxM, "66 0f be 43 08", 'l'},                // movsx ax, byte [rbx+8]
	{cpu.KindMovxM, "0f bf 04 4b", 'l'},                   // movsx eax, word [rbx+rcx*2]
	{cpu.KindMovsxdM, "48 63 43 08", 'l'},                 // movsxd rax, [rbx+8]
	{cpu.KindMovsxdM, "63 04 8b", 'l'},                    // movsxd eax, [rbx+rcx*4]
	{cpu.KindMovsxdM, "66 63 43 08", 'l'},                 // movsxd ax, [rbx+8]
	{cpu.KindCmovM, "48 0f 42 43 08", 'l'},                // cmovb rax, [rbx+8] (CF at run time)
	{cpu.KindCmovM, "44 0f 43 3c 8b", 'l'},                // cmovae r15d, [rbx+rcx*4]
	{cpu.KindCmovM, "66 0f 42 56 fd", 'l'},                // cmovb dx, [rsi-3]
	{cpu.KindCmovM, "64 0f 43 04 25 ff 00 00 00", 'l'},    // cmovae eax, fs:[0xff]
}

// addrTweaks move the pointer registers (and FS/GS) so that the accesses
// land at the chunk end (all widths straddle at some offset), at the chunk
// start, on unmapped memory and on shared-section memory.
func addrTweaks() []func(c *cpu.CPU) {
	tw := []func(c *cpu.CPU){nil}
	for d := uint64(0); d <= 0x18; d++ { // EA offsets 0xffe7..0xffff and beyond (straddling)
		tw = append(tw, func(c *cpu.CPU) {
			c.R[3], c.R[6] = cpu.TData+0x10000-0x10-d, cpu.TData+0x10000+0x8-d
			c.R[4] = cpu.TData + 0x10000 - d // pop at 0xffff..0xffe8; push below
			c.FSBase, c.GSBase = cpu.TData+0x10000-0x110-d, cpu.TData+0x10000-0x10-d
		})
	}
	tw = append(tw,
		func(c *cpu.CPU) { c.R[4] = cpu.TData + 8; c.R[3] = cpu.TData }, // push to the chunk's first qword
		func(c *cpu.CPU) { c.R[4] = cpu.TData; c.R[3] = cpu.TData - 8 }, // push / access below the chunk: unmapped
		func(c *cpu.CPU) { c.R[3], c.R[6], c.R[4] = cpu.TData+0x20000, cpu.TData+0x30000, cpu.TData+0x20008 },
		func(c *cpu.CPU) {
			sharedSetup(c)
			c.R[3], c.R[6], c.R[4], c.FSBase, c.GSBase = tShared, tShared+8, tShared+0x100, tShared, tShared
		},
	)
	return tw
}

func TestJITMemKinds(t *testing.T) {
	x := newExec(t, 8<<20)
	x.SetCountMem(true)
	for _, tc := range memCases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		if k := cpu.DecodeBlock(cpu.TMachine(t, cpu.EngineBlock, code, nil)).Op(0).Kind; k != tc.kind {
			t.Fatalf("%s: op 0 is %v, want %v", tc.code, k, tc.kind)
		}
		st0 := x.Stats()
		for ti, tw := range addrTweaks() {
			for s := range int64(3) {
				setup := memSetup(s, tw)
				for _, warm := range []bool{false, true} {
					var w func(*cpu.CPU)
					if warm {
						w = warmData
					}
					// a read-modify-write depends on its own store: no rerun
					rmw := tc.kind == cpu.KindAluMR64B || tc.kind == cpu.KindAluMR32B || tc.kind == cpu.KindAluMR || tc.kind == cpu.KindAluMI
					res, d := cpu.CompareDirect(t, x, code, setup, 100, w, !rmw)
					if d != "" {
						t.Errorf("%v %s tweak %d setup %d warm %v: %s", tc.kind, tc.code, ti, s, warm, d)
						continue
					}
					// a cold table always misses; after the Go slow path filled it
					// (no fault), the rerun hits unless the access cannot be fast
					if !warm && res.First.Reason != cpu.ExitSlowPath {
						t.Errorf("%v %s tweak %d: cold table: exit %+v, want slowpath", tc.kind, tc.code, ti, res.First)
					}
				}
				if d := cpu.CompareCheckJIT(t, x, code, setup, 100); d != "" {
					t.Errorf("%v %s tweak %d setup %d: ref/checkjit:%s", tc.kind, tc.code, ti, s, d)
				}
			}
		}
		st := x.Stats()
		switch {
		case tc.fast == 's' && st.FastStores == st0.FastStores, tc.fast == 'l' && st.FastLoads == st0.FastLoads:
			t.Errorf("%v %s: no fast-path access (%+v)", tc.kind, tc.code, st)
		case tc.fast == 0 && (st.FastStores != st0.FastStores || st.FastLoads != st0.FastLoads):
			t.Errorf("%v %s: a fast-path access (%+v)", tc.kind, tc.code, st)
		}
	}
	t.Logf("mem kinds: %+v", x.Stats())
}

// Exact expectations for the hit and the miss of each width, the
// straddling offsets and accesses that must never be fast.
func TestJITMemExits(t *testing.T) {
	x := newExec(t, 1<<20)
	x.SetCountMem(true)
	load := func(code string, ea uint64, n int) {
		t.Helper()
		c := cpu.Cat(hexBytes(code), cpu.Stop())
		tw := func(c *cpu.CPU) { c.R[3] = ea - 8 } // [rbx+8]
		for _, warm := range []bool{false, true} {
			var w func(*cpu.CPU)
			if warm {
				w = warmData
			}
			l0 := x.Stats().FastLoads
			res, d := cpu.CompareDirect(t, x, c, memSetup(1, tw), 100, w, true)
			if d != "" {
				t.Errorf("%s ea %#x warm %v: %s", code, ea, warm, d)
				continue
			}
			fits := ea&0xffff <= 0x10000-uint64(n)
			want, fast := cpu.ExitSlowPath, uint64(0)
			switch {
			case warm && fits: // both calls hit
				want, fast = cpu.ExitExt, 2
			case fits: // the Go slow path filled the table: the rerun hits
				fast = 1
				if res.Rerun.Reason != cpu.ExitExt {
					t.Errorf("%s ea %#x: the Go slow path did not fill the table (rerun %+v)", code, ea, res.Rerun)
				}
			}
			if res.First.Reason != want || x.Stats().FastLoads-l0 != fast {
				t.Errorf("%s ea %#x warm %v: exits %+v, fast loads %d", code, ea, warm, res, x.Stats().FastLoads-l0)
			}
		}
	}
	for _, off := range []uint64{0, 0x100, 0xfff8, 0xfff9, 0xfffc, 0xfffd, 0xfffe, 0xffff} {
		load("48 8b 43 08", cpu.TData+off, 8)
		load("8b 43 08", cpu.TData+off, 4)
		load("48 0f b7 43 08", cpu.TData+off, 2)
		load("0f b6 43 08", cpu.TData+off, 1)
	}

	// stores into the code chunk (watched page and other page), into
	// shared memory: never fast, even after a Go store to the same chunk
	for _, tc := range []struct {
		name string
		code string
		set  func(c *cpu.CPU)
	}{
		{"smc same page", "48 89 03 48 89 c1", func(c *cpu.CPU) { c.R[3] = cpu.TCode + 3 }},       // overwrite the next instruction
		{"smc other page", "48 89 03 48 89 c1", func(c *cpu.CPU) { c.R[3] = cpu.TCode + 0x8000 }}, // chunk watched, page not
		{"shared load", "48 8b 43 08", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"shared store", "48 89 43 08", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"shared push", "50", func(c *cpu.CPU) { sharedSetup(c); c.R[4] = tShared + 0x100 }},
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		warm := func(c *cpu.CPU) {
			warmData(c)
			cpu.WarmStore(c, cpu.TCode+0x8000)
			if c.Mem.Shared(tShared) {
				cpu.WarmStore(c, tShared)
				cpu.WarmLoad(c, tShared)
			}
		}
		st0 := x.Stats()
		res, d := cpu.CompareDirect(t, x, code, memSetup(2, tc.set), 100, warm, true)
		st := x.Stats()
		if d != "" || res.First.Reason != cpu.ExitSlowPath || res.First.Op != 0 || st.FastStores != st0.FastStores ||
			(tc.name == "shared load" && st.FastLoads != st0.FastLoads) {
			t.Errorf("%s: %+v %s (fast stores %d)", tc.name, res, d, st.FastStores-st0.FastStores)
		}
	}

	// a miss after retired ops: Op, Retired, RIP and the refund are those of
	// the stop before the memory op
	code := cpu.Cat(hexBytes("48 89 c1 90 48 01 c8 48 8b 43 08 48 89 c2"), cpu.Stop())
	res, d := cpu.CompareDirect(t, x, code, memSetup(3, func(c *cpu.CPU) { c.R[3] = cpu.TData + 0x20000 }), 100, warmData, false)
	if d != "" || res.First != (cpu.BlockExit{Reason: cpu.ExitSlowPath, Op: 2, Retired: 3}) {
		t.Errorf("miss after 3 instructions: %+v %s", res, d)
	}
}

// genMemInstr returns one random memory-form instruction (translated or a
// neighbour that is not), with operands off the pointer registers RBX, RSI,
// RDI, RBP, RSP and the small indices RCX, RDX, sometimes RIP-relative or
// FS/GS-relative.
func genMemInstr(r *rand.Rand) []byte {
	var pre []byte
	switch r.Intn(8) {
	case 0:
		pre = []byte{0x64}
	case 1:
		pre = []byte{0x65}
	}
	rex := byte(0x40)
	if r.Intn(2) == 0 {
		rex |= 8 // W
	}
	if r.Intn(3) == 0 {
		rex |= 4 // R: r8..r15 in ModRM.reg
	}
	reg := byte(r.Intn(8))
	operand := func() []byte {
		if r.Intn(16) == 0 { // RIP-relative: the code chunk
			d := uint32(r.Intn(0x40))
			if r.Intn(2) == 0 {
				d = 0xfff0 + uint32(r.Intn(0x20))
			}
			return []byte{reg<<3 | 5, byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)}
		}
		base := []byte{3, 6, 7, 5, 4}[r.Intn(5)]
		mod := byte(1 + r.Intn(2))
		if base != 5 && r.Intn(3) == 0 {
			mod = 0
		}
		var b []byte
		if base == 4 || r.Intn(3) == 0 { // SIB
			idx := []byte{1, 2, 4}[r.Intn(3)] // rcx, rdx, none
			b = []byte{mod<<6 | reg<<3 | 4, byte(r.Intn(4))<<6 | idx<<3 | base}
		} else {
			b = []byte{mod<<6 | reg<<3 | base}
		}
		switch mod {
		case 1:
			b = append(b, byte(r.Intn(256)))
		case 2:
			d := uint32(r.Intn(0x200)) - 0x100
			b = append(b, byte(d), byte(d>>8), byte(d>>16), byte(d>>24))
		}
		return b
	}
	imm32 := func() []byte {
		v := r.Uint32()
		if r.Intn(2) == 0 {
			v = uint32(r.Intn(5)) - 2
		}
		return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
	switch r.Intn(20) {
	case 12, 13: // ALU m, r (add or and sub xor cmp; rarely adc sbb, not translated); J2e4: also m8, r8 / m16, r16
		op := []byte{0x01, 0x09, 0x21, 0x29, 0x31, 0x39, 0x01, 0x39, 0x11, 0x19}[r.Intn(10)]
		switch r.Intn(4) {
		case 0: // 8-bit (AH..BH without REX)
			if r.Intn(2) == 0 {
				return cpu.Cat(pre, []byte{op - 1}, operand())
			}
			return cpu.Cat(pre, []byte{rex &^ 8, op - 1}, operand())
		case 1:
			return cpu.Cat(pre, []byte{0x66, rex &^ 8, op}, operand())
		}
		return cpu.Cat(pre, []byte{rex, op}, operand())
	case 14: // ALU m, imm8 / imm32 (the sub-op in ModRM.reg); J2e4: also m8, imm8 / m16, imm8 / imm16
		reg = []byte{0, 1, 4, 5, 6, 7, 2}[r.Intn(7)]
		rex &^= 4
		switch r.Intn(5) {
		case 0:
			return cpu.Cat(pre, []byte{rex &^ 8, 0x80}, operand(), []byte{byte(r.Intn(256))})
		case 1:
			if r.Intn(2) == 0 {
				return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x83}, operand(), []byte{byte(r.Intn(256))})
			}
			return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x81}, operand(), []byte{byte(r.Intn(256)), byte(r.Intn(256))})
		}
		if r.Intn(2) == 0 {
			return cpu.Cat(pre, []byte{rex, 0x83}, operand(), []byte{byte(r.Intn(256))})
		}
		return cpu.Cat(pre, []byte{rex, 0x81}, operand(), imm32())
	case 15: // test m, r / test m, imm32; J2e3: test m8/m16, r / imm
		switch r.Intn(6) {
		case 0, 1:
			return cpu.Cat(pre, []byte{rex, 0x85}, operand())
		case 2: // test m8, r8 (AH..BH without REX)
			if r.Intn(2) == 0 {
				return cpu.Cat(pre, []byte{0x84}, operand())
			}
			return cpu.Cat(pre, []byte{rex &^ 8, 0x84}, operand())
		case 3: // test m16, r16
			return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x85}, operand())
		case 4: // test m8, imm8 / m16, imm16
			reg = 0
			if r.Intn(2) == 0 {
				return cpu.Cat(pre, []byte{0xF6}, operand(), []byte{byte(r.Intn(256))})
			}
			return cpu.Cat(pre, []byte{0x66, 0xF7}, operand(), []byte{byte(r.Intn(256)), byte(r.Intn(256))})
		}
		reg, rex = 0, rex&^4
		return cpu.Cat(pre, []byte{rex, 0xF7}, operand(), imm32())
	case 18, 19: // J2e3: inc/dec m8/m16/m32/m64
		reg, rex = byte(r.Intn(2)), rex&^4
		switch r.Intn(4) {
		case 0:
			return cpu.Cat(pre, []byte{0xFE}, operand())
		case 1:
			return cpu.Cat(pre, []byte{0x66, 0xFF}, operand())
		}
		return cpu.Cat(pre, []byte{rex, 0xFF}, operand())
	case 16: // mov m8, r8 (AH..BH without REX), mov m16, r16
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(pre, []byte{0x88}, operand())
		case 1:
			return cpu.Cat(pre, []byte{rex &^ 8, 0x88}, operand())
		}
		return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x89}, operand())
	case 17: // movzx/movsx r16/32/64, m8/m16; movsxd; (rarely) imul r, m and neg m, not translated
		switch r.Intn(6) {
		case 0:
			return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x0F, 0xB6 + byte(r.Intn(2))*8}, operand())
		case 1, 2:
			return cpu.Cat(pre, []byte{rex, 0x0F, 0xBE + byte(r.Intn(2))}, operand())
		case 3:
			return cpu.Cat(pre, []byte{rex, 0x63}, operand())
		case 4:
			return cpu.Cat(pre, []byte{rex, 0x0F, 0xAF}, operand())
		}
		reg, rex = 3, rex&^4
		return cpu.Cat(pre, []byte{rex, 0xF7}, operand())
	case 0, 1:
		return cpu.Cat(pre, []byte{rex, 0x8B}, operand()) // mov r, m
	case 2, 3:
		return cpu.Cat(pre, []byte{rex, 0x89}, operand()) // mov m, r
	case 4:
		reg = 0
		switch r.Intn(4) {
		case 0: // J2e4: mov m8, imm8 / m16, imm16
			return cpu.Cat(pre, []byte{0xC6}, operand(), []byte{byte(r.Intn(256))})
		case 1:
			return cpu.Cat(pre, []byte{0x66, 0xC7}, operand(), []byte{byte(r.Intn(256)), byte(r.Intn(256))})
		}
		return cpu.Cat(pre, []byte{rex, 0xC7}, operand(), imm32()) // mov m, imm32
	case 5:
		return cpu.Cat(pre, []byte{rex, 0x0F, 0xB6 + byte(r.Intn(2))}, operand()) // movzx r, m8/m16
	case 6, 7: // ALU r, m (add or and sub xor cmp; rarely adc sbb, not translated)
		op := []byte{0x03, 0x0B, 0x23, 0x2B, 0x33, 0x3B, 0x03, 0x3B, 0x13, 0x1B}[r.Intn(10)]
		return cpu.Cat(pre, []byte{rex, op}, operand())
	case 8:
		if r.Intn(4) == 0 {
			return []byte{0x41, 0x50 + byte(r.Intn(8))} // push r8..r15
		}
		return []byte{0x50 + byte(r.Intn(8))}
	case 9:
		if r.Intn(4) == 0 {
			return []byte{0x41, 0x58 + byte(r.Intn(8))} // pop r8..r15
		}
		return []byte{0x58 + byte(r.Intn(8))}
	case 10:
		if r.Intn(2) == 0 {
			return []byte{0x6A, byte(r.Intn(256))}
		}
		return cpu.Cat([]byte{0x68}, imm32())
	}
	switch r.Intn(3) { // J2e4: mov r8, m8 (AH..BH without REX, SPL..DIL / R8B.. with), mov r16, m16
	case 0:
		return cpu.Cat(pre, []byte{rex &^ 8, 0x8A}, operand())
	case 1:
		return cpu.Cat(pre, []byte{0x66, rex &^ 8, 0x8B}, operand())
	}
	return cpu.Cat(pre, []byte{[]byte{0x88, 0x8A}[r.Intn(2)]}, operand()) // mov m8, r8 / mov r8, m8
}

// A read-modify-write whose load lookup hits but whose store lookup misses
// (load table warm, store table cold, or the chunk not storable: code,
// shared memory) stops before the op with nothing changed; with both warm
// it runs natively and stores.
func TestJITMemRMWStoreMiss(t *testing.T) {
	x := newExec(t, 8<<20)
	x.SetCountMem(true)
	for _, code := range []string{"48 01 43 08", "29 43 08", "48 31 04 cb", "83 6b 08 ff", "48 81 73 08 ff 00 00 00"} {
		c := cpu.Cat(hexBytes(code), cpu.Stop())
		for _, tc := range []struct {
			name string
			set  func(c *cpu.CPU)
			warm func(c *cpu.CPU)
			fast bool
		}{
			{"store cold", nil, func(c *cpu.CPU) { cpu.WarmLoad(c, cpu.TData) }, false},
			{"both warm", nil, warmData, true},
			{"chunk end", func(c *cpu.CPU) { c.R[3], c.R[1] = cpu.TData+0x10000-0x10, 0 }, warmData, true},
			{"code chunk", func(c *cpu.CPU) { c.R[3], c.R[1] = cpu.TCode+0x8000, 0 }, func(c *cpu.CPU) {
				warmData(c)
				cpu.WarmStore(c, cpu.TCode+0x8000)
			}, false},
			{"shared", func(c *cpu.CPU) { sharedSetup(c); c.R[3], c.R[1] = tShared, 0 }, func(c *cpu.CPU) {
				warmData(c)
				cpu.WarmLoad(c, tShared)
				cpu.WarmStore(c, tShared)
			}, false},
		} {
			for s := range int64(3) {
				st0 := x.Stats()
				res, d := cpu.CompareDirect(t, x, c, memSetup(s, tc.set), 100, tc.warm, false)
				st := x.Stats()
				if d != "" {
					t.Errorf("%s %s setup %d: %s", code, tc.name, s, d)
					continue
				}
				stored := st.FastStores != st0.FastStores
				if tc.fast != stored || !tc.fast && res.First != (cpu.BlockExit{Reason: cpu.ExitSlowPath}) {
					t.Errorf("%s %s setup %d: exit %+v, fast stores %d", code, tc.name, s, res.First, st.FastStores-st0.FastStores)
				}
			}
		}
	}
}

// fuzzMemSetup: the setups of the register fuzz, pointer registers into
// the data chunk (sometimes at its end), small indices, random data,
// with pending, sometimes a pending flag record.
func fuzzMemSetup(s int64, pending bool) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		qaSetup(s, pending && s%3 == 0)(c)
		r := rand.New(rand.NewSource(s ^ 0x5eed))
		buf := make([]byte, mem.ChunkSize)
		r.Read(buf)
		c.Mem.Write(cpu.TData, buf)
		ptr := func() uint64 {
			if r.Intn(6) == 0 {
				return cpu.TData + 0x10000 - uint64(r.Intn(0x120))
			}
			return cpu.TData + 0x200 + uint64(r.Intn(0xf000))
		}
		for _, i := range []int{3, 5, 6, 7} {
			c.R[i] = ptr()
		}
		c.R[4] = ptr() &^ 7
		if r.Intn(8) == 0 {
			c.R[4] |= uint64(r.Intn(8))
		}
		c.R[1], c.R[2] = uint64(r.Intn(0x40)), uint64(r.Intn(0x40))
		c.FSBase, c.GSBase = ptr(), ptr()
	}
}

// Random blocks of memory and register forms compared directly with the
// reference, with cold and pre-warmed tables and normal fast writes.
func TestJITMemFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	n := 5000
	if testing.Short() {
		n = 1000
	}
	fails, resumed := 0, 0
	for _, seed := range []int64{101, 202, 303, 404} {
		r := rand.New(rand.NewSource(seed))
		for i := range n {
			var code []byte
			for range 1 + r.Intn(12) {
				if r.Intn(2) == 0 {
					code = append(code, genMemInstr(r)...)
				} else {
					code = append(code, genInstr(r)...)
				}
			}
			code = cpu.Cat(code, cpu.Stop())
			setup := fuzzMemSetup(r.Int63(), true)
			var warm func(*cpu.CPU)
			if r.Intn(4) != 0 {
				warm = warmData
			}
			res, d := cpu.CompareDirect(t, x, code, setup, 1+r.Intn(40), warm, false)
			if res.Resumed {
				resumed++
			}
			if d != "" {
				t.Errorf("seed %d case %d code % x: %s", seed, i, code, d)
				if fails++; fails > 5 {
					t.Fatal("too many failures")
				}
			}
		}
	}
	st := x.Stats()
	t.Logf("mem fuzz (%d blocks, %d resumed): %+v", 4*n, resumed, st)
	if st.FastLoads < uint64(n) || st.FastStores < uint64(n) || st.SlowPath == 0 || st.Native < uint64(2*n) {
		t.Fatalf("too few native accesses or executions: %+v", st)
	}
}

// The memory fuzz blocks under checkjit (native loads, stores via Go).
func TestJITMemCheckFuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 3000
	if testing.Short() {
		n = 600
	}
	r := rand.New(rand.NewSource(505))
	fails := 0
	for i := range n {
		var code []byte
		for range 1 + r.Intn(12) {
			if r.Intn(2) == 0 {
				code = append(code, genMemInstr(r)...)
			} else {
				code = append(code, genInstr(r)...)
			}
		}
		code = cpu.Cat(code, cpu.Stop())
		if d := cpu.CompareCheckJIT(t, x, code, fuzzMemSetup(r.Int63(), false), 1+r.Intn(40)); d != "" {
			t.Errorf("case %d code % x:%s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	t.Logf("mem check fuzz: %+v", x.Stats())
}
