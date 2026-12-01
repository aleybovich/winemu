package cpu_test

// Page-granular commit state under every engine (mem/commit.go): an access
// to an uncommitted page of a chunk whose other pages are in use faults, at
// the exact address, with the read/write kind, at the instruction, and a
// handler that commits the page and resumes the instruction works.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

const (
	pgBase   = 0x700000 // a reservation of pgChunks chunks with commit state
	pgChunks = 3
	pgPages  = pgChunks * mem.ChunkSize / mem.PageSize
	pgEnd    = pgBase + pgChunks*mem.ChunkSize
)

var pgEngines = []cpu.Engine{cpu.EngineInterp, cpu.EngineBlock, cpu.EngineCheck, cpu.EngineJIT, cpu.EngineCheckJIT}

// pgMachine is a TMachine with the reservation at pgBase, the pages of on
// committed, and hypercall 5: commit (rdx != 0) or decommit rsi bytes at rdi
// (as VirtualFree: the thread's fetch cache is invalidated).
func pgMachine(t *testing.T, eng cpu.Engine, code []byte, on []bool, setup func(c *cpu.CPU)) (*cpu.CPU, *mem.Region) {
	t.Helper()
	var rg *mem.Region
	c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
		r, err := c.Mem.Map(pgBase, pgChunks*mem.ChunkSize, mem.PageExecuteReadWrite, mem.MemPrivate, "paged")
		if err != nil {
			t.Fatal(err)
		}
		rg = r
		r.Reserve()
		for p, ok := range on {
			if ok {
				c.Mem.SetCommitted(r, pgBase+uint64(p)*mem.PageSize, mem.PageSize, true)
			}
		}
		h := c.Hyper
		c.Hyper = func(c *cpu.CPU, idx uint32) {
			if idx != 5 {
				h(c, idx)
				return
			}
			c.Mem.SetCommitted(r, c.R[cpu.RDI], c.R[cpu.RSI], c.R[cpu.RDX] != 0)
			c.InvalidateCode()
		}
		if setup != nil {
			setup(c)
		}
	})
	return c, rg
}

// pgRun runs c in slices of budget() instructions until it stops or panics;
// it returns the panic value (nil: stopped).
func pgRun(c *cpu.CPU, budget func() int) (r any) {
	defer func() { r = recover() }()
	for i := 0; i < 1<<20 && !c.Stop; i++ {
		c.Run(budget())
	}
	return nil
}

// pgExec registers the native executor for the test (nil without a JIT).
func pgExec(t *testing.T) *jit.Executor {
	t.Helper()
	if !jit.Available {
		return nil
	}
	x, err := jit.NewExecutor(64 << 20)
	if err != nil {
		t.Fatal(err)
	}
	cpu.RegisterBlockExecutor(x)
	t.Cleanup(func() { cpu.RegisterBlockExecutor(nil) })
	return x
}

func pgSkip(x *jit.Executor, eng cpu.Engine) bool {
	return x == nil && (eng == cpu.EngineJIT || eng == cpu.EngineCheckJIT)
}

// The model: commit state per page and the bytes of the committed pages.
type pgModel struct {
	on   [pgPages]bool
	data [pgChunks * mem.ChunkSize]byte
}

// bad returns the first inaccessible address of [a, a+n).
func (m *pgModel) bad(a, n uint64) (uint64, bool) {
	for p := a; p < a+n; p = p&^(mem.PageSize-1) + mem.PageSize {
		if p < pgBase || p >= pgEnd || !m.on[(p-pgBase)/mem.PageSize] {
			return p, true
		}
	}
	return 0, false
}

func (m *pgModel) set(a, n uint64, on bool) {
	for p := (a - pgBase) / mem.PageSize; p < (a+n-pgBase)/mem.PageSize; p++ {
		if !on || !m.on[p] {
			clear(m.data[p*mem.PageSize : (p+1)*mem.PageSize])
		}
		m.on[p] = on
	}
}

// pgFault is a fault the model expects: where, what, at which instruction,
// and for a string instruction its registers at the fault.
type pgFault struct {
	ip, addr      uint64
	write, str    bool
	rsi, rdi, rcx uint64
}

const (
	pgLoad = iota
	pgStore
	pgRMW
	pgMovs
	pgStos
	pgSet
)

// pgOp is one instruction of a generated program that accesses memory (or
// the commit hypercall), with everything the model needs.
type pgOp struct {
	kind int
	ip   uint64
	a, b uint64 // address; movs: destination, source; set: start
	n    uint64 // access (element) size; set: bytes
	cnt  uint64 // elements of a string instruction
	v    []byte // the bytes a store writes (stos: one element)
	on   bool   // set: commit
}

// pgProgram generates the code of a random program and its ops. The program
// runs its ops reps times (r15 counts) and stops.
func pgProgram(r *rand.Rand) (code []byte, ops []pgOp) {
	le := binary.LittleEndian
	imm64 := func(opc byte, rexB bool, v uint64) {
		rex := byte(0x48)
		if rexB {
			rex = 0x49
		}
		code = le.AppendUint64(append(code, rex, opc), v)
	}
	addr := func(n uint64) uint64 {
		a := pgBase + uint64(r.Intn(pgChunks*mem.ChunkSize))
		switch r.Intn(4) {
		case 0: // around a page border
			a = a&^(mem.PageSize-1) + mem.PageSize - uint64(r.Intn(20))
		case 1:
			a &^= 7
		}
		return min(a, pgEnd-n)
	}
	val := func(n uint64) []byte {
		b := make([]byte, n)
		r.Read(b)
		return b
	}
	ip := func() uint64 { return cpu.TCode + uint64(len(code)) }
	for range 12 + r.Intn(40) {
		switch k := r.Intn(20); {
		case k < 9: // a group of accesses through rbx (probe reuse)
			base := addr(64)
			imm64(0xBB, false, base) // mov rbx, base
			for range 1 + r.Intn(4) {
				d := int8(r.Intn(96) - 48)
				a := base + uint64(int64(d))
				if a < pgBase || a+16 > pgEnd {
					d, a = 0, base
				}
				n := uint64(1) << r.Intn(4)
				switch r.Intn(9) {
				case 0, 1, 2, 3: // load
					ops = append(ops, pgOp{kind: pgLoad, ip: ip(), a: a, n: n})
					code = append(code, [][]byte{{0x0F, 0xB6, 0x43}, {0x0F, 0xB7, 0x43}, {0x8B, 0x43}, {0x48, 0x8B, 0x43}}[trail(n)]...)
					code = append(code, byte(d))
				case 4, 5, 6: // store of rcx
					v := val(8)
					imm64(0xB9, false, le.Uint64(v)) // mov rcx, v
					ops = append(ops, pgOp{kind: pgStore, ip: ip(), a: a, n: n, v: v[:n]})
					code = append(code, [][]byte{{0x88, 0x4B}, {0x66, 0x89, 0x4B}, {0x89, 0x4B}, {0x48, 0x89, 0x4B}}[trail(n)]...)
					code = append(code, byte(d))
				case 7: // add [rbx+d], rcx, also with a lock prefix
					v := val(8)
					imm64(0xB9, false, le.Uint64(v))
					ops = append(ops, pgOp{kind: pgRMW, ip: ip(), a: a, n: 8, v: v})
					if r.Intn(2) == 0 {
						code = append(code, 0xF0)
					}
					code = append(code, 0x48, 0x01, 0x4B, byte(d))
				default: // movq xmm0, rcx ; movdqu [rbx+d], xmm0 ; or the load
					if r.Intn(2) == 0 {
						ops = append(ops, pgOp{kind: pgLoad, ip: ip(), a: a, n: 16})
						code = append(code, 0xF3, 0x0F, 0x6F, 0x43, byte(d))
						break
					}
					v := append(val(8), make([]byte, 8)...)
					imm64(0xB9, false, le.Uint64(v))
					code = append(code, 0x66, 0x48, 0x0F, 0x6E, 0xC1)
					ops = append(ops, pgOp{kind: pgStore, ip: ip(), a: a, n: 16, v: v})
					code = append(code, 0xF3, 0x0F, 0x7F, 0x43, byte(d))
				}
			}
		case k < 12: // push rcx / pop rax
			sp := addr(16)&^7 + 8
			imm64(0xBC, false, sp) // mov rsp, sp
			if r.Intn(2) == 0 {
				v := val(8)
				imm64(0xB9, false, le.Uint64(v))
				ops = append(ops, pgOp{kind: pgStore, ip: ip(), a: sp - 8, n: 8, v: v})
				code = append(code, 0x51)
			} else {
				ops = append(ops, pgOp{kind: pgLoad, ip: ip(), a: sp, n: 8})
				code = append(code, 0x58)
			}
		case k < 15: // rep movsb / movsq
			n := uint64(1) << (3 * r.Intn(2))
			cnt := uint64(1 + r.Intn(3*mem.PageSize/int(n)))
			if r.Intn(3) == 0 {
				cnt = uint64(1 + r.Intn(24))
			}
			dst, src := addr(cnt*n), addr(cnt*n)
			imm64(0xBF, false, dst)
			imm64(0xBE, false, src)
			imm64(0xB9, false, cnt)
			ops = append(ops, pgOp{kind: pgMovs, ip: ip(), a: dst, b: src, n: n, cnt: cnt})
			if n == 8 {
				code = append(code, 0xF3, 0x48, 0xA5)
			} else {
				code = append(code, 0xF3, 0xA4)
			}
		case k < 17: // rep stosb / stosq
			n := uint64(1) << (3 * r.Intn(2))
			cnt := uint64(1 + r.Intn(3*mem.PageSize/int(n)))
			dst := addr(cnt * n)
			v := val(8)
			if r.Intn(2) == 0 { // all bytes equal: the bulk path
				for i := range v {
					v[i] = v[0]
				}
			}
			imm64(0xBF, false, dst)
			imm64(0xB8, false, le.Uint64(v))
			imm64(0xB9, false, cnt)
			ops = append(ops, pgOp{kind: pgStos, ip: ip(), a: dst, n: n, cnt: cnt, v: v[:n]})
			if n == 8 {
				code = append(code, 0xF3, 0x48, 0xAB)
			} else {
				code = append(code, 0xF3, 0xAA)
			}
		default: // commit or decommit some pages
			p := r.Intn(pgPages)
			n := 1 + r.Intn(min(18, pgPages-p))
			on := r.Intn(2) == 0
			imm64(0xBF, false, pgBase+uint64(p)*mem.PageSize)
			imm64(0xBE, false, uint64(n)*mem.PageSize)
			code = append(code, 0xBA, b2b(on), 0, 0, 0) // mov edx, on
			ops = append(ops, pgOp{kind: pgSet, a: pgBase + uint64(p)*mem.PageSize, n: uint64(n) * mem.PageSize, on: on})
			code = append(code, 0x0F, 0x04, 5, 0, 0, 0)
		}
	}
	// dec r15 ; jnz start ; stop
	code = append(code, 0x49, 0xFF, 0xCF, 0x0F, 0x85)
	code = le.AppendUint32(code, uint32(-int32(len(code)+4)))
	return append(code, cpu.Stop()...), ops
}

func trail(n uint64) int { return map[uint64]int{1: 0, 2: 1, 4: 2, 8: 3}[n] }

func b2b(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// pgSimulate runs ops reps times on the model, with a handler that commits
// the page of every fault and resumes; it returns the faults in order.
func pgSimulate(m *pgModel, ops []pgOp, reps int) (faults []pgFault) {
	le := binary.LittleEndian
	access := func(f pgFault, a, n uint64) {
		for {
			bad, isBad := m.bad(a, n)
			if !isBad {
				return
			}
			f.addr = bad
			faults = append(faults, f)
			m.set(bad&^(mem.PageSize-1), mem.PageSize, true)
		}
	}
	for range reps {
		for _, o := range ops {
			at := m.data[o.a-pgBase:]
			switch o.kind {
			case pgLoad:
				access(pgFault{ip: o.ip}, o.a, o.n)
			case pgStore:
				access(pgFault{ip: o.ip, write: true}, o.a, o.n)
				copy(at, o.v)
			case pgRMW:
				access(pgFault{ip: o.ip}, o.a, o.n)
				le.PutUint64(at, le.Uint64(at)+le.Uint64(o.v))
			case pgMovs, pgStos:
				for i := uint64(0); i < o.cnt; i++ {
					f := pgFault{ip: o.ip, str: true, rdi: o.a + i*o.n, rcx: o.cnt - i}
					if o.kind == pgMovs {
						f.rsi = o.b + i*o.n
						access(f, f.rsi, o.n)
					}
					f.write = true
					access(f, f.rdi, o.n)
					if o.kind == pgMovs {
						copy(m.data[f.rdi-pgBase:], m.data[f.rsi-pgBase:f.rsi-pgBase+o.n])
					} else {
						copy(m.data[f.rdi-pgBase:], o.v)
					}
				}
			case pgSet:
				m.set(o.a, o.n, o.on)
			}
		}
	}
	return faults
}

// Random programs under every engine against the model: the same faults in
// the same order (address, kind, instruction, string registers), the same
// memory at the end, and the same registers as the interpreter.
func TestPagedEngines(t *testing.T) {
	x := pgExec(t)
	if x != nil {
		x.SetCountMem(true)
	}
	cases := 400
	if testing.Short() || cpu.RaceOn {
		cases = 40
	}
	nOps, nFaults := 0, 0
	for seed := int64(1); seed <= int64(cases); seed++ {
		r := rand.New(rand.NewSource(seed))
		code, ops := pgProgram(r)
		reps := 1 + r.Intn(3)
		var start pgModel
		for p := range start.on {
			start.on[p] = r.Intn(3) != 0
		}
		if seed%5 == 0 { // everything committed at first: chunks start in the fast tables
			for p := range start.on {
				start.on[p] = true
			}
		}
		model := start
		faults := pgSimulate(&model, ops, reps)
		nOps, nFaults = nOps+len(ops)*reps, nFaults+len(faults)
		var ref *cpu.CPU
		for _, eng := range pgEngines {
			if pgSkip(x, eng) {
				continue
			}
			br := rand.New(rand.NewSource(seed*31 + int64(eng)))
			c, rg := pgMachine(t, eng, code, start.on[:], func(c *cpu.CPU) { c.R[cpu.R15] = uint64(reps) })
			fail := func(format string, args ...any) {
				t.Helper()
				t.Fatalf("seed %d engine %v: %s", seed, eng, fmt.Sprintf(format, args...))
			}
			for fi := 0; ; fi++ {
				p := pgRun(c, func() int { return 1 + br.Intn(60) })
				if p == nil {
					if fi != len(faults) {
						fail("stopped after %d faults, the model has %d (next %+v)", fi, len(faults), faults[fi])
					}
					break
				}
				f, ok := p.(*mem.Fault)
				if !ok {
					fail("panic: %v", p)
				}
				if fi >= len(faults) {
					fail("fault %d (%v at %#x) beyond the model's", fi, f, c.IP0)
				}
				w := faults[fi]
				if f.Addr != w.addr || f.Write != w.write || c.IP0 != w.ip {
					fail("fault %d: %#x write=%v at %#x, model %#x write=%v at %#x", fi, f.Addr, f.Write, c.IP0, w.addr, w.write, w.ip)
				}
				if w.str && (c.R[cpu.RDI] != w.rdi || c.R[cpu.RCX] != w.rcx || w.rsi != 0 && c.R[cpu.RSI] != w.rsi) {
					fail("fault %d: string registers rsi %#x rdi %#x rcx %#x, model %#x %#x %#x", fi, c.R[cpu.RSI], c.R[cpu.RDI], c.R[cpu.RCX], w.rsi, w.rdi, w.rcx)
				}
				// the handler: commit the page, run the instruction again
				c.Mem.SetCommitted(rg, f.Addr&^(mem.PageSize-1), mem.PageSize, true)
				c.RIP = c.IP0
			}
			for p := range model.on {
				a := pgBase + uint64(p)*mem.PageSize
				if c.Mem.Valid(a) != model.on[p] {
					fail("page %d: committed %v, model %v", p, c.Mem.Valid(a), model.on[p])
				}
				if model.on[p] && !bytes.Equal(c.Mem.ReadBytes(a, mem.PageSize), model.data[p*mem.PageSize:(p+1)*mem.PageSize]) {
					fail("page %d: contents differ from the model", p)
				}
			}
			if ref == nil {
				ref = c
			} else if c.R != ref.R || c.X[0] != ref.X[0] {
				fail("registers differ from the interpreter: %v / %v", c, ref)
			}
			cpu.ReleaseCode(c.Mem)
		}
	}
	t.Logf("%d programs, %d ops, %d faults", cases, nOps, nFaults)
	if nFaults < cases {
		t.Errorf("only %d faults in %d programs", nFaults, cases)
	}
	if x != nil {
		if st := x.Stats(); st.FastLoads == 0 || st.FastStores == 0 {
			t.Errorf("no native accesses: %+v", st)
		}
	}
}

// Instruction fetch and decoding stop at the end of the committed pages.
func TestPagedFetch(t *testing.T) {
	x := pgExec(t)
	const page = pgBase + 5*mem.PageSize // committed; the pages around it are not
	on := make([]bool, pgPages)
	on[5] = true
	jmpPage := []byte{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0} // mov rax, imm64 ; jmp rax
	for _, tc := range []struct {
		name     string
		at       uint64 // where the main code jumps to
		tail     []byte // the last bytes of the page
		addr, ip uint64 // the expected fault
	}{
		{"fall off the page", page + mem.PageSize - 3, []byte{0x90, 0x90, 0x90}, page + mem.PageSize, page + mem.PageSize},
		{"instruction across the page end", page + mem.PageSize - 4, []byte{0x90, 0x90, 0xB8, 0x01}, page + mem.PageSize, page + mem.PageSize - 2},
		{"prefix at the page end", page + mem.PageSize - 2, []byte{0x90, 0x48}, page + mem.PageSize, page + mem.PageSize - 1},
		{"jump into the next page", page + mem.PageSize + 0x10, nil, page + mem.PageSize + 0x10, page + mem.PageSize + 0x10},
		{"jump into the page before", page - 1, nil, page - 1, page - 1},
	} {
		for _, eng := range pgEngines {
			if pgSkip(x, eng) {
				continue
			}
			code := bytes.Clone(jmpPage)
			binary.LittleEndian.PutUint64(code[2:], tc.at)
			c, _ := pgMachine(t, eng, code, on, func(c *cpu.CPU) {
				c.Mem.Write(page+mem.PageSize-uint64(len(tc.tail)), tc.tail)
			})
			p := pgRun(c, func() int { return 50 })
			f, ok := p.(*mem.Fault)
			if !ok || f.Addr != tc.addr || f.Write || c.IP0 != tc.ip {
				t.Errorf("%s, engine %v: %v at %#x, want a read fault of %#x at %#x", tc.name, eng, p, c.IP0, tc.addr, tc.ip)
			}
			cpu.ReleaseCode(c.Mem)
		}
	}
	// code that ran (decoded, translated), then its page is decommitted
	const fn = pgBase + 2*mem.PageSize
	on[2] = true
	// mov rbx, fn ; call rbx ; hyper 5 (decommit rdi/rsi/rdx) ; call rbx ; stop
	code := cpu.Cat([]byte{0x48, 0xBB}, binary.LittleEndian.AppendUint64(nil, fn), []byte{0xFF, 0xD3, 0xFF, 0xD3, 0x0F, 0x04, 5, 0, 0, 0, 0xFF, 0xD3}, cpu.Stop())
	for _, eng := range pgEngines {
		if pgSkip(x, eng) {
			continue
		}
		c, _ := pgMachine(t, eng, code, on, func(c *cpu.CPU) {
			c.Mem.Write(fn, []byte{0x48, 0xFF, 0xC1, 0xC3}) // inc rcx ; ret
			c.R[cpu.RDI], c.R[cpu.RSI], c.R[cpu.RDX] = fn, mem.PageSize, 0
		})
		p := pgRun(c, func() int { return 3 })
		f, ok := p.(*mem.Fault)
		if !ok || f.Addr != fn || f.Write || c.IP0 != fn || c.R[cpu.RCX] != 2 {
			t.Errorf("decommitted code, engine %v: %v at %#x rcx %d, want a read fault of %#x there", eng, p, c.IP0, c.R[cpu.RCX], uint64(fn))
		}
		cpu.ReleaseCode(c.Mem)
	}
}

// Another thread (or process) changes the commit state between two slices:
// the next access of this thread faults, whatever its caches, the native
// tables and anchors held; an unrelated page of the chunk changes nothing.
func TestPagedChangeBetweenRuns(t *testing.T) {
	x := pgExec(t)
	const (
		full  = pgBase + 0x100                              // in chunk 0, fully committed
		paged = pgBase + mem.ChunkSize + 3*mem.PageSize + 8 // in chunk 1: pages 3, 4 and 9 committed
	)
	on := make([]bool, pgPages)
	for p := range 16 {
		on[p] = true
	}
	on[16+3], on[16+4], on[16+9] = true, true, true
	// loop: mov rax, [rbx] ; mov [rbx+8], rax ; mov rdx, [rsi] ; mov [rsi+16], rdx ; mov rcx, [rsi+0x1000] ; inc rdi ; jmp loop
	code := []byte{0x48, 0x8B, 0x03, 0x48, 0x89, 0x43, 0x08, 0x48, 0x8B, 0x16, 0x48, 0x89, 0x56, 0x10,
		0x48, 0x8B, 0x8E, 0x00, 0x10, 0x00, 0x00, 0x48, 0xFF, 0xC7, 0xEB, 0xE6}
	for _, tc := range []struct {
		name     string
		a, n     uint64 // decommitted between the runs
		addr, ip uint64 // the expected fault (0: none)
		write    bool
	}{
		{"page of a full chunk", pgBase, mem.PageSize, full, cpu.TCode, false},
		{"other page of a full chunk", pgBase + 7*mem.PageSize, mem.PageSize, 0, 0, false},
		{"page of a paged chunk", paged &^ 0xfff, mem.PageSize, paged, cpu.TCode + 7, false},
		{"second page of an anchor's range", paged&^0xfff + mem.PageSize, mem.PageSize, paged + 0x1000, cpu.TCode + 14, false},
		{"other page of a paged chunk", pgBase + mem.ChunkSize + 9*mem.PageSize, mem.PageSize, 0, 0, false},
		{"all pages of a paged chunk", pgBase + mem.ChunkSize, mem.ChunkSize, paged, cpu.TCode + 7, false},
	} {
		for _, eng := range pgEngines {
			if pgSkip(x, eng) {
				continue
			}
			for _, n := range []uint64{7, 14, 21, 2100} { // whole iterations of the loop
				c, rg := pgMachine(t, eng, code, on, func(c *cpu.CPU) {
					c.R[cpu.RBX], c.R[cpu.RSI], c.R[cpu.RDI] = full, paged, 0
					c.Mem.W64(full, 0x1122)
					c.Mem.W64(paged, 0x3344)
					c.Mem.W64(paged+0x1000, 0x5566)
				})
				for c.ICount < n {
					c.Run(int(n - c.ICount))
				}
				if c.RIP != cpu.TCode {
					t.Fatalf("%s, engine %v: first run ended at %#x", tc.name, eng, c.RIP)
				}
				c.Mem.SetCommitted(rg, tc.a, tc.n, false) // the other thread's VirtualFree
				c.InvalidateCode()
				it := c.R[cpu.RDI]
				var p any
				func() {
					defer func() { p = recover() }()
					c.Run(40)
				}()
				f, _ := p.(*mem.Fault)
				switch {
				case tc.addr == 0:
					if p != nil || c.R[cpu.RDI] < it+4 || c.Mem.R64(paged+16) != 0x3344 || c.R[cpu.RCX] != 0x5566 {
						t.Errorf("%s, engine %v, %d: %v after %d iterations", tc.name, eng, n, p, c.R[cpu.RDI]-it)
					}
				case f == nil || f.Addr != tc.addr || f.Write != tc.write || c.IP0 != tc.ip:
					t.Errorf("%s, engine %v, %d: %v at %#x, want a fault of %#x at %#x", tc.name, eng, n, p, c.IP0, tc.addr, tc.ip)
				}
				cpu.ReleaseCode(c.Mem)
			}
		}
	}
}

// A loop over a paged chunk runs natively: its loads and stores are served
// by the paged table (not one Go exit per access), with the right results,
// and stop being served the moment a page goes away.
func TestPagedNative(t *testing.T) {
	x := pgExec(t)
	if x == nil {
		t.Skip("JIT unavailable on this host")
	}
	x.SetCountMem(true)
	const (
		paged = pgBase + mem.ChunkSize + 3*mem.PageSize + 8
		iters = 6000
	)
	on := make([]bool, pgPages)
	on[16+3], on[16+4] = true, true
	// loop: mov rax, [rsi] ; add rax, 1 ; mov [rsi], rax ; mov rdx, [rsi+8] ; mov [rsi+0x1000], rdx ;
	// movzx ecx, byte [rsi+3] ; dec rdi ; jnz loop ; stop
	code := cpu.Cat([]byte{0x48, 0x8B, 0x06, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x06, 0x48, 0x8B, 0x56, 0x08,
		0x48, 0x89, 0x96, 0x00, 0x10, 0x00, 0x00, 0x0F, 0xB6, 0x4E, 0x03, 0x48, 0xFF, 0xCF, 0x75, 0xE2}, cpu.Stop())
	c, rg := pgMachine(t, cpu.EngineJIT, code, on, func(c *cpu.CPU) {
		c.R[cpu.RSI], c.R[cpu.RDI] = paged, iters
		c.Mem.W64(paged+8, 0x77)
	})
	defer cpu.ReleaseCode(c.Mem)
	before := x.Stats()
	for c.ICount < 8*iters/2 {
		c.Run(8*iters/2 - int(c.ICount))
	}
	// another thread decommits the page of [rsi+0x1000]: the store faults
	c.Mem.SetCommitted(rg, paged&^0xfff+mem.PageSize, mem.PageSize, false)
	c.InvalidateCode()
	p := pgRun(c, func() int { return 1000 })
	if f, ok := p.(*mem.Fault); !ok || f.Addr != paged+0x1000 || !f.Write || c.IP0 != cpu.TCode+14 {
		t.Fatalf("after the decommit: %v at %#x", p, c.IP0)
	}
	c.Mem.SetCommitted(rg, paged&^0xfff+mem.PageSize, mem.PageSize, true)
	c.RIP = c.IP0
	if p := pgRun(c, func() int { return 1000 }); p != nil {
		t.Fatal(p)
	}
	if c.Mem.R64(paged) != iters || c.Mem.R64(paged+0x1000) != 0x77 || c.R[cpu.RCX] != 0 {
		t.Errorf("results: %#x %#x rcx %#x", c.Mem.R64(paged), c.Mem.R64(paged+0x1000), c.R[cpu.RCX])
	}
	st := x.Stats()
	loads, stores, slow := st.FastLoads-before.FastLoads, st.FastStores-before.FastStores, st.SlowPath-before.SlowPath
	if loads < 3*iters*9/10 || stores < 2*iters*9/10 || slow > 100 {
		t.Errorf("%d native loads, %d native stores, %d slow-path exits in %d iterations", loads, stores, slow, iters)
	}
}

// A store made of several pieces (FXSAVE, FNSAVE, FNSTENV) whose image ends
// in an uncommitted page stores nothing and faults at the first byte of that
// page; after a handler committed it, the instruction stores the whole image.
func TestPagedImageStores(t *testing.T) {
	x := pgExec(t)
	const page = pgBase + 5*mem.PageSize // committed; the next page is not
	on := make([]bool, pgPages)
	on[5] = true
	for _, tc := range []struct {
		name string
		op   []byte // the store at [rbx]
		size uint64
	}{
		{"fxsave", []byte{0x0F, 0xAE, 0x03}, 512},
		{"fnsave", []byte{0xDD, 0x33}, 108},
		{"fnstenv", []byte{0xD9, 0x33}, 28},
	} {
		for _, eng := range pgEngines {
			if pgSkip(x, eng) {
				continue
			}
			at := uint64(page + mem.PageSize - tc.size + 6) // the last 6 bytes are in the next page
			code := cpu.Cat([]byte{0x48, 0xBB}, binary.LittleEndian.AppendUint64(nil, at), tc.op, cpu.Stop())
			c, r := pgMachine(t, eng, code, on, func(c *cpu.CPU) {
				c.Mem.Fill(page, 0xCC, mem.PageSize)
			})
			p := pgRun(c, func() int { return 50 })
			f, ok := p.(*mem.Fault)
			if !ok || f.Addr != page+mem.PageSize || !f.Write {
				t.Errorf("%s, engine %v: %v, want a write fault of %#x", tc.name, eng, p, uint64(page+mem.PageSize))
			}
			if b := c.Mem.ReadBytes(at, int(tc.size-6)); bytes.Count(b, []byte{0xCC}) != len(b) {
				t.Errorf("%s, engine %v: the part before the uncommitted page was stored", tc.name, eng)
			}
			// the handler commits the page; the instruction runs again
			c.Mem.SetCommitted(r, page+mem.PageSize, mem.PageSize, true)
			c.RIP = c.IP0
			if p := pgRun(c, func() int { return 50 }); p != nil {
				t.Errorf("%s, engine %v: after the commit: %v", tc.name, eng, p)
			}
			if b := c.Mem.ReadBytes(at, 2); b[0] == 0xCC && b[1] == 0xCC {
				t.Errorf("%s, engine %v: nothing stored after the commit", tc.name, eng)
			}
			cpu.ReleaseCode(c.Mem)
		}
	}
}
