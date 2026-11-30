package cpu_test

// The width of narrow SSE memory operands (plan-jit.md H1, review finding
// 1.5): an instruction whose memory operand is narrower than the XMM
// register (m64, m32, m16, m8) touches exactly the operand's bytes. CVTDQ2PD
// xmm, m64 read 16 bytes in every engine, so an operand in the last 8 bytes
// before unmapped memory faulted.

import (
	"encoding/binary"
	"fmt"
	"testing"

	"winemu/internal/cpu"
	"winemu/internal/mem"
)

// narrowForm is an SSE instruction with the memory operand [rbx] of n bytes
// (ModRM 0x03: reg 0), followed by imm when it has an immediate.
type narrowForm struct {
	name string
	enc  string // prefixes and opcode, hex
	n    int
	imm  int // -1: none
}

var narrowForms = []narrowForm{
	{"cvtdq2pd xmm, m64", "f3 0f e6", 8, -1},
	{"cvtps2pd xmm, m64", "0f 5a", 8, -1},
	{"cvtss2sd xmm, m32", "f3 0f 5a", 4, -1},
	{"cvtsd2ss xmm, m64", "f2 0f 5a", 8, -1},
	{"cvtsi2sd xmm, m32", "f2 0f 2a", 4, -1},
	{"cvtsi2sd xmm, m64", "f2 48 0f 2a", 8, -1},
	{"cvtsi2ss xmm, m32", "f3 0f 2a", 4, -1},
	{"cvtsi2ss xmm, m64", "f3 48 0f 2a", 8, -1},
	{"cvttss2si r32, m32", "f3 0f 2c", 4, -1},
	{"cvttsd2si r32, m64", "f2 0f 2c", 8, -1},
	{"cvtss2si r32, m32", "f3 0f 2d", 4, -1},
	{"cvtsd2si r64, m64", "f2 48 0f 2d", 8, -1},
	{"movss xmm, m32", "f3 0f 10", 4, -1},
	{"movsd xmm, m64", "f2 0f 10", 8, -1},
	{"movss m32, xmm", "f3 0f 11", 4, -1},
	{"movsd m64, xmm", "f2 0f 11", 8, -1},
	{"movlps xmm, m64", "0f 12", 8, -1},
	{"movlpd xmm, m64", "66 0f 12", 8, -1},
	{"movddup xmm, m64", "f2 0f 12", 8, -1},
	{"movlps m64, xmm", "0f 13", 8, -1},
	{"movlpd m64, xmm", "66 0f 13", 8, -1},
	{"movhps xmm, m64", "0f 16", 8, -1},
	{"movhpd xmm, m64", "66 0f 16", 8, -1},
	{"movhps m64, xmm", "0f 17", 8, -1},
	{"movhpd m64, xmm", "66 0f 17", 8, -1},
	{"movd xmm, m32", "66 0f 6e", 4, -1},
	{"movq xmm, m64 (6e)", "66 48 0f 6e", 8, -1},
	{"movd m32, xmm", "66 0f 7e", 4, -1},
	{"movq m64, xmm (7e)", "66 48 0f 7e", 8, -1},
	{"movq xmm, m64", "f3 0f 7e", 8, -1},
	{"movq m64, xmm", "66 0f d6", 8, -1},
	{"addss xmm, m32", "f3 0f 58", 4, -1},
	{"addsd xmm, m64", "f2 0f 58", 8, -1},
	{"mulss xmm, m32", "f3 0f 59", 4, -1},
	{"subsd xmm, m64", "f2 0f 5c", 8, -1},
	{"minss xmm, m32", "f3 0f 5d", 4, -1},
	{"divsd xmm, m64", "f2 0f 5e", 8, -1},
	{"maxsd xmm, m64", "f2 0f 5f", 8, -1},
	{"sqrtss xmm, m32", "f3 0f 51", 4, -1},
	{"sqrtsd xmm, m64", "f2 0f 51", 8, -1},
	{"rsqrtss xmm, m32", "f3 0f 52", 4, -1},
	{"rcpss xmm, m32", "f3 0f 53", 4, -1},
	{"ucomiss xmm, m32", "0f 2e", 4, -1},
	{"ucomisd xmm, m64", "66 0f 2e", 8, -1},
	{"comiss xmm, m32", "0f 2f", 4, -1},
	{"comisd xmm, m64", "66 0f 2f", 8, -1},
	{"cmpss xmm, m32, 1", "f3 0f c2", 4, 1},
	{"cmpsd xmm, m64, 2", "f2 0f c2", 8, 2},
	{"pinsrw xmm, m16, 3", "66 0f c4", 2, 3},
	{"pmovsxbw xmm, m64", "66 0f 38 20", 8, -1},
	{"pmovsxbd xmm, m32", "66 0f 38 21", 4, -1},
	{"pmovsxbq xmm, m16", "66 0f 38 22", 2, -1},
	{"pmovsxwd xmm, m64", "66 0f 38 23", 8, -1},
	{"pmovsxwq xmm, m32", "66 0f 38 24", 4, -1},
	{"pmovsxdq xmm, m64", "66 0f 38 25", 8, -1},
	{"pmovzxbw xmm, m64", "66 0f 38 30", 8, -1},
	{"pmovzxbd xmm, m32", "66 0f 38 31", 4, -1},
	{"pmovzxbq xmm, m16", "66 0f 38 32", 2, -1},
	{"pmovzxwd xmm, m64", "66 0f 38 33", 8, -1},
	{"pmovzxwq xmm, m32", "66 0f 38 34", 4, -1},
	{"pmovzxdq xmm, m64", "66 0f 38 35", 8, -1},
	{"roundss xmm, m32, 1", "66 0f 3a 0a", 4, 1},
	{"roundsd xmm, m64, 2", "66 0f 3a 0b", 8, 2},
	{"pextrb m8, xmm, 5", "66 0f 3a 14", 1, 5},
	{"pextrw m16, xmm, 3", "66 0f 3a 15", 2, 3},
	{"pextrd m32, xmm, 2", "66 0f 3a 16", 4, 2},
	{"pextrq m64, xmm, 1", "66 48 0f 3a 16", 8, 1},
	{"extractps m32, xmm, 3", "66 0f 3a 17", 4, 3},
	{"pinsrb xmm, m8, 9", "66 0f 3a 20", 1, 9},
	{"insertps xmm, m32, 0x10", "66 0f 3a 21", 4, 0x10},
	{"pinsrd xmm, m32, 1", "66 0f 3a 22", 4, 1},
	{"pinsrq xmm, m64, 1", "66 48 0f 3a 22", 8, 1},
}

// narrowCode runs the instruction three times in a loop (the second and
// third time with warm lookup tables: the JIT's inline path), then stops:
// mov ecx, 3 ; L: <instr> ; dec ecx ; jnz L ; stop.
func narrowCode(f narrowForm) []byte {
	ins := append(hexBytes(f.enc), 0x03)
	if f.imm >= 0 {
		ins = append(ins, byte(f.imm))
	}
	back := -(len(ins) + 4)
	return cpu.Cat([]byte{0xb9, 3, 0, 0, 0}, ins, []byte{0xff, 0xc9, 0x75, byte(back)}, cpu.Stop())
}

// narrowSetup puts the operand at rbx = at, finite floats and distinct bytes
// in the last 16 bytes of the data chunk and in xmm0.
func narrowSetup(at uint64) func(c *cpu.CPU) {
	return func(c *cpu.CPU) {
		c.R[cpu.RBX] = at
		end := uint64(cpu.TData + mem.ChunkSize)
		c.Mem.W64(end-16, 0x4008000000000000)                        // 3.0
		c.Mem.W32(end-8, 0x40490fdb)                                 // 3.14159274
		c.Mem.W32(end-4, 0xc1200000)                                 // -10.0
		binary.LittleEndian.PutUint64(c.X[0][:], 0x3ff8000000000000) // 1.5
		binary.LittleEndian.PutUint32(c.X[0][8:], 0x40200000)        // 2.5
		binary.LittleEndian.PutUint32(c.X[0][12:], 0x8badf00d)
		c.R[cpu.RAX] = 0x1122334455667788
	}
}

// Every form, in every engine: the operand in the last n bytes of a mapped
// chunk that is followed by unmapped memory is accessed without a fault and
// with the reference's result; one byte further the access faults at the
// first unmapped byte, in every engine alike (so no engine accesses fewer
// bytes than the operand has either).
func TestSSENarrowOperandAtMappingEnd(t *testing.T) {
	x := newExec(t, 16<<20)
	withExecutor(t, x)
	end := uint64(cpu.TData + mem.ChunkSize)
	engines := []cpu.Engine{cpu.EngineBlock, cpu.EngineCheck, cpu.EngineJIT, cpu.EngineCheckJIT}
	for _, f := range narrowForms {
		t.Run(f.name, func(t *testing.T) {
			code := narrowCode(f)
			fits, over := narrowSetup(end-uint64(f.n)), narrowSetup(end-uint64(f.n)+1)
			if p, addr, stopped := cpu.EngineEnd(t, cpu.EngineInterp, code, fits, 1000); p != "" || !stopped {
				t.Fatalf("reference, operand in the last %d bytes: %s at %#x (stopped %v)", f.n, p, addr, stopped)
			}
			if p, addr, _ := cpu.EngineEnd(t, cpu.EngineInterp, code, over, 1000); p != "fault" || addr != end {
				t.Fatalf("reference, operand one byte over the end: %q at %#x, want a fault at %#x", p, addr, end)
			}
			for _, eng := range engines {
				if p, addr, stopped := cpu.EngineEnd(t, eng, code, fits, 1000); p != "" || !stopped {
					t.Errorf("%v, operand in the last %d bytes: %s at %#x (stopped %v)", eng, f.n, p, addr, stopped)
				}
				if d := cpu.EngineDiffOne(t, eng, code, fits, 1000); d != "" {
					t.Errorf("%v, operand in the last %d bytes: differs from the reference:%s", eng, f.n, d)
				}
				if d := cpu.EngineDiffOne(t, eng, code, over, 1000); d != "" {
					t.Errorf("%v, operand one byte over the end: differs from the reference:%s", eng, d)
				}
			}
		})
	}
}

// CVTDQ2PD xmm, m64 is translated: with a warm load table the JIT performs
// the access at the end of the mapping natively (an 8-byte lookup and load),
// and the value is the conversion of exactly those two doublewords.
func TestJITCvtdq2pdM64Native(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	withExecutor(t, x)
	end := uint64(cpu.TData + mem.ChunkSize)
	code := narrowCode(narrowForms[0])
	c := cpu.TMachine(t, cpu.EngineJIT, code, narrowSetup(end-8))
	defer cpu.ReleaseCode(c.Mem)
	c.Mem.W32(end-8, 7)
	c.Mem.W32(end-4, 0xfffffffd) // -3
	c.Run(1000)
	if !c.Stop {
		t.Fatal("did not reach the stop")
	}
	if st := x.Stats(); st.FastLoads == 0 || st.Native == 0 {
		t.Fatalf("no native load: %+v", st)
	}
	want := fmt.Sprintf("%016x %016x", uint64(0x401c000000000000), uint64(0xc008000000000000)) // 7.0, -3.0
	if got := fmt.Sprintf("%016x %016x", binary.LittleEndian.Uint64(c.X[0][:]), binary.LittleEndian.Uint64(c.X[0][8:])); got != want {
		t.Fatalf("xmm0 = %s, want %s", got, want)
	}
}
