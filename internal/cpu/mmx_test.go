package cpu_test

// MMX: every form of the advertised feature set (MMX, and the SSE, SSE2 and
// SSSE3 instructions on MMX registers). The results are compared with an
// x86-64 CPU's: testdata/mmx.txt has a checksum per form of what the native
// runner (tools/cpudiff/native/mmxrunner.c) returned for the deterministic
// inputs of mmxInputs; with WINEMU_MMX_RUNNER the runner is asked again, and
// WINEMU_MMX_UPDATE=1 rewrites the file.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	osexec "os/exec"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

const (
	mmxMem = cpu.TData + 0x100
	mmxImg = cpu.TData + 0x1000
)

// mmxForms are the encodings tested: ModRM c1 (mm0, mm1), 03 (mm0, [rbx])
// and, with the REX bits an MMX register operand ignores, 45 .. eb (mm5,
// mm3).
var mmxForms = func() (fs []string) {
	for _, op := range []string{
		"60", "61", "62", "63", "64", "65", "66", "67", "68", "69", "6a", "6b", "6f",
		"74", "75", "76", "d1", "d2", "d3", "d4", "d5", "d8", "d9", "da", "db", "dc", "dd", "de", "df",
		"e0", "e1", "e2", "e3", "e4", "e5", "e8", "e9", "ea", "eb", "ec", "ed", "ee", "ef",
		"f1", "f2", "f3", "f4", "f5", "f6", "f8", "f9", "fa", "fb", "fc", "fd", "fe",
		"38 00", "38 01", "38 02", "38 03", "38 04", "38 05", "38 06", "38 07",
		"38 08", "38 09", "38 0a", "38 0b", "38 1c", "38 1d", "38 1e",
	} {
		fs = append(fs, "0f "+op+" c1", "0f "+op+" 43 03", "45 0f "+op+" eb", "0f "+op+" c0")
	}
	for _, imm := range []string{"00", "01", "07", "08", "09", "0f", "10", "1b", "1f", "20", "3f", "40", "93", "e4", "ff"} {
		for _, f := range []string{"0f 70 c1", "0f 70 03", "0f 3a 0f c1", "45 0f 3a 0f eb", "0f 3a 0f 43 01",
			"0f 71 d1", "0f 71 e1", "0f 71 f1", "0f 72 d1", "0f 72 e1", "0f 72 f1", "0f 73 d1", "41 0f 73 f1",
			"0f c4 c1", "48 0f c4 e9", "0f c4 43 05", "0f c5 c1", "48 0f c5 cb"} {
			fs = append(fs, f+" "+imm)
		}
	}
	return append(fs,
		"0f 6e c1", "48 0f 6e c1", "0f 6e 03", "48 0f 6e 43 01", "45 0f 6e e9", // MOVD/MOVQ mm, r/m
		"0f 7e c1", "48 0f 7e c1", "0f 7e 03", "48 0f 7e 43 01", // MOVD/MOVQ r/m, mm
		"0f 7f c1", "0f 7f 43 01", "45 0f 7f eb", "0f e7 03", // MOVQ mm/m64, mm; MOVNTQ
		"0f d7 c1", "48 0f d7 cb", "0f f7 c1", "0f f7 eb", // PMOVMSKB, MASKMOVQ
		"f3 0f d6 c1", "f2 0f d6 c1", // MOVQ2DQ, MOVDQ2Q
		"0f 2a c1", "0f 2a 43 02", "66 0f 2a c1", "66 0f 2a 43 02", // CVTPI2PS, CVTPI2PD
		"0f 2c c1", "0f 2c 43 08", "0f 2d c1", "0f 2d 43 08", // CVTTPS2PI, CVTPS2PI
		"66 0f 2c c1", "66 0f 2c 43 10", "66 0f 2d c1", "66 0f 2d 43 10", // CVTTPD2PI, CVTPD2PI
		"0f 77") // EMMS
}()

// mmxRec is one test: the state before or after a form.
type mmxRec struct {
	RAX, RCX uint64
	FX       [512]byte
	Mem      [64]byte
}

var mmxSpecial = []uint64{
	0, ^uint64(0), 1, 1 << 63, 0x8000800080008000, 0x7fff7fff7fff7fff, 0x8080808080808080, 0x7f7f7f7f7f7f7f7f,
	0x80000000_80000000, 0x7fffffff_7fffffff, 0x0001000100010001, 0x00ff00ff00ff00ff, 0x0706050403020100,
	0xfffe8001_7fff0000, 15, 16, 17, 31, 32, 63, 64, 1 << 32, 8, 0x8000000000000001,
	// floating point: 0.5 -1.5, NaNs, infinities, 2^31, denormals; doubles
	0x3f000000_bfc00000, 0x7fc00001_ff800001, 0x7f800000_ff800000, 0x4f000000_cf000000, 0x00000001_807fffff,
	0x3fe0000000000000, 0xbff8000000000000, 0x7ff0000000000001, 0x41e0000000000000, 0xc1e0000000000000,
	0x41dfffffffc00000, 0x41dfffffffe00000, 0xc1e0000000100000, 0x4eff_ffff_cf00_0001,
}

// mmxInputs are the deterministic inputs of form i.
func mmxInputs(i int, enc string) []mmxRec {
	s := uint64(i)*0x1234567 + 1
	next := func() uint64 { // splitmix64
		s += 0x9e3779b97f4a7c15
		z := s
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		return z ^ z>>31
	}
	val := func() uint64 {
		switch next() % 4 {
		case 0, 1:
			return mmxSpecial[next()%uint64(len(mmxSpecial))]
		case 2:
			return next() % 70
		}
		return next()
	}
	n := 150
	if len(strings.Fields(enc)) > 3 && !strings.Contains(enc, "0f 2") {
		n = 60
	}
	rs := make([]mmxRec, n)
	for k := range rs {
		r := &rs[k]
		r.RAX, r.RCX = next(), next()
		le := binary.LittleEndian
		top := uint16(next() % 8)
		le.PutUint16(r.FX[0:], 0x27f)
		le.PutUint16(r.FX[2:], top<<11)
		r.FX[4] = byte(next())
		le.PutUint32(r.FX[0x18:], 0x1f80|uint32(next()%4)<<13)
		if next()%4 == 0 {
			le.PutUint32(r.FX[0x18:], 0x1f80|1<<6|1<<15|uint32(next()%64))
		}
		for j := range 8 { // the values an MMX register leaves in the x87 registers
			le.PutUint64(r.FX[0x20+16*j:], val())
			le.PutUint16(r.FX[0x28+16*j:], 0xffff)
		}
		for j := range 4 {
			le.PutUint64(r.FX[0xa0+8*j:], val())
		}
		for j := range 8 {
			le.PutUint64(r.Mem[8*j:], val())
		}
	}
	return rs
}

// mmxVisible is what a form did: MMX registers, MXCSR, xmm0 and xmm1, RAX,
// RCX, memory.
func mmxVisible(r *mmxRec) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint64(b, r.RAX)
	b = binary.LittleEndian.AppendUint64(b, r.RCX)
	b = append(b, r.FX[0x18:0x1c]...)
	for j := range 8 {
		b = append(b, r.FX[0x20+16*j:0x28+16*j]...)
	}
	b = append(b, r.FX[0xa0:0xc0]...)
	return append(b, r.Mem[:]...)
}

// mmxCode loads the image ([r8]: FXRSTOR, and MOVQ, since Rosetta does not
// alias the MMX and the x87 registers), runs enc and stores it.
func mmxCode(enc string) []byte {
	load, store := hexBytes("41 0f ae 08"), hexBytes("41 0f ae 00")
	for i := range 8 {
		ea := []byte{0x80 | byte(i)<<3, 0x20 + byte(16*i), 0, 0, 0}
		load = cpu.Cat(load, hexBytes("41 0f 6f"), ea)
		store = cpu.Cat(store, hexBytes("41 0f 7f"), ea)
	}
	return cpu.Cat(load, hexBytes(enc), store)
}

func mmxEmulate(t *testing.T, eng cpu.Engine, enc string, in *mmxRec) (out mmxRec, err any) {
	c := cpu.TMachine(t, eng, cpu.Cat(mmxCode(enc), cpu.Stop()), func(c *cpu.CPU) {
		c.R[cpu.RAX], c.R[cpu.RCX] = in.RAX, in.RCX
		c.R[cpu.RBX], c.R[cpu.RDI], c.R[cpu.R8] = mmxMem, mmxMem+8, mmxImg
		c.Mem.Write(mmxImg, in.FX[:])
		c.Mem.Write(mmxMem, in.Mem[:])
	})
	defer cpu.ReleaseCode(c.Mem)
	defer func() { err = recover() }()
	c.Run(1000)
	out.RAX, out.RCX = c.R[cpu.RAX], c.R[cpu.RCX]
	c.Mem.Read(mmxImg, out.FX[:])
	c.Mem.Read(mmxMem, out.Mem[:])
	if !c.Stop {
		return out, "did not stop"
	}
	return out, nil
}

// mmxNative runs the cases on the native runner.
func mmxNative(t *testing.T, runner string, ins map[string][]mmxRec) map[string][]mmxRec {
	var in bytes.Buffer
	for _, enc := range mmxForms {
		for k := range ins[enc] {
			code := mmxCode(enc)
			binary.Write(&in, binary.LittleEndian, uint32(len(code)))
			in.Write(code)
			binary.Write(&in, binary.LittleEndian, &ins[enc][k])
		}
	}
	cmd := osexec.Command(runner)
	cmd.Stdin, cmd.Stderr = &in, os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", runner, err)
	}
	rd, outs := bytes.NewReader(b), map[string][]mmxRec{}
	for _, enc := range mmxForms {
		outs[enc] = make([]mmxRec, len(ins[enc]))
		if err := binary.Read(rd, binary.LittleEndian, outs[enc]); err != nil {
			t.Fatalf("%s: %v", runner, err)
		}
	}
	return outs
}

func TestMMXNative(t *testing.T) {
	ins := map[string][]mmxRec{}
	for i, enc := range mmxForms {
		ins[enc] = mmxInputs(i, enc)
	}
	sum := func(rs []mmxRec) string {
		h := crc32.NewIEEE()
		for k := range rs {
			h.Write(mmxVisible(&rs[k]))
		}
		return fmt.Sprintf("%08x", h.Sum32())
	}
	const golden = "testdata/mmx.txt"
	var native map[string][]mmxRec
	if runner := os.Getenv("WINEMU_MMX_RUNNER"); runner != "" {
		native = mmxNative(t, runner, ins)
		if os.Getenv("WINEMU_MMX_UPDATE") != "" {
			var b strings.Builder
			for _, enc := range mmxForms {
				fmt.Fprintf(&b, "%s: %s\n", enc, sum(native[enc]))
			}
			if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := map[string]string{}
	f, err := os.Open(golden)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		enc, s, _ := strings.Cut(sc.Text(), ": ")
		want[enc] = s
	}
	for _, enc := range mmxForms {
		outs := make([]mmxRec, len(ins[enc]))
		for k := range outs {
			var err any
			if outs[k], err = mmxEmulate(t, cpu.EngineInterp, enc, &ins[enc][k]); err != nil {
				t.Errorf("%s: %v", enc, err)
				break
			}
			if native != nil {
				if g, w := mmxVisible(&outs[k]), mmxVisible(&native[enc][k]); !bytes.Equal(g, w) {
					t.Errorf("%s: case %d:\nin   %x\ngot  %x\nwant %x", enc, k, mmxVisible(&ins[enc][k]), g, w)
					break
				}
			}
		}
		if got := sum(outs); native == nil && got != want[enc] {
			t.Errorf("%s: checksum %s, want %s", enc, got, want[enc])
		}
	}
}

// Every engine gives the reference's result.
func TestMMXEngines(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	for i, enc := range mmxForms {
		in := &mmxInputs(i, enc)[i%40]
		want, err := mmxEmulate(t, cpu.EngineInterp, enc, in)
		if err != nil {
			t.Errorf("%s: %v", enc, err)
			continue
		}
		for _, eng := range allEngines[1:] {
			got, err := mmxEmulate(t, eng, enc, in)
			if err != nil || got != want {
				t.Errorf("%s, %v: differs from the reference (%v)", enc, eng, err)
			}
		}
	}
}

// fpuBits makes x87 states comparable (the registers may be NaNs).
func fpuBits(f cpu.FPU) any {
	var b [8]uint64
	for i, v := range f.Regs {
		b[i] = math.Float64bits(v)
	}
	f.Regs = [8]float64{}
	return [2]any{f, b}
}

// Every instruction on MMX registers sets TOP to 0 and all tags to valid (EMMS:
// to empty), and ones in the sign and exponent of the register it writes.
func TestMMXState(t *testing.T) {
	for _, enc := range mmxForms {
		c := cpu.TMachine(t, cpu.EngineInterp, cpu.Cat(hexBytes(enc+" 41 0f ae 00"), cpu.Stop()), func(c *cpu.CPU) {
			c.R[cpu.RBX], c.R[cpu.RDI], c.R[cpu.R8] = mmxMem, mmxMem+8, mmxImg
			c.FPU.Top = 3
			c.FPU.Valid[6] = true
			for i := range c.FPU.Regs {
				c.FPU.Regs[i] = 1
			}
		})
		c.Run(100)
		sw, tag := c.Mem.R16(mmxImg+2), c.Mem.R8(mmxImg+4)
		top, wantTag := sw>>11&7, uint8(0xff)
		var wantTop uint16
		switch enc {
		case "0f 77":
			wantTag = 0
		case "66 0f 2a 43 02": // CVTPI2PD xmm, m64 accesses no MMX register
			wantTop, wantTag = 3, 1<<6
		}
		if top != wantTop || tag != wantTag {
			t.Errorf("%s: TOP %d, tags %08b, want %d, %08b", enc, top, tag, wantTop, wantTag)
		}
		written := 0
		for j := range 8 {
			switch c.Mem.R16(mmxImg + 0x28 + uint64(16*j)) {
			case 0xffff:
				written++
			case 0x3fff:
				if v := c.Mem.R64(mmxImg + 0x20 + uint64(16*j)); v != 1<<63 {
					t.Errorf("%s: st%d is %#x, want it unchanged", enc, j, v)
				}
			default:
				t.Errorf("%s: st%d has a wrong exponent", enc, j)
			}
		}
		f := strings.TrimPrefix(enc, "48 ")
		f = strings.TrimPrefix(f, "41 ")
		noDest := f == "0f 77" || strings.Contains(enc, "0f 2a") || strings.HasPrefix(f, "0f 7e") || strings.HasPrefix(f, "0f c5") ||
			strings.HasPrefix(f, "0f d7") || strings.HasPrefix(f, "0f e7") || strings.HasPrefix(f, "0f f7") || f == "0f 7f 43 01" || f == "f3 0f d6 c1"
		if want := map[bool]int{false: 1}[noDest]; written != want {
			t.Errorf("%s: wrote %d registers, want %d", enc, written, want)
		}
	}
}

// MMX values go through FXSAVE/FXRSTOR, XSAVE/XRSTOR, FNSAVE/FRSTOR and FSTP
// and FLD of 80 bits as they are; x87 code after EMMS works.
func TestMMXWithX87(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	for _, tc := range []struct{ name, enc string }{
		{"fxsave", "41 0f ae 00 0f ef c0 d9 e8 41 0f ae 08"},
		{"xsave", "41 0f ae 20 0f ef c0 d9 e8 41 0f ae 28"},
		{"fnsave", "41 dd 30 d9 e8 d9 e8 0f 77 41 dd 20"},
		{"fnstenv", "41 d9 30 0f 77 41 d9 20"},
		{"fstp m80", "41 db 38 db e3 41 db 28 0f 6f c7"}, // fninit ; fld (register 7) ; movq mm0, mm7
	} {
		for _, eng := range allEngines {
			var want [8]uint64
			c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(tc.enc), cpu.Stop()), func(c *cpu.CPU) {
				c.R[cpu.R8] = mmxImg
				for i := range 8 {
					want[i] = 0x0123456789abcdef*uint64(i+1) | 1
					c.SetMM(i, want[i])
				}
			})
			c.Run(100)
			cpu.ReleaseCode(c.Mem)
			for i := range 8 {
				if got := c.MM(i); got != want[i] && (tc.name != "fstp m80" || i == 0) {
					t.Errorf("%s, %v: mm%d = %#x, want %#x", tc.name, eng, i, got, want[i])
				}
			}
			if c.FPU.Top != 0 || !c.FPU.Valid[0] || !c.FPU.Valid[7] {
				t.Errorf("%s, %v: TOP %d, tags %v", tc.name, eng, c.FPU.Top, c.FPU.Valid)
			}
		}
	}
	// paddw mm0, mm1 ; emms ; fld1 ; fldpi ; faddp ; fstp qword [r8] ; fnstenv [r8+0x40]
	for _, eng := range allEngines {
		c := cpu.TMachine(t, eng, cpu.Cat(hexBytes("0f fd c1 0f 77 d9 e8 d9 eb de c1 41 dd 18 41 d9 70 40"), cpu.Stop()), func(c *cpu.CPU) {
			c.R[cpu.R8] = mmxImg
			c.SetMM(1, 0x7ff0000000000001)
		})
		c.Run(100)
		cpu.ReleaseCode(c.Mem)
		if got := math.Float64frombits(c.Mem.R64(mmxImg)); got != math.Pi+1 {
			t.Errorf("%v: 1 + pi = %v", eng, got)
		}
		if tw := c.Mem.R16(mmxImg + 0x48); tw != 0xffff {
			t.Errorf("%v: tag word %#x, want all empty", eng, tw)
		}
	}
}

// The encodings that are no MMX instruction, and LOCK before one that is, are
// #UD; nothing changes (TOP and the tags included).
func TestMMXInvalid(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	bad := []string{
		"0f 6c c1", "0f 6d c1", "0f d6 c1", "0f e6 c1", "0f d0 c1", "0f f0 c1", "0f f0 03", "0f ff c1",
		"f3 0f d6 03", "f2 0f d6 03", "66 f3 0f d6 03", // MOVQ2DQ, MOVDQ2Q: registers only
		"0f e7 c1", "0f d7 03", "0f c5 03 00", "0f f7 03", // memory only, registers only
		"0f 71 13 01", "0f 72 13 01", "0f 73 13 01", // shifts by immediate: registers only
		"0f 71 c1 01", "0f 71 c9 01", "0f 71 d9 01", "0f 71 e9 01", "0f 71 f9 01", "0f 72 d9 01", "0f 72 f9 01",
		"0f 73 c1 01", "0f 73 e1 01", "0f 73 d9 01", "0f 73 f9 01", // no PSRAQ; PSRLDQ and PSLLDQ are 66 only
		"0f 38 10 c1", "0f 38 1f c1", "0f 38 17 c1", "0f 38 20 c1", "0f 38 40 c1", "0f 3a 0e c1 00", "0f 3a 08 c1 00",
		"0f 0e", "0f 0f c1 9e", // FEMMS, 3DNow!
	}
	for _, enc := range []string{"fc c1", "fc 03", "6f 03", "7f 03", "6e c1", "7e 03", "70 c1 00", "71 d1 01", "77", "c4 c1 00",
		"c5 c1 00", "d7 c1", "e7 03", "f7 c1", "2a c1", "2c c1", "2d c1", "38 00 c1", "38 1c c1", "3a 0f c1 00", "d4 c1", "f4 c1"} {
		bad = append(bad, "f0 0f "+enc)
		if f := enc[:2]; f != "2a" && f != "2c" && f != "2d" && enc != "7e 03" && f != "70" && f != "6f" && f != "7f" {
			bad = append(bad, "f3 0f "+enc, "f2 0f "+enc)
		}
	}
	bad = append(bad, "f2 0f 7e 03", "f2 0f 6f c1", "f2 0f 7f 03", "66 0f 77", "f0 66 0f fc c1", "f0 0f 58 c1", "f0 66 0f 38 00 c1")
	for _, enc := range bad {
		for _, eng := range allEngines {
			code := cpu.Cat(hexBytes(enc), cpu.Stop())
			c := cpu.TMachine(t, eng, code, func(c *cpu.CPU) {
				pfxSetup(c)
				c.R[cpu.RDI] = mmxMem
				c.FPU.Top = 3
				c.FPU.Valid[2] = true
			})
			r, f, x, m := c.R, c.FPU, c.X, c.Mem.ReadBytes(mmxMem, 64)
			err := func() (r any) {
				defer func() { r = recover() }()
				c.Run(100)
				return nil
			}()
			cpu.ReleaseCode(c.Mem)
			e, ok := err.(*cpu.Exception)
			if !ok || e.Code != cpu.ExcIllegalInstr || e.Addr != cpu.TCode || c.RIP != cpu.TCode {
				t.Errorf("%s, %v: ended with %v at %#x, want #UD", enc, eng, err, c.RIP)
			}
			if c.R != r || fpuBits(c.FPU) != fpuBits(f) || c.X != x || !bytes.Equal(c.Mem.ReadBytes(mmxMem, 64), m) {
				t.Errorf("%s, %v: state changed", enc, eng)
			}
		}
	}
}

// Memory operands have their exact width: the last bytes before an unmapped
// page do, one byte further faults and leaves everything (TOP, tags) as it
// was.
func TestMMXMemoryWidth(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	for _, tc := range []struct {
		enc string
		n   uint64
	}{
		{"0f fc 03", 8}, {"0f 60 03", 4}, {"0f 61 03", 4}, {"0f 62 03", 4}, {"0f 68 03", 8}, {"0f 6e 03", 4}, {"48 0f 6e 03", 8},
		{"0f 7e 03", 4}, {"48 0f 7e 03", 8}, {"0f 6f 03", 8}, {"0f 7f 03", 8}, {"0f e7 03", 8}, {"0f 70 03 00", 8}, {"0f c4 03 00", 2},
		{"0f 38 00 03", 8}, {"0f 3a 0f 03 01", 8}, {"0f 2a 03", 8}, {"66 0f 2a 03", 8}, {"0f 2c 03", 8}, {"0f 2d 03", 8},
		{"66 0f 2c 03", 16}, {"66 0f 2d 03", 16}, {"0f f3 03", 8}, {"0f f7 c9", 8}, {"67 0f f7 c9", 8},
	} {
		for _, eng := range allEngines {
			for _, over := range []uint64{0, 1} {
				var f cpu.FPU
				c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(tc.enc), cpu.Stop()), func(c *cpu.CPU) {
					c.R[cpu.RBX] = cpu.TData + 0x10000 - tc.n + over
					c.R[cpu.RDI] = c.R[cpu.RBX]
					c.FPU.Top = 3
					c.SetMM(1, 0x8080808080808080)
					c.FPU.Top = 3
					f = c.FPU
				})
				err := func() (r any) {
					defer func() { r = recover() }()
					c.Run(100)
					return nil
				}()
				cpu.ReleaseCode(c.Mem)
				if over == 0 && err != nil || over == 1 && err == nil {
					t.Errorf("%s, %v: %d bytes at the end + %d: %v", tc.enc, eng, tc.n, over, err)
				}
				if over == 1 && (fpuBits(c.FPU) != fpuBits(f)) {
					t.Errorf("%s, %v: a fault changed the x87 state", tc.enc, eng)
				}
			}
		}
	}
}

// Unmasked exceptions of the conversions fault and change only MXCSR.
func TestMMXUnmasked(t *testing.T) {
	for _, tc := range []struct {
		enc  string
		xmm  uint64
		mm   uint64
		exc  uint32
		mask uint32
	}{
		{"0f 2d c1", 0x3f000000_3f000000, 0, cpu.ExcFltInexact, 1 << 12},
		{"0f 2c c1", 0x7fc00000_00000000, 0, cpu.ExcFltInvalid, 1 << 7},
		{"66 0f 2d c1", 0x3fe0000000000000, 0, cpu.ExcFltInexact, 1 << 12},
		{"66 0f 2c c1", 0x7ff0000000000000, 0, cpu.ExcFltInvalid, 1 << 7},
		{"0f 2a c1", 0, 0x7fffffff, cpu.ExcFltInexact, 1 << 12},
	} {
		for _, eng := range allEngines {
			var f cpu.FPU
			c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(tc.enc), cpu.Stop()), func(c *cpu.CPU) {
				c.MXCSR = 0x1f80 &^ tc.mask
				c.SetMM(1, tc.mm)
				c.FPU.Top = 5
				f = c.FPU
				c.X[1].SetQ(0, tc.xmm)
			})
			err := func() (r any) {
				defer func() { r = recover() }()
				c.Run(100)
				return nil
			}()
			cpu.ReleaseCode(c.Mem)
			e, ok := err.(*cpu.Exception)
			if !ok || e.Code != tc.exc || fpuBits(c.FPU) != fpuBits(f) || c.X[0] != (cpu.Vec{}) || c.MXCSR&0x3f == 0 {
				t.Errorf("%s, %v: %v, mxcsr %#x, x87 changed %v", tc.enc, eng, err, c.MXCSR, fpuBits(c.FPU) != fpuBits(f))
			}
		}
	}
}

// RIP-relative operands (the immediate counts) and the segment and
// address-size prefixes.
func TestMMXAddressing(t *testing.T) {
	withExecutor(t, newExec(t, 16<<20))
	const v = 0x0123456789abcdef
	for _, tc := range []struct {
		enc  string
		want uint64
	}{
		{"64 0f 6f 43 20", v}, {"67 0f 6f 43 20", v},
		// pshufw mm0, [rip], e4: the eight bytes after the instruction
		{"0f 70 05 00 00 00 00 e4 0f 77 b8 01 02 03 04 90", 0x9004030201b8770f},
	} {
		for _, eng := range allEngines {
			c := cpu.TMachine(t, eng, cpu.Cat(hexBytes(tc.enc), cpu.Stop()), func(c *cpu.CPU) {
				c.R[cpu.RBX] = cpu.TData
				if tc.enc[:2] == "64" {
					c.FSBase = 0x100
				}
				c.Mem.W64(cpu.TData+0x20+c.FSBase, v)
			})
			c.Run(100)
			cpu.ReleaseCode(c.Mem)
			if got := c.MM(0); got != tc.want {
				t.Errorf("%s, %v: mm0 = %#x, want %#x", tc.enc, eng, got, tc.want)
			}
		}
	}
}

// Every feature CPUID advertises is there: an instruction of each runs.
func TestCPUIDFeaturesRun(t *testing.T) {
	cpuid := func(leaf uint32) (b, c, d uint32) {
		m := cpu.TMachine(t, cpu.EngineInterp, cpu.Cat(hexBytes("0f a2"), cpu.Stop()), func(c *cpu.CPU) {
			c.R[cpu.RAX], c.R[cpu.RCX] = uint64(leaf), 0
		})
		m.Run(10)
		return uint32(m.R[cpu.RBX]), uint32(m.R[cpu.RCX]), uint32(m.R[cpu.RDX])
	}
	_, c1, d1 := cpuid(1)
	b7, _, _ := cpuid(7)
	_, cx, dx := cpuid(0x80000001)
	names := map[string]uint32{"1c": c1, "1d": d1, "7b": b7, "xc": cx, "xd": dx}
	for _, f := range []struct {
		reg  string
		bit  int
		name string
		code string
	}{
		{"1d", 0, "FPU", "d9 e8"}, {"1d", 4, "TSC", "0f 31"}, {"1d", 8, "CX8", "0f c7 0b"}, {"1d", 15, "CMOV", "0f 44 c1"},
		{"1d", 23, "MMX", "0f fc c1"}, {"1d", 24, "FXSR", "0f ae 03"}, {"1d", 25, "SSE", "0f 70 c1 1b"}, {"1d", 26, "SSE2", "66 0f fb c1"},
		{"1c", 0, "SSE3", "f2 0f d0 c1 df 0b db 0b dd 0b f2 0f f0 03 f3 0f 16 c1"}, {"1c", 9, "SSSE3", "0f 38 1c c1 66 0f 38 1c c1"},
		{"1c", 13, "CX16", "48 0f c7 0b"}, {"1c", 19, "SSE4.1", "66 0f 38 41 c1 66 0f 3a 42 c1 00"},
		{"1c", 20, "SSE4.2", "66 0f 3a 63 c1 0c f2 0f 38 f1 c1 66 0f 38 37 c1"}, {"1c", 23, "POPCNT", "f3 0f b8 c1"},
		{"7b", 9, "ERMS", "f3 a4"}, {"xc", 0, "LAHF", "9f 9e"}, {"xc", 5, "LZCNT", "f3 0f bd c1"}, {"xc", 8, "PREFETCHW", "0f 0d 0b"},
	} {
		if names[f.reg]>>f.bit&1 == 0 {
			t.Errorf("%s is not advertised", f.name)
		}
		names[f.reg] &^= 1 << f.bit
		m := cpu.TMachine(t, cpu.EngineInterp, cpu.Cat(hexBytes(f.code), cpu.Stop()), func(c *cpu.CPU) {
			c.R[cpu.RBX], c.R[cpu.RSI], c.R[cpu.RDI], c.R[cpu.RCX] = mmxMem, mmxMem, mmxMem, 4
		})
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: %v", f.name, r)
				}
			}()
			m.Run(100)
		}()
	}
	// SYSCALL (never executed: see README), NX and long mode
	names["xd"] &^= 1<<11 | 1<<20 | 1<<29
	for reg, v := range names {
		if v != 0 {
			t.Errorf("CPUID %s advertises %#x, which nothing here tests", reg, v)
		}
	}
}
