package cpu_test

// The SSE floating-point instructions against native x86 results: every form
// (scalar, packed, horizontal, DPPS/DPPD, ROUND, CMP, COMIS, conversions) in
// all rounding modes with and without DAZ and FTZ. The hashes below cover
// the result register, rax, the arithmetic flags and MXCSR of every case and
// were recorded from tools/cpudiff/native/fprunner.c under Rosetta 2 (Apple
// M3: its floating point runs on the ARM hardware's x86 mode, FEAT_AFP). Two
// of its answers are not taken: CMPxx UNORD and ORD raise DE there for a QNaN
// with a denormal, no other compare does, and the SDM gives a QNaN operand
// precedence over DE (the hashes leave DE of these two predicates out). It
// cannot unmask exceptions.
//
// WINEMU_FPRUNNER=path of the runner compares case by case instead and
// prints the hashes.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"math/rand"
	"os"
	osexec "os/exec"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

type natOp struct {
	name string
	code string
	bits int  // element format of the operands
	ints bool // integer elements in xmm1
}

// natOps lists the instructions, on xmm0 and xmm1 (or rax); a name's part
// before the slash is its entry of natHashes.
func natOps() []natOp {
	var ops []natOp
	for _, a := range [][2]string{{"add", "58"}, {"mul", "59"}, {"sub", "5c"}, {"min", "5d"}, {"div", "5e"}, {"max", "5f"}, {"sqrt", "51"}} {
		n, o := a[0], a[1]
		ops = append(ops, natOp{name: n + "ss", code: "f3 0f " + o + " c1", bits: 32}, natOp{name: n + "sd", code: "f2 0f " + o + " c1", bits: 64},
			natOp{name: n + "ps", code: "0f " + o + " c1", bits: 32}, natOp{name: n + "pd", code: "66 0f " + o + " c1", bits: 64})
	}
	for p := range 8 {
		ops = append(ops, natOp{name: fmt.Sprintf("cmpss/%d", p), code: fmt.Sprintf("f3 0f c2 c1 %02x", p), bits: 32},
			natOp{name: fmt.Sprintf("cmpsd/%d", p), code: fmt.Sprintf("f2 0f c2 c1 %02x", p), bits: 64},
			natOp{name: fmt.Sprintf("cmpps/%d", p), code: fmt.Sprintf("0f c2 c1 %02x", p), bits: 32},
			natOp{name: fmt.Sprintf("cmppd/%d", p), code: fmt.Sprintf("66 0f c2 c1 %02x", p), bits: 64})
	}
	for _, imm := range []int{0, 1, 2, 3, 4, 8, 9, 10, 11, 12} {
		ops = append(ops, natOp{name: fmt.Sprintf("roundps/%d", imm), code: fmt.Sprintf("66 0f 3a 08 c1 %02x", imm), bits: 32},
			natOp{name: fmt.Sprintf("roundpd/%d", imm), code: fmt.Sprintf("66 0f 3a 09 c1 %02x", imm), bits: 64},
			natOp{name: fmt.Sprintf("roundss/%d", imm), code: fmt.Sprintf("66 0f 3a 0a c1 %02x", imm), bits: 32},
			natOp{name: fmt.Sprintf("roundsd/%d", imm), code: fmt.Sprintf("66 0f 3a 0b c1 %02x", imm), bits: 64})
	}
	for _, imm := range []int{0xff, 0x31, 0x13, 0xf1, 0x7f, 0xa5, 0x0f, 0x12, 0x21} {
		ops = append(ops, natOp{name: fmt.Sprintf("dpps/%02x", imm), code: fmt.Sprintf("66 0f 3a 40 c1 %02x", imm), bits: 32},
			natOp{name: fmt.Sprintf("dppd/%02x", imm), code: fmt.Sprintf("66 0f 3a 41 c1 %02x", imm), bits: 64})
	}
	ops = append(ops,
		natOp{name: "comiss", code: "0f 2f c1", bits: 32}, natOp{name: "comisd", code: "66 0f 2f c1", bits: 64},
		natOp{name: "ucomiss", code: "0f 2e c1", bits: 32}, natOp{name: "ucomisd", code: "66 0f 2e c1", bits: 64},
		natOp{name: "haddps", code: "f2 0f 7c c1", bits: 32}, natOp{name: "haddpd", code: "66 0f 7c c1", bits: 64},
		natOp{name: "hsubps", code: "f2 0f 7d c1", bits: 32}, natOp{name: "hsubpd", code: "66 0f 7d c1", bits: 64},
		natOp{name: "addsubps", code: "f2 0f d0 c1", bits: 32}, natOp{name: "addsubpd", code: "66 0f d0 c1", bits: 64},
		natOp{name: "cvtsi2ss32", code: "f3 0f 2a c0", bits: 64}, natOp{name: "cvtsi2ss64", code: "f3 48 0f 2a c0", bits: 64},
		natOp{name: "cvtsi2sd32", code: "f2 0f 2a c0", bits: 64}, natOp{name: "cvtsi2sd64", code: "f2 48 0f 2a c0", bits: 64},
		natOp{name: "cvtss2si32", code: "f3 0f 2d c1", bits: 32}, natOp{name: "cvtss2si64", code: "f3 48 0f 2d c1", bits: 32},
		natOp{name: "cvtsd2si32", code: "f2 0f 2d c1", bits: 64}, natOp{name: "cvtsd2si64", code: "f2 48 0f 2d c1", bits: 64},
		natOp{name: "cvttss2si32", code: "f3 0f 2c c1", bits: 32}, natOp{name: "cvttss2si64", code: "f3 48 0f 2c c1", bits: 32},
		natOp{name: "cvttsd2si32", code: "f2 0f 2c c1", bits: 64}, natOp{name: "cvttsd2si64", code: "f2 48 0f 2c c1", bits: 64},
		natOp{name: "cvtps2pd", code: "0f 5a c1", bits: 32}, natOp{name: "cvtpd2ps", code: "66 0f 5a c1", bits: 64},
		natOp{name: "cvtss2sd", code: "f3 0f 5a c1", bits: 32}, natOp{name: "cvtsd2ss", code: "f2 0f 5a c1", bits: 64},
		natOp{name: "cvtdq2ps", code: "0f 5b c1", ints: true, bits: 32}, natOp{name: "cvtps2dq", code: "66 0f 5b c1", bits: 32}, natOp{name: "cvttps2dq", code: "f3 0f 5b c1", bits: 32},
		natOp{name: "cvttpd2dq", code: "66 0f e6 c1", bits: 64}, natOp{name: "cvtpd2dq", code: "f2 0f e6 c1", bits: 64}, natOp{name: "cvtdq2pd", code: "f3 0f e6 c1", ints: true, bits: 32},
	)
	return ops
}

type natCase struct {
	mx   uint32
	a, b cpu.Vec
	rax  uint64
}

type natResult struct {
	D      cpu.Vec
	RAX    uint64
	MX, Fl uint32
}

// natCases are op's operands, every pair of operands() in lane 0, in the 16
// modes.
func natCases(op natOp, r *rand.Rand) []natCase {
	const n = 300
	ps := operands(op.bits, r, n, false)
	sp := ps[:len(ps)-n]
	val := func() [2]uint64 {
		switch r.Intn(5) {
		case 0, 1:
			return sp[r.Intn(len(sp))]
		}
		return ps[r.Intn(len(ps))]
	}
	var out []natCase
	for m := range uint32(16) {
		mx := 0x1F80 | m&3<<13 | m>>2&1<<6 | m>>3<<15
		at := 0
		for at < len(ps) {
			rc := natCase{mx: mx}
			for k := range 128 / op.bits {
				p := val()
				if k == 0 { // scalar forms and lane 0 see every pair
					p = ps[at]
					at++
				}
				if op.bits == 64 {
					rc.a.SetQ(k, p[0])
					rc.b.SetQ(k, p[1])
				} else {
					rc.a.SetD(k, uint32(p[0]))
					rc.b.SetD(k, uint32(p[1]))
				}
			}
			if op.ints {
				for k := range 4 {
					v := r.Uint32() >> r.Intn(32)
					if r.Intn(2) == 0 {
						v = -v
					}
					rc.b.SetD(k, v)
				}
			}
			rc.rax = r.Uint64() >> r.Intn(64)
			if r.Intn(2) == 0 {
				rc.rax = -rc.rax
			}
			if r.Intn(8) == 0 {
				rc.rax = uint64(1)<<r.Intn(64) + uint64(r.Intn(3)) - 1
			}
			out = append(out, rc)
		}
	}
	return out
}

// natRun runs the cases in the runner.
func natRun(t *testing.T, runner string, code []byte, cases []natCase) []natResult {
	var in bytes.Buffer
	le := binary.LittleEndian
	b := le.AppendUint32(nil, uint32(len(code)))
	b = append(append(b, code...), make([]byte, 20-len(code))...)
	in.Write(le.AppendUint32(b, uint32(len(cases))))
	for _, c := range cases {
		b := le.AppendUint64(nil, uint64(c.mx))
		b = append(append(b, c.a[:]...), c.b[:]...)
		in.Write(le.AppendUint64(b, c.rax))
	}
	cmd := osexec.Command(runner)
	cmd.Stdin = &in
	o, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]natResult, len(cases))
	if err := binary.Read(bytes.NewReader(o), le, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFPNativeResults(t *testing.T) {
	runner := os.Getenv("WINEMU_FPRUNNER")
	hashes := map[string]uint64{}
	var names []string
	for i, op := range natOps() {
		code := hexBytes(op.code)
		cases := natCases(op, rand.New(rand.NewSource(int64(i)+100)))
		var native []natResult
		if runner != "" {
			native = natRun(t, runner, code, cases)
		}
		name, pred, _ := strings.Cut(op.name, "/")
		ord := strings.HasPrefix(name, "cmp") && (pred == "3" || pred == "7")
		h := fnv.New64a()
		c := cpu.TMachine(t, cpu.EngineInterp, cpu.Cat(code, cpu.Stop()), func(*cpu.CPU) {})
		bad := 0
		for j, k := range cases {
			c.RIP, c.MXCSR, c.X[0], c.X[1], c.R[cpu.RAX], c.Flags, c.Stop = cpu.TCode, k.mx, k.a, k.b, k.rax, 0x246, false
			c.Run(10)
			got := natResult{D: c.X[0], RAX: c.R[cpu.RAX], MX: c.MXCSR}
			if strings.Contains(name, "comi") {
				got.Fl = uint32(c.Flags) & 0x8D5
			}
			if ord {
				got.MX &^= fDE
			}
			if native != nil {
				want := native[j]
				if strings.Contains(name, "comi") {
					want.Fl &= 0x8D5
				} else {
					want.Fl = 0
				}
				if ord {
					want.MX &^= fDE
				}
				if got != want {
					t.Errorf("%s mxcsr %#x: %x, %x rax %#x: got %+v, native %+v", op.name, k.mx, k.a, k.b, k.rax, got, want)
					if bad++; bad > 5 {
						break
					}
				}
			}
			binary.Write(h, binary.LittleEndian, got)
		}
		if _, ok := hashes[name]; !ok {
			names = append(names, name)
		}
		hashes[name] = hashes[name]*31 + h.Sum64()
	}
	for _, name := range names {
		if runner != "" {
			fmt.Printf("\t%q: %#x,\n", name, hashes[name])
		}
		if hashes[name] != natHashes[name] {
			t.Errorf("%s: hash %#x, want %#x: a result differs from the native one (WINEMU_FPRUNNER shows which)", name, hashes[name], natHashes[name])
		}
	}
}

var natHashes = map[string]uint64{
	"addss":       0x19053e7097bbf777,
	"addsd":       0x98f95f1730a4b120,
	"addps":       0x5477093cd238e3a0,
	"addpd":       0xf4975fb977761c3d,
	"mulss":       0x7ebbf64150029e8f,
	"mulsd":       0x12b582f920d70209,
	"mulps":       0xb5624aa6ed5907fe,
	"mulpd":       0x1cacd47b24a6acc1,
	"subss":       0x8ea9b687c518b5fa,
	"subsd":       0xd7ed266cca154f98,
	"subps":       0x8d08a1e9d754b7de,
	"subpd":       0x36596f5d2ab8b9da,
	"minss":       0x7938b86ba76a6bca,
	"minsd":       0xab26d3a402925526,
	"minps":       0xe2815e8aad346ab7,
	"minpd":       0xa41d2e176577e47e,
	"divss":       0xa62f5301b300612c,
	"divsd":       0xd9a17f72a9c041e3,
	"divps":       0xef8bc4c91df0985f,
	"divpd":       0x75794f9ccce03079,
	"maxss":       0x3a0fb1ee2b302b1e,
	"maxsd":       0x90e5b820f9217e7f,
	"maxps":       0x6fa81d8f395866a9,
	"maxpd":       0x6455968607e10e6a,
	"sqrtss":      0x7bbc487bd2814b8b,
	"sqrtsd":      0xed79015ebc54dd67,
	"sqrtps":      0x8b9d51ab85d8ed3e,
	"sqrtpd":      0x2a97875990f5e08,
	"cmpss":       0x5438f111e8b0f146,
	"cmpsd":       0x2bd7fcde51846f83,
	"cmpps":       0x6f4f60d9132ff940,
	"cmppd":       0xc7db6d180b9321d5,
	"roundps":     0x679830ea4ae77d13,
	"roundpd":     0xcfcac4fb5e3f20f,
	"roundss":     0x2d9ee305088f5b2,
	"roundsd":     0x247a792d0c86c680,
	"dpps":        0x2e26b03a53ffc20,
	"dppd":        0x72149f99f9947975,
	"comiss":      0xa2adf9d4a49022a4,
	"comisd":      0x823f91c9d2f35dad,
	"ucomiss":     0x31a6d18c73973f2,
	"ucomisd":     0x908f46ec6a4258b2,
	"haddps":      0x28c2efde3a55dc3c,
	"haddpd":      0x1a939e3c4636ff12,
	"hsubps":      0x6b54119320aa9801,
	"hsubpd":      0x1b15d28a13eaa6d9,
	"addsubps":    0xa171c0145e6443f8,
	"addsubpd":    0x199a48393e410420,
	"cvtsi2ss32":  0x3ca7c33d59936a06,
	"cvtsi2ss64":  0x6b8fac61b0a8ea9,
	"cvtsi2sd32":  0xddcf7243d0a715a8,
	"cvtsi2sd64":  0xc02ad552ace2e2d3,
	"cvtss2si32":  0x91d530fc2cf8fdbd,
	"cvtss2si64":  0x502ff99fc760d966,
	"cvtsd2si32":  0x12041b76330e199,
	"cvtsd2si64":  0x278bf61e6c604142,
	"cvttss2si32": 0xb07e55ca62dd8f1a,
	"cvttss2si64": 0x9347ba0cbe9e5caa,
	"cvttsd2si32": 0x4694c4cd1dc0b15e,
	"cvttsd2si64": 0xf42b0aaac476ad5f,
	"cvtps2pd":    0xa93c56b1ed8f2055,
	"cvtpd2ps":    0xa52471865e181395,
	"cvtss2sd":    0x40592f60295ad48e,
	"cvtsd2ss":    0x79c9a1c5cfe971e2,
	"cvtdq2ps":    0xaf401b4cdfee7274,
	"cvtps2dq":    0xcc11cb6a7903e0a5,
	"cvttps2dq":   0x337c37a66bea757,
	"cvttpd2dq":   0x2139d9ba49c473c5,
	"cvtpd2dq":    0xcfa771cecffcd02f,
	"cvtdq2pd":    0x3bce683e293d611a,
}
