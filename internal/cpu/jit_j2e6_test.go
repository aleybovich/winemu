package cpu_test

// Tests of the J2e6 forms: native materialisation of a pending record
// (every kind, compared with cpu.flags), setcc / cmov r, r (16 bits too) /
// cmov r, m / jcc of every condition on any record, bt/bts/btr/btc r, r and
// r, imm, bsf/bsr/tzcnt/lzcnt/popcnt r, r, rol/ror/rcl/rcr r by 1, imm and
// CL, imul r, m — compared directly with the reference (a record of every
// kind pending at entry, cold and warm tables), under the checker and on
// the engine.

import (
	"fmt"
	"math/rand"
	"testing"

	"winemu/internal/cpu"
)

type j2e6Form struct {
	code string
	mem  bool // reads [rsi+8]
}

// rotForm is a rotate/shift-group instruction: opcode bytes (with prefixes),
// /sub, rm register number (low 3 bits) and an optional immediate (-1: none).
func rotForm(op string, sub, rm byte, imm int) string {
	s := fmt.Sprintf("%s %02x", op, 0xC0|sub<<3|rm)
	if imm >= 0 {
		s += fmt.Sprintf(" %02x", byte(imm))
	}
	return s
}

func j2e6Forms() []j2e6Form {
	var f []j2e6Form
	add := func(mem bool, codes ...string) {
		for _, c := range codes {
			f = append(f, j2e6Form{c, mem})
		}
	}
	for cc := range 16 {
		add(false,
			fmt.Sprintf("0f %02x c2", 0x90+cc),    // setcc dl
			fmt.Sprintf("0f %02x d1", 0x40+cc),    // cmovcc edx, ecx
			fmt.Sprintf("66 0f %02x d1", 0x40+cc), // cmovcc dx, cx
			fmt.Sprintf("%02x 02 ff c2", 0x70+cc)) // jcc +2; inc edx
		add(true, fmt.Sprintf("0f %02x 46 08", 0x40+cc)) // cmovcc eax, [rsi+8]
	}
	add(false,
		// setcc dh, r11b, dil; cmov r64 / unpinned / 16-bit unpinned
		"0f 94 c6", "41 0f 9f c3", "40 0f 9e c7", "0f 90 c4", "41 0f 9a c2",
		"48 0f 4c d1", "48 0f 40 d1", "4d 0f 4f d1", "45 0f 46 d9", "66 45 0f 4c d1", "66 41 0f 44 c3", "66 44 0f 4a d8", "4c 0f 4b d0",
		// bt/bts/btr/btc r, r: 32, 64, 16 bits; unpinned; the same register
		"0f a3 c8", "0f ab c8", "0f b3 c8", "0f bb c8", "48 0f a3 c8", "48 0f ab c8", "48 0f b3 c8", "48 0f bb c8",
		"66 0f a3 c8", "66 0f ab c8", "66 0f b3 c8", "66 0f bb c8",
		"4d 0f a3 d9", "45 0f ab ca", "4c 0f bb c8", "0f ab c0", "48 0f a3 c9", "66 45 0f b3 d3", "44 0f a3 d0",
		// bt/bts/btr/btc r, imm
		"0f ba e0 05", "0f ba e8 1f", "0f ba f0 20", "0f ba f8 07", "48 0f ba e0 3f", "48 0f ba e8 3f", "48 0f ba f0 40", "48 0f ba f8 21",
		"66 0f ba e0 0f", "66 0f ba e8 10", "66 0f ba f0 0f", "66 0f ba f8 07", "49 0f ba e9 3f", "41 0f ba f2 03", "49 0f ba fb 00", "0f ba e0 ff",
		// bsf / bsr / tzcnt / lzcnt / popcnt r, r (source rax, r9 = a: zero too)
		"0f bc d0", "0f bd d0", "48 0f bc d0", "48 0f bd d0", "66 0f bc d0", "66 0f bd d0",
		"f3 0f bc d0", "f3 0f bd d0", "f3 48 0f bc d0", "f3 48 0f bd d0", "66 f3 0f bc d0", "66 f3 0f bd d0",
		"f3 0f b8 d0", "f3 48 0f b8 d0", "66 f3 0f b8 d0",
		"4d 0f bc d1", "45 0f bd d9", "f3 4d 0f b8 d1", "f3 45 0f bc d1", "f3 4d 0f bd d9", "0f bc c0", "48 0f bd c0", "66 45 0f bc c9", "4c 0f bd d8")
	for sub := byte(0); sub < 4; sub++ {
		add(false,
			// by 1: al, ah, bh, dil, r11b, ax, eax, rax, r10
			rotForm("d0", sub, 0, -1), rotForm("d0", sub, 4, -1), rotForm("d0", sub, 7, -1), rotForm("40 d0", sub, 7, -1), rotForm("41 d0", sub, 3, -1),
			rotForm("66 d1", sub, 0, -1), rotForm("d1", sub, 0, -1), rotForm("48 d1", sub, 0, -1), rotForm("49 d1", sub, 2, -1),
			// by an immediate (counts of 0 after masking, of the width, above it)
			rotForm("c0", sub, 0, 5), rotForm("c0", sub, 7, 9), rotForm("c0", sub, 4, 8), rotForm("c0", sub, 0, 0x20), rotForm("41 c0", sub, 0, 0x1f),
			rotForm("66 c1", sub, 0, 0x11), rotForm("66 c1", sub, 0, 0x10), rotForm("66 c1", sub, 0, 3), rotForm("66 41 c1", sub, 2, 0x0f),
			rotForm("c1", sub, 0, 0x1f), rotForm("c1", sub, 0, 0x20), rotForm("c1", sub, 0, 0x21), rotForm("c1", sub, 0, 4), rotForm("41 c1", sub, 3, 0x10),
			rotForm("48 c1", sub, 0, 0x21), rotForm("48 c1", sub, 0, 0x3f), rotForm("48 c1", sub, 0, 0x40), rotForm("48 c1", sub, 0, 0x41), rotForm("49 c1", sub, 1, 7),
			// by CL: al, ah, r11b, ax, eax, ecx, rax, r10, cl
			rotForm("d2", sub, 0, -1), rotForm("d2", sub, 4, -1), rotForm("41 d2", sub, 3, -1), rotForm("66 d3", sub, 0, -1),
			rotForm("d3", sub, 0, -1), rotForm("d3", sub, 1, -1), rotForm("48 d3", sub, 0, -1), rotForm("49 d3", sub, 2, -1), rotForm("d2", sub, 1, -1))
	}
	// imul r16/32/64, [rsi+8]: pinned and memory-resident destinations
	add(true, "0f af 46 08", "48 0f af 4e 08", "66 0f af 56 08", "4c 0f af 5e 08", "44 0f af 56 08", "48 0f af 76 08",
		"66 0f 4c 56 08", "4c 0f 4f 5e 08", "66 44 0f 40 56 08", "48 0f 4a 46 08")
	return f
}

func TestJITJ2e6Forms(t *testing.T) {
	x := newExec(t, 64<<20)
	var cases, native int
	short := testing.Short() || cpu.RaceOn
	for fi, form := range j2e6Forms() {
		for pi, pre := range j2e5Prefixes {
			if short && (fi+pi)%4 != 0 && pi != 0 {
				continue
			}
			si := pi + len(j2e5Prefixes)*((fi+pi)%len(j2e4Suffixes))
			code := cpu.Cat(hexBytes(pre+" "+form.code+" "+j2e4Suffixes[(fi+pi)%len(j2e4Suffixes)]), cpu.Stop())
			for vi, a := range j2e4Vals {
				if pi != 0 && (vi+pi+fi)%4 != 0 { // every operand for the bare form, a quarter after a prefix
					continue
				}
				b := j2e4Vals[(vi*7+fi)%len(j2e4Vals)]
				s := int64(fi*1009 + si*31 + vi)
				mk := func(pending bool) func(c *cpu.CPU) { return j2e5Setup(s, a, b, vi, pending) }
				set := mk(vi%2 == 0) // the interpreter ignores a pending record: none for checkjit and engine
				warm := warmData
				if vi%4 == 1 {
					warm = nil
				}
				res, d := cpu.CompareDirect(t, x, code, set, 100, warm, vi%5 == 0 && !form.mem)
				if d != "" {
					t.Fatalf("%s (a %#x b %#x vi %d): %s", hexStr(code), a, b, vi, d)
				}
				cases++
				opIdx := 0
				if pre != "" {
					opIdx = 1
				}
				stopped := res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined || res.First.Reason == cpu.ExitSlowPath
				past := !stopped || res.First.Op > opIdx
				if past {
					native++
				}
				switch {
				case form.mem && warm == nil:
					if res.First.Reason != cpu.ExitSlowPath || res.First.Op != opIdx {
						t.Fatalf("%s: cold tables: %+v, want a slow-path stop before the form", hexStr(code), res.First)
					}
				case !past: // every form is native after every prefix, whatever record is pending at entry
					t.Fatalf("%s: the form was not translated: %+v", hexStr(code), res.First)
				}
				recordCheck(t, x, code, set)
				if vi%6 == 1 {
					if d := cpu.CompareCheckJIT(t, x, code, mk(false), 100); d != "" {
						t.Fatalf("%s: checkjit:%s", hexStr(code), d)
					}
				}
				if vi%6 == 3 {
					if d := cpu.CompareEngineJIT(t, x, code, mk(false), []int{100}); d != "" {
						t.Fatalf("%s: engine:%s", hexStr(code), d)
					}
				}
			}
		}
	}
	t.Logf("%d cases, %d past the form natively: %+v", cases, native, x.Stats())
	if native < cases*3/4 {
		t.Fatalf("too few native forms")
	}
}

// The native materialisation against cpu.flags(): a record of every kind and
// size with random and boundary operands pending at the block entry, read by
// a jcc or setcc of every condition (none is native on an unknown record:
// the block materialises); Flags and the record kind after the block are
// those of flags(), the condition that of cpu.cond. A record of a kind that
// does not exist only loses its kind.
func TestJITMaterialise(t *testing.T) {
	x := newExec(t, 64<<20)
	r := rand.New(rand.NewSource(2606))
	bounds := []uint64{0, 1, 2, 0xf, 0x10, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff,
		0x1_0000_0000, 0x7fffffff_ffffffff, 0x80000000_00000000, ^uint64(0)}
	const arith = cpu.FlagCF | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF
	iters := 400
	if testing.Short() || cpu.RaceOn {
		iters = 100
	}
	n := 0
	for kind := uint8(0); kind <= 9; kind++ {
		for _, sz := range []uint8{1, 2, 4, 8} {
			for i := range iters {
				pick := func() uint64 {
					switch r.Intn(4) {
					case 0:
						return bounds[r.Intn(len(bounds))]
					case 1:
						return bounds[r.Intn(len(bounds))] - uint64(r.Intn(3))
					}
					return r.Uint64() >> uint(r.Intn(64))
				}
				a, b, fl := pick(), pick(), r.Uint64()
				cc := uint8((i + int(kind) + int(sz)) % 16)
				op, cnt := uint8(4+r.Intn(4)), uint64(1+r.Intn(63))
				set := func(c *cpu.CPU) {
					qaSetup(int64(i), false)(c)
					c.Flags = 0x202 | fl&(arith|0x400)
					switch {
					case kind == cpu.LazyShift:
						cpu.SetShiftRecord(c, op, a, cnt, sz)
						if cpu.LazyKind(c) != cpu.LazyShift { // a masked count of 0
							cpu.SetShiftRecord(c, op, a, 1, sz)
						}
					case kind > cpu.LazyShift:
						cpu.SetRawRecord(c, kind+uint8(r.Intn(2))*100, sz, op, a, b, a+b, fl>>7&1)
					default:
						cpu.SetPending(c, kind, sz, a, b)
					}
				}
				code := cpu.Cat(hexBytes(fmt.Sprintf("%02x 00", 0x70+cc)), cpu.Stop()) // jcc +0
				if i%2 == 1 {
					code = cpu.Cat(hexBytes(fmt.Sprintf("0f %02x c2", 0x90+cc)), cpu.Stop()) // setcc dl
				}
				ref := cpu.TMachine(t, cpu.EngineBlock, code, set)
				want, cond := cpu.MaterialisedFlags(ref), cpu.Cond(ref, cc)
				cpu.ReleaseCode(ref.Mem)
				c, e, _ := exec(t, x, code, set, 100)
				carry := i%2 == 1 && cc>>1 == 1 // setb / setae: CF through carry, the record stays (J2e5)
				if carry && kind > cpu.LazyShift && e.Reason == cpu.ExitUntranslated {
					continue // carry bails out on a kind that does not exist
				}
				if e.Reason == cpu.ExitUntranslated || e.Reason == cpu.ExitDeclined {
					t.Fatalf("kind %d sz %d a %#x b %#x: not native: %+v", kind, sz, a, b, e)
				}
				if !carry && cpu.LazyKind(c) != cpu.LazyNone || cpu.MaterialisedFlags(c) != want {
					t.Fatalf("kind %d sz %d op %d cnt %d a %#x b %#x flags %#x: native kind %d flags %#x, want flags %#x exit %+v code % x",
						kind, sz, op, cnt, a, b, fl, cpu.LazyKind(c), c.Flags, want, e, code)
				}
				if i%2 == 1 && (c.R[2]&0xff == 1) != cond {
					t.Fatalf("kind %d sz %d cc %d: setcc gave %d, cond %v", kind, sz, cc, c.R[2]&0xff, cond)
				}
				if i%2 == 0 && (e.Reason != cpu.ExitLeft) != !cond {
					t.Fatalf("kind %d sz %d cc %d: jcc exit %+v, cond %v", kind, sz, cc, e, cond)
				}
				n++
			}
		}
	}
	t.Logf("%d records", n)
}

// Rotates with every count: rol/ror/rcl/rcr of al, ah, ax, eax, rax, r10 and
// r11b by every immediate 0..65 (and 0x7f, 0x80, 0xff) and by CL, boundary
// operands, each CF at entry (a pending record of every kind), readers of CF
// and OF after it.
func TestJITRotates(t *testing.T) {
	x := newExec(t, 64<<20)
	cls := []uint64{0, 1, 7, 8, 9, 15, 16, 17, 18, 31, 32, 33, 34, 63, 64, 65, 66, 255, 0x100, 0x1ff, 0x120}
	var counts []int
	for n := range 66 {
		counts = append(counts, n)
	}
	counts = append(counts, 0x7f, 0x80, 0xff, -1)
	vals := []uint64{0, 1, 0x80, 0x81, 0xff, 0x7f, 0x8000, 0x8001, 0xc000, 0x4000_0000, 0x8000_0001, 0xc000_0000, 0xffff_ffff,
		0x8000_0000_0000_0001, 0xc000_0000_0000_0000, 0x4000_0000_0000_0000, ^uint64(0), 0xdeadbeef_cafe1234, 0x0123_4567_89ab_cdef}
	regs := []struct {
		imm, cl string
		rm      byte
	}{{"c0", "d2", 0}, {"c0", "d2", 4}, {"66 c1", "66 d3", 0}, {"c1", "d3", 0}, {"48 c1", "48 d3", 0}, {"49 c1", "49 d3", 2}, {"41 c0", "41 d2", 3}}
	short := testing.Short() || cpu.RaceOn
	var cases int
	for sub := byte(0); sub < 4; sub++ {
		for ci, imm := range counts {
			for ri, reg := range regs {
				form := rotForm(reg.imm, sub, reg.rm, imm)
				if imm < 0 {
					form = rotForm(reg.cl, sub, reg.rm, -1)
				}
				code := cpu.Cat(hexBytes(form+" 0f 92 c2 0f 90 c6 0f 94 c3"), cpu.Stop()) // setb dl; seto dh; sete bl
				reps := 6
				if imm < 0 {
					reps = 3 * len(cls)
				}
				for k := range reps {
					s := int64(int(sub)*100003 + ci*1009 + ri*131 + k)
					if short && s%4 != 0 {
						continue
					}
					v := vals[int(s)%len(vals)]
					cl := uint64(s) & 0xffff_ff00
					if imm < 0 {
						cl = cls[k%len(cls)] | uint64(s)<<9&0xff00
					}
					set := func(pending bool) func(c *cpu.CPU) {
						return func(c *cpu.CPU) {
							j2e3Setup(s, v, cl, pending)(c)
							c.R[10], c.R[11] = v, v>>3^v<<5
							c.Flags = 0x202 | uint64(s>>1)&cpu.FlagCF | uint64(s)&cpu.FlagOF
						}
					}
					res, d := cpu.CompareDirect(t, x, code, set(k%2 == 0), 100, nil, k%3 == 0)
					if d != "" {
						t.Fatalf("%s (a %#x cl %#x): %s", hexStr(code), v, cl, d)
					}
					if res.First.Reason != cpu.ExitExt || res.First.Op != 4 {
						t.Fatalf("%s: not native to the end: %+v", hexStr(code), res.First)
					}
					cases++
					if s%7 == 0 {
						if d := cpu.CompareCheckJIT(t, x, code, set(false), 100); d != "" {
							t.Fatalf("%s: checkjit:%s", hexStr(code), d)
						}
					}
					if s%7 == 3 {
						if d := cpu.CompareEngineJIT(t, x, code, set(false), []int{100}); d != "" {
							t.Fatalf("%s: engine:%s", hexStr(code), d)
						}
					}
				}
			}
		}
	}
	t.Logf("%d rotate cases: %+v", cases, x.Stats())
}

// Bit tests and scans with every bit: bt/bts/btr/btc r, imm for every
// immediate 0..66 (and 0x7f, 0x80, 0xff), r, r with offsets below, at and
// above the width (and negative), bsf/bsr/tzcnt/lzcnt/popcnt of every
// single-bit value, of 0 and of dense values, at 16, 32 and 64 bits; a
// record of every kind pending at entry; the flags and the destination
// (unchanged, upper half included, for a zero source of bsf/bsr and for bt).
func TestJITBitForms(t *testing.T) {
	x := newExec(t, 64<<20)
	vals := []uint64{0, 1, ^uint64(0), 0x8000, 0x8000_0000, 0x8000_0000_0000_0000, 0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa, 0xdeadbeef_cafe1234, 0xffff_ffff_0000_0000, 0x1_0000}
	offs := []uint64{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, ^uint64(0), ^uint64(15), 0x8000_0000_0000_0007, 0xffff_ffff_0000_0021}
	suffix := " 0f 92 c2 0f 94 c6 9f"
	pfx := []string{"", "66", "48"}
	short := testing.Short() || cpu.RaceOn
	var cases int
	run := func(code []byte, s int64, a, b uint64, ops int) {
		t.Helper()
		if short && s%3 != 0 {
			return
		}
		set := func(pending bool) func(c *cpu.CPU) {
			return func(c *cpu.CPU) {
				j2e3Setup(s, a, b, pending)(c)
				c.R[9], c.R[10] = a, b
				c.Flags = 0x202 | uint64(s*0x9e5)&0xcd5
			}
		}
		res, d := cpu.CompareDirect(t, x, code, set(s%2 == 0), 100, nil, s%3 == 0)
		if d != "" {
			t.Fatalf("%s (a %#x b %#x): %s", hexStr(code), a, b, d)
		}
		if (res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined) && res.First.Op < ops {
			t.Fatalf("%s: not native: %+v", hexStr(code), res.First)
		}
		cases++
		if s%5 == 0 {
			if d := cpu.CompareCheckJIT(t, x, code, set(false), 100); d != "" {
				t.Fatalf("%s: checkjit:%s", hexStr(code), d)
			}
		}
		if s%5 == 2 {
			if d := cpu.CompareEngineJIT(t, x, code, set(false), []int{100}); d != "" {
				t.Fatalf("%s: engine:%s", hexStr(code), d)
			}
		}
	}
	s := int64(0)
	for sub := range 4 {
		for pi, p := range pfx {
			for imm := 0; imm <= 0xff; imm++ {
				if imm > 66 && imm != 0x7f && imm != 0x80 && imm != 0xff {
					continue
				}
				for vi, a := range vals {
					if (vi+imm+pi)%3 != 0 {
						continue
					}
					s++
					// bt* rax, imm; bt* r9, imm
					run(cpu.Cat(hexBytes(fmt.Sprintf("%s 0f ba %02x %02x%s", p, 0xe0+sub<<3, imm, suffix)), cpu.Stop()), s, a, a, 3)
					if p != "48" {
						p2 := p + " 41"
						run(cpu.Cat(hexBytes(fmt.Sprintf("%s 0f ba %02x %02x%s", p2, 0xe1+sub<<3, imm, suffix)), cpu.Stop()), s, a, a, 3)
					}
				}
			}
			for oi, off := range offs {
				for vi, a := range vals {
					if (vi+oi+pi)%2 != 0 {
						continue
					}
					s++
					// bt* rax, rcx; bt* r9, r10
					run(cpu.Cat(hexBytes(fmt.Sprintf("%s 0f %02x c8%s", p, 0xa3+sub<<3, suffix)), cpu.Stop()), s, a, off, 3)
					rx := "45"
					if p == "48" {
						rx, p = "4d", ""
					}
					run(cpu.Cat(hexBytes(fmt.Sprintf("%s %s 0f %02x d1%s", p, rx, 0xa3+sub<<3, suffix)), cpu.Stop()), s, a, off, 3)
					p = pfx[pi]
				}
			}
		}
	}
	scans := []string{"0f bc", "0f bd", "f3 0f bc", "f3 0f bd", "f3 0f b8"}
	for si, sc := range scans {
		for pi, p := range pfx {
			var srcs []uint64
			for i := range 64 {
				srcs = append(srcs, 1<<uint(i), ^uint64(0)<<uint(i), ^uint64(0)>>uint(i), 0x8000_0000_0000_0001<<uint(i%8)|1<<uint(i))
			}
			srcs = append(srcs, vals...)
			for vi, a := range srcs {
				if (vi+si+pi)%2 != 0 && a != 0 {
					continue
				}
				s++
				code := sc + " d0" // scan edx, eax
				switch p {
				case "66":
					code = "66 " + code
				case "48":
					if sc[0] == 'f' {
						code = "f3 48 " + sc[3:] + " d0"
					} else {
						code = "48 " + code
					}
				}
				run(cpu.Cat(hexBytes(code+suffix), cpu.Stop()), s, a, a, 3)
				// scan r10, r9 (memory-resident destination, pinned source)
				code = sc + " d1"
				rx := "45"
				if p == "48" {
					rx = "4d"
				}
				if sc[0] == 'f' {
					code = "f3 " + rx + " " + sc[3:] + " d1"
				} else {
					code = rx + " " + code
				}
				if p == "66" {
					code = "66 " + code
				}
				run(cpu.Cat(hexBytes(code+suffix), cpu.Stop()), s, a, ^a, 3)
			}
		}
	}
	t.Logf("%d bit cases: %+v", cases, x.Stats())
}

// Register write-back after the J2e6 forms: a block that changes every
// register, runs forms that write pinned and memory-resident registers, and
// leaves through an untranslated stop, a side exit of a jcc on a
// materialised record, or the slow path of imul r, m.
func TestJITJ2e6PinWriteBack(t *testing.T) {
	x := newExec(t, 64<<20)
	n := len(pinWrites)
	forms := []string{"0f 9f c2", "66 0f 4c d1", "4c 0f 40 d0", "0f ab c8", "49 0f ba fb 05", "0f bd d0", "f3 4d 0f b8 d1", "c1 c0 05", "49 d3 da",
		"d0 d4", "66 d1 c8", "f3 0f bc c8", "41 0f ba e9 03"}
	type tc struct {
		name   string
		code   []byte
		warm   bool
		reason cpu.ExitReason
		op     int
	}
	cases := []tc{
		{"untranslated after the forms", pinCode(pinWrites, forms, []string{"48 87 c8"}), false, cpu.ExitUntranslated, n + len(forms)},
		{"ext after the forms", pinCode(pinWrites, forms), false, cpu.ExitExt, n + len(forms)},
		{"imul m slow", pinCode(pinWrites, forms, []string{"48 0f af 43 08"}), false, cpu.ExitSlowPath, n + len(forms)},
		{"imul m warm", pinCode(pinWrites, forms, []string{"48 0f af 43 08", "0f af 4b 10", "48 87 c8"}), true, cpu.ExitUntranslated, n + len(forms) + 2},
		{"cmov m slow after bt", pinCode(pinWrites, forms, []string{"48 0f 4c 43 08"}), false, cpu.ExitSlowPath, n + len(forms)},
		{"jo on a pending record, first op", pinCode([]string{"70 00"}, pinWrites, forms), false, cpu.ExitLeft, -1},
		{"jp after the forms", pinCode(pinWrites, forms, []string{"7a 00", "48 87 c8"}), false, cpu.ExitLeft, -1},
	}
	for _, c := range cases {
		code := cpu.Cat(c.code, cpu.Stop())
		for s := range int64(8) {
			setup := memSetup(s, func(c *cpu.CPU) {
				cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[s%4], uint64(s)*0x9e3779b97f4a7c15, uint64(s)<<7|3)
			})
			var warm func(*cpu.CPU)
			if c.warm {
				warm = warmData
			}
			res, d := cpu.CompareDirect(t, x, code, setup, 1000, warm, false)
			if d != "" || c.op >= 0 && (res.First.Reason != c.reason || res.First.Op != c.op) {
				t.Errorf("%s seed %d: %+v %s", c.name, s, res.First, d)
			}
			if c.op < 0 && res.First.Reason != cpu.ExitLeft && res.First.Reason != cpu.ExitExt && res.First.Reason != cpu.ExitUntranslated {
				t.Errorf("%s seed %d: %+v", c.name, s, res.First)
			}
		}
	}
}

// genJ2e6Instr returns one random instruction of the J2e6 forms. It is not
// part of the existing generators (they keep their random streams).
func genJ2e6Instr(r *rand.Rand) []byte {
	rexb := func(w bool) byte {
		v := byte(0x40 | r.Intn(16))
		if w {
			v |= 8
		} else {
			v &^= 8
		}
		return v
	}
	// operand-size prefixes for a 16/32/64-bit form: [66] rex
	osz := func() []byte {
		switch r.Intn(4) {
		case 0:
			return []byte{0x66, rexb(false)}
		case 1:
			return []byte{rexb(true)}
		case 2:
			return []byte{rexb(false)}
		}
		return nil
	}
	rr := func() byte { return 0xC0 | byte(r.Intn(64)) }
	cc := byte(r.Intn(16))
	switch r.Intn(12) {
	case 0: // setcc r8
		if r.Intn(2) == 0 {
			return []byte{0x0F, 0x90 + cc, rr()}
		}
		return []byte{rexb(false), 0x0F, 0x90 + cc, rr()}
	case 1: // cmovcc r, r
		return cpu.Cat(osz(), []byte{0x0F, 0x40 + cc, rr()})
	case 2: // jcc +0
		return []byte{0x70 + cc, 0}
	case 3: // cmovcc r, [rbx+disp8]
		return cpu.Cat(osz(), []byte{0x0F, 0x40 + cc, 0x40 | byte(r.Intn(8))<<3 | 3, byte(r.Intn(256))})
	case 4: // bt/bts/btr/btc r, r
		return cpu.Cat(osz(), []byte{0x0F, 0xA3 + byte(r.Intn(4))<<3, rr()})
	case 5: // bt/bts/btr/btc r, imm
		return cpu.Cat(osz(), []byte{0x0F, 0xBA, 0xE0 | byte(r.Intn(4))<<3 | byte(r.Intn(8)), byte(r.Intn(256))})
	case 6: // bsf / bsr / tzcnt / lzcnt / popcnt
		op := []byte{0xBC, 0xBD, 0xB8}[r.Intn(3)]
		var p []byte
		if op == 0xB8 || r.Intn(2) == 0 {
			p = []byte{0xF3}
		}
		o := osz()
		if len(o) == 2 { // 66 before f3, rex last
			return cpu.Cat([]byte{0x66}, p, o[1:], []byte{0x0F, op, rr()})
		}
		return cpu.Cat(p, o, []byte{0x0F, op, rr()})
	case 7: // rotate r8 by 1 / CL / imm
		m := 0xC0 | byte(r.Intn(4))<<3 | byte(r.Intn(8))
		var p []byte
		if r.Intn(2) == 0 {
			p = []byte{rexb(false)}
		}
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(p, []byte{0xD0, m})
		case 1:
			return cpu.Cat(p, []byte{0xD2, m})
		}
		return cpu.Cat(p, []byte{0xC0, m, byte(r.Intn(256))})
	case 8, 9: // rotate r16/32/64 by 1 / CL / imm
		m := 0xC0 | byte(r.Intn(4))<<3 | byte(r.Intn(8))
		switch r.Intn(3) {
		case 0:
			return cpu.Cat(osz(), []byte{0xD1, m})
		case 1:
			return cpu.Cat(osz(), []byte{0xD3, m})
		}
		return cpu.Cat(osz(), []byte{0xC1, m, byte(r.Intn(70))})
	case 10: // imul r, [rbx+disp8]
		return cpu.Cat(osz(), []byte{0x0F, 0xAF, 0x40 | byte(r.Intn(8))<<3 | 3, byte(r.Intn(256))})
	}
	// a flag producer of a random kind right before a reader: shl/shr/sar r, CL (a record known only at run time)
	return cpu.Cat(osz(), []byte{0xD3, 0xC0 | byte(4+r.Intn(4))<<3 | byte(r.Intn(8))})
}

// Random blocks mixing the J2e6 forms with the existing generators,
// directly (pending records at entry, cold and warm tables), under checkjit
// and on the engine with random budgets.
func TestJITJ2e6Fuzz(t *testing.T) {
	x := newExec(t, 64<<20)
	n := 15000
	if testing.Short() || cpu.RaceOn {
		n = 3000
	}
	r := rand.New(rand.NewSource(2606))
	fails := 0
	for i := range n {
		var code []byte
		for range 1 + r.Intn(10) {
			switch r.Intn(8) {
			case 0, 1:
				code = append(code, genInstr(r)...)
			case 2:
				code = append(code, genMemInstr(r)...)
			case 3:
				rex := func(w bool) []byte {
					v := byte(0x40 | r.Intn(16))
					if w {
						v |= 8
					} else if r.Intn(2) == 0 {
						v &^= 8
					} else {
						return nil
					}
					return []byte{v}
				}
				modrm := func(sub byte) byte { return 0xC0 | sub<<3 | byte(r.Intn(8)) }
				code = append(code, genJ2e5Instr(r, rex, r.Intn(2) == 0, modrm)...)
			default:
				code = append(code, genJ2e6Instr(r)...)
			}
		}
		code = cpu.Cat(code, cpu.Stop())
		s := r.Int63()
		setup := func(pending bool) func(c *cpu.CPU) {
			return func(c *cpu.CPU) {
				fuzzMemSetup(s, pending)(c)
				if pending && s%3 != 0 { // fuzzMemSetup leaves a record for a third of the seeds: here for all
					cpu.SetPending(c, uint8(s%7), []uint8{1, 2, 4, 8}[(s/7)%4], uint64(s)*0x9e3779b97f4a7c15, uint64(s>>5))
				}
				if s%3 == 0 { // small operands: divisions that do not overflow
					for _, j := range []int{0, 2, 8, 9, 10, 11, 12, 13, 14, 15} {
						c.R[j] &= 0xff >> uint(s%5)
						c.R[j] |= uint64(j&1) << uint(s%7)
					}
				}
			}
		}
		var d string
		switch i % 3 {
		case 0:
			var warm func(*cpu.CPU)
			if i%2 == 0 {
				warm = warmData
			}
			_, d = cpu.CompareDirect(t, x, code, setup(true), 1+r.Intn(40), warm, false)
		case 1:
			d = cpu.CompareCheckJIT(t, x, code, setup(false), 1+r.Intn(40))
		default:
			d = cpu.CompareEngineJIT(t, x, code, setup(false), cpu.RandBudgets(r))
		}
		if d != "" {
			t.Errorf("case %d code % x: %s", i, code, d)
			if fails++; fails > 5 {
				t.Fatal("too many failures")
			}
		}
	}
	st := x.Stats()
	t.Logf("j2e6 fuzz: %+v", st)
	if st.Native*2 < uint64(n) {
		t.Fatalf("only %d native block executions in %d cases", st.Native, n)
	}
}

// The memory forms of J2e6 on a shared-section chunk (their shared variant):
// imul r, [rbx] and cmovcc r, [rbx] of a condition that materialises the
// record pending at entry; a naturally aligned access runs through the shared
// table, any other stops before the op on the slow path with the record
// still pending.
func TestJITJ2e6Shared(t *testing.T) {
	x := newExec(t, 16<<20)
	x.SetCountMem(true)
	native, slow := 0, 0
	for fi, tc := range []sharedAccess{
		{"48 0f af 03", 8}, {"0f af 03", 4}, {"66 0f af 03", 2}, {"4c 0f af 1b", 8}, // imul rax/eax/ax/r11, [rbx]
		{"48 0f 4c 03", 8}, {"0f 40 03", 4}, {"66 0f 4f 03", 2}, {"44 0f 4a 13", 4}, {"0f 47 03", 4}, // cmovl/o/g/p/a
	} {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for oi, off := range []uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 0xfff0, 0xfff7, 0xfff8, 0xfffc, 0xfffe, 0xffff} {
			ea := tShared + off
			kind := uint8((fi + oi) % 7)
			setup := memSetup(3, func(c *cpu.CPU) {
				sharedFill(int64(off))(c)
				c.R[3] = ea
				cpu.SetPending(c, kind, []uint8{1, 2, 4, 8}[oi%4], uint64(oi)*0x9e3779b97f4a7c15, uint64(fi)<<7|uint64(oi))
			})
			st0 := x.Stats()
			res, d := cpu.CompareDirect(t, x, code, setup, 100, func(c *cpu.CPU) { cpu.WarmShared(c, tShared) }, false)
			sh := x.Stats().FastShared - st0.FastShared
			want := cpu.BlockExit{Reason: cpu.ExitSlowPath}
			if off%tc.n == 0 {
				want = cpu.BlockExit{Reason: cpu.ExitExt, Op: 1, Retired: 1}
				native++
			} else {
				slow++
				c, e, _ := exec(t, x, code, func(c *cpu.CPU) { setup(c); cpu.WarmShared(c, tShared) }, 100)
				if e.Reason != cpu.ExitSlowPath || cpu.LazyKind(c) != kind {
					t.Errorf("%s at offset %#x: stop %+v with record kind %d, want %d pending", tc.code, off, e, cpu.LazyKind(c), kind)
				}
			}
			if d != "" || res.First != want || (sh != 0) != (off%tc.n == 0) {
				t.Errorf("%s at offset %#x: %+v %s (shared accesses %d)", tc.code, off, res.First, d, sh)
			}
		}
	}
	t.Logf("%d native, %d slow", native, slow)
}
