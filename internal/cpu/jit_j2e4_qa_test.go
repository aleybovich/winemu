package cpu_test

// QA of J2e4: ADC/SBB r32/r64 (r, r and r, imm) against the reference for
// boundary operands in all pairs, both carries delivered through every
// incoming flag state (Flags, a pending record of every kind at entry, a
// record of the block itself, the eager flags of imul / adc), the whole of
// RFLAGS and every condition read after it; the flagsNone conditions on the
// flag combinations ADC/SBB can produce.

import (
	"fmt"
	"strings"
	"testing"

	"winemu/internal/cpu"
)

// adcCarry is one way of delivering the incoming CF (cf 0 or 1).
type adcCarry struct {
	name   string
	pre    string // instructions before the op (on rbx, rdx)
	nPre   int
	set    func(c *cpu.CPU, cf uint64, sz uint8)
	only   int  // -1: both carries; else the only CF the state can give
	native bool // the ADC/SBB itself must run natively
}

func adcCarries() []adcCarry {
	pend := func(kind uint8) func(c *cpu.CPU, cf uint64, sz uint8) {
		return func(c *cpu.CPU, cf uint64, sz uint8) {
			c.Flags ^= cf ^ 1 // Flags' CF is the opposite: it must not be read
			switch kind {
			case cpu.LazyAdd:
				cpu.SetPending(c, kind, sz, ^uint64(0)*cf+(1-cf), 1)
			case cpu.LazySub:
				cpu.SetPending(c, kind, sz, 1-cf, 1)
			case cpu.LazyLogic:
				cpu.SetPending(c, kind, sz, 0x5a, 0xa5)
			default: // inc, dec: cf
				cpu.SetPending(c, kind, sz, 0x7f, cf)
			}
		}
	}
	regs := func(b1, d1, b0, d0 uint64) func(c *cpu.CPU, cf uint64, sz uint8) {
		return func(c *cpu.CPU, cf uint64, sz uint8) {
			if cf != 0 {
				c.R[3], c.R[2] = b1, d1
			} else {
				c.R[3], c.R[2] = b0, d0
			}
		}
	}
	flags := func(c *cpu.CPU, cf uint64, sz uint8) { c.Flags = c.Flags&^cpu.FlagCF | cf }
	return []adcCarry{
		{name: "flags", set: flags, only: -1, native: true},
		{name: "pending add", set: pend(cpu.LazyAdd), only: -1, native: true},
		{name: "pending sub", set: pend(cpu.LazySub), only: -1, native: true},
		{name: "pending logic", set: pend(cpu.LazyLogic), only: 0, native: true},
		{name: "pending inc", set: pend(cpu.LazyInc), only: -1, native: true},
		{name: "pending dec", set: pend(cpu.LazyDec), only: -1, native: true},
		{name: "pending shift", set: func(c *cpu.CPU, cf uint64, sz uint8) {
			cpu.SetPending(c, cpu.LazyShift, sz, 0x8000_0000_8000_8081, 4+cf)
		}, only: -1},
		{name: "cmp r64", pre: "48 39 d3", nPre: 1, set: regs(0, 1, 1, 0), only: -1, native: true},
		{name: "cmp r32, imm", pre: "83 fb 05", nPre: 1, set: regs(0xffffffff_00000004, 0, 5, 0), only: -1, native: true},
		{name: "cmp r8", pre: "38 d3", nPre: 1, set: regs(0xff00, 1, 0x1ff, 0xff00), only: -1, native: true},
		{name: "cmp r16", pre: "66 39 d3", nPre: 1, set: regs(0xff0000, 1, 0x1ffff, 0xff0000), only: -1, native: true},
		{name: "add r64", pre: "48 01 d3", nPre: 1, set: regs(^uint64(0), 1, 1, 1), only: -1, native: true},
		{name: "add r8", pre: "00 d3", nPre: 1, set: regs(0xff, 1, 0x1ff00, 0xff00), only: -1, native: true},
		{name: "test", pre: "48 85 d3", nPre: 1, set: regs(0, 0, ^uint64(0), ^uint64(0)), only: 0, native: true},
		{name: "inc r64", pre: "48 ff c3", nPre: 1, set: flags, only: -1, native: true},
		{name: "dec r32", pre: "ff cb", nPre: 1, set: flags, only: -1, native: true},
		{name: "pending sub, inc", pre: "48 ff c3", nPre: 1, set: pend(cpu.LazySub), only: -1, native: true},
		{name: "imul", pre: "48 0f af da", nPre: 1, set: regs(1<<63, 2, 1, 1), only: -1, native: true},
		{name: "adc", pre: "48 11 d3", nPre: 1, set: func(c *cpu.CPU, cf uint64, sz uint8) {
			c.Flags |= cpu.FlagCF
			c.R[3], c.R[2] = ^uint64(0)*cf, 0
		}, only: -1, native: true},
		{name: "sbb", pre: "19 d3", nPre: 1, set: func(c *cpu.CPU, cf uint64, sz uint8) {
			c.Flags |= cpu.FlagCF
			c.R[3], c.R[2] = 1-cf, 0 // 0 - 0 - 1 borrows, 1 - 0 - 1 does not
		}, only: -1, native: true},
		{name: "shl imm", pre: "48 c1 e3 01", nPre: 1, set: regs(1<<63, 0, 1, 0), only: -1},
	}
}

func adcBounds(sz uint8) []uint64 {
	if sz == 4 {
		return []uint64{0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0xfffffffe}
	}
	return []uint64{0, 1, 2, 0x7fffffff_ffffffff, 0x80000000_00000000, ^uint64(0), ^uint64(0) - 1}
}

// Every condition after the op: setcc r8b..r15b for cc 0..7 / 8..15; the
// second also cmovl, jb, cmovbe, jg.
func adcReaders() [2]string {
	var s [2]string
	for cc := range 16 {
		s[cc/8] += fmt.Sprintf("41 0f %02x %02x ", 0x90+cc, 0xc0+cc%8)
	}
	s[1] += "0f 4c d1 72 02 ff c2 48 0f 46 f1 7f 02 ff c6"
	return s
}

func TestJITAdcSbbQA(t *testing.T) {
	x := newExec(t, 64<<20)
	readers := adcReaders()
	carries := adcCarries()
	backgrounds := []uint64{0x202, 0x202 | 0x400 | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF}
	var cases, native, combos int
	seen := map[uint64]bool{} // arithmetic flag combinations after the op
	n := 0
	for _, sz := range []uint8{4, 8} {
		vals := adcBounds(sz)
		rex := ""
		if sz == 8 {
			rex = "48 "
		}
		for sub := 2; sub <= 3; sub++ {
			type form struct {
				code string
				a, b uint64
			}
			var forms []form
			for _, a := range vals {
				forms = append(forms, form{fmt.Sprintf("%s%02x c0", rex, sub<<3|1), a, a}) // op rax, rax
				for _, b := range vals {
					forms = append(forms, form{fmt.Sprintf("%s%02x c8", rex, sub<<3|1), a, b}) // op rax, rcx
					if sz == 4 || int64(b) == int64(int32(b)) {
						forms = append(forms, form{fmt.Sprintf("%s81 %02x %s", rex, 0xc0|sub<<3, le32(uint32(b))), a, b})
					}
					if int64(b)<<(64-8*sz)>>(64-8*sz) == int64(int8(b)) {
						forms = append(forms, form{fmt.Sprintf("%s83 %02x %02x", rex, 0xc0|sub<<3, uint8(b)), a, b})
					}
				}
			}
			for _, f := range forms {
				for _, cy := range carries {
					for cf := range uint64(2) {
						if cy.only >= 0 && uint64(cy.only) != cf {
							continue
						}
						n++
						if cpu.RaceOn && n%8 != 0 {
							continue
						}
						psz := []uint8{1, 2, 4, 8}[n%4]
						bg := backgrounds[(n/4)%2]
						set := func(c *cpu.CPU) {
							hi := uint64(0)
							if sz == 4 {
								hi = 0xdeadbeef_00000000 // 32-bit operands ignore, results clear the upper half
							}
							c.R[0], c.R[1] = f.a|hi, f.b|hi
							c.R[6] = 0x1111
							c.Flags = bg
							cy.set(c, cf, psz)
						}
						for ri, rd := range readers {
							code := cpu.Cat(hexBytes(cy.pre+" "+f.code+" "+rd), cpu.Stop())
							res, d := cpu.CompareDirect(t, x, code, set, 100, nil, n%5 == 0)
							if d != "" {
								t.Fatalf("%s: %s cf %d a %#x b %#x (pending size %d): %s", hexStr(code), cy.name, cf, f.a, f.b, psz, d)
							}
							cases++
							stopped := res.First.Reason == cpu.ExitUntranslated || res.First.Reason == cpu.ExitDeclined
							if !stopped || res.First.Op > cy.nPre {
								native++
							} else if cy.native {
								t.Fatalf("%s: %s: not native: %+v", hexStr(code), cy.name, res.First)
							}
							if ri == 0 && !strings.HasPrefix(cy.name, "pending") && n%16 == 0 { // the interpreter ignores a pending record
								if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
									t.Fatalf("%s: %s: checkjit:%s", hexStr(code), cy.name, d)
								}
							}
						}
						// the op alone, then an untranslated op: the state it leaves
						code := cpu.Cat(hexBytes(cy.pre+" "+f.code+" 48 87 ff"), cpu.Stop())
						ref := cpu.TMachine(t, cpu.EngineInterp, code, func(c *cpu.CPU) { set(c); cpu.MaterialisedFlags(c) })
						ref.Run(cy.nPre + 1)
						c, e, _ := exec(t, x, code, set, 100)
						if !cy.native {
							continue
						}
						if e.Reason != cpu.ExitUntranslated || e.Op != cy.nPre+1 {
							t.Fatalf("%s: %s: exit %+v", hexStr(code), cy.name, e)
						}
						if cpu.LazyKind(c) != cpu.LazyNone {
							t.Fatalf("%s: %s: a record of kind %d is pending after the op", hexStr(code), cy.name, cpu.LazyKind(c))
						}
						if c.Flags != ref.Flags || c.R != ref.R {
							t.Fatalf("%s: %s cf %d a %#x b %#x: Flags %#x want %#x, rax %#x want %#x", hexStr(code), cy.name, cf, f.a, f.b, c.Flags, ref.Flags, c.R[0], ref.R[0])
						}
						const arith = cpu.FlagCF | cpu.FlagPF | cpu.FlagAF | cpu.FlagZF | cpu.FlagSF | cpu.FlagOF
						if (c.Flags^bg)&^arith != 0 {
							t.Fatalf("%s: other bits of Flags changed: %#x from %#x", hexStr(code), c.Flags, bg)
						}
						if !seen[c.Flags&arith] {
							seen[c.Flags&arith] = true
							combos++
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases (%d native), %d arithmetic flag combinations read by all 16 conditions", cases, native, combos)
	if !cpu.RaceOn {
		// the truth tables of BE (CF, ZF), L (SF, OF) and LE (ZF, SF^OF) need these
		for _, w := range []uint64{0, cpu.FlagCF, cpu.FlagZF, cpu.FlagCF | cpu.FlagZF, cpu.FlagSF, cpu.FlagOF, cpu.FlagSF | cpu.FlagOF, cpu.FlagZF | cpu.FlagOF} {
			found := false
			for f := range seen {
				if f&(cpu.FlagCF|cpu.FlagZF|cpu.FlagSF|cpu.FlagOF) == w {
					found = true
				}
			}
			if !found {
				t.Errorf("no case with CF/ZF/SF/OF = %#x", w)
			}
		}
	}
}
