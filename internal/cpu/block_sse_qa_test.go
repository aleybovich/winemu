package cpu

// QA of the SSE move/logic block kinds (J8a): an exhaustive single-instruction
// differential of the 0F-map opcodes of block_ops_sse.go and their
// neighbours x prefixes x REX x ModRM forms x effective addresses, under the
// reference, the block engine, the checker and (when registered) the JIT,
// plus the exact set of encodings the block decoder may accept (everything
// else must stay a fallback).

import (
	"bytes"
	"math/rand"
	"testing"

	"winemu/internal/mem"
)

// sseQAWant is the kind the block decoder must give opcode opc (0F map) with
// mandatory prefix pf (pNone, p66, pF3, pF2), REX.W irrelevant, register or
// memory form: written from the claims of J8a, independently of decodeSSE.
func sseQAWant(opc uint8, pf int, isMem bool) OpKind {
	full := func(store bool) OpKind {
		switch {
		case !isMem:
			return KindSseMovRR
		case store:
			return KindSseStore
		}
		return KindSseLoad
	}
	switch opc {
	case 0x10, 0x11:
		if pf == pNone || pf == p66 {
			return full(opc == 0x11)
		}
		if !isMem {
			return KindSseMovLowRR
		}
		return full(opc == 0x11)
	case 0x28, 0x29:
		if pf == pNone || pf == p66 {
			return full(opc == 0x29)
		}
	case 0x6F, 0x7F:
		if pf == p66 || pf == pF3 {
			return full(opc == 0x7F)
		}
	case 0x6E:
		if pf == p66 {
			if isMem {
				return KindSseLoad
			}
			return KindSseMovGX
		}
	case 0x7E:
		switch pf {
		case p66:
			if isMem {
				return KindSseStore
			}
			return KindSseMovXG
		case pF3:
			if isMem {
				return KindSseLoad
			}
			return KindSseMovqRR
		}
	case 0xD6:
		if pf == p66 {
			if isMem {
				return KindSseStore
			}
			return KindSseMovqRR
		}
	case 0x54, 0x55, 0x56, 0x57:
		if pf == pNone || pf == p66 {
			if isMem { // J8b
				return KindSseLogicM
			}
			return KindSseLogicRR
		}
	case 0xDB, 0xDF, 0xEB, 0xEF:
		if pf == p66 {
			if isMem { // J8b
				return KindSseLogicM
			}
			return KindSseLogicRR
		}
	case 0xFE: // PADDD (J8b)
		if pf == p66 {
			return KindSseInt
		}
	}
	return KindFallback
}

type sseQAOut struct {
	outcome
	mxcsr uint32
	next  []byte // the chunk after tData, when mapped
}

func sseQARun(c *CPU, jit bool) (o sseQAOut) {
	if jit {
		o.outcome = runJITOutcome(c, 100)
	} else {
		o.outcome = runOutcome(c, 100)
	}
	o.mxcsr = c.MXCSR
	if c.Mem.Valid(tData + mem.ChunkSize) {
		o.next = c.Mem.ReadBytes(tData+mem.ChunkSize, mem.ChunkSize)
	}
	return o
}

func sseQADiff(a, b sseQAOut) string {
	s := diffOutcome(a.outcome, b.outcome)
	if a.mxcsr != b.mxcsr {
		s += " MXCSR"
	}
	if !bytes.Equal(a.next, b.next) {
		s += " next chunk"
	}
	return s
}

func TestSseQAExhaustive(t *testing.T) {
	opcodes := []uint8{0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x28, 0x29, 0x2B,
		0x54, 0x55, 0x56, 0x57, 0x6E, 0x6F, 0x7E, 0x7F, 0xD6, 0xDB, 0xDF, 0xEB, 0xEF, 0xE7, 0xFE}
	prefixes := [][]byte{nil, {0x66}, {0xF3}, {0xF2}, {0x66, 0xF3}, {0xF3, 0x66}, {0xF2, 0xF3}, {0xF3, 0xF2}, {0x66, 0xF2},
		{0x67}, {0x67, 0x66}, {0xF0}, {0xF0, 0x66}, {0x66, 0xF0}, {0x64}, {0x65, 0x66}, {0xF3, 0x65}, {0x2E, 0x66}}
	rexes := []uint8{0, 0x48, 0x44, 0x41, 0x4D}
	if testing.Short() || raceOn {
		rexes = []uint8{0, 0x4D}
	}
	type ea struct {
		name string
		a    uint64
		two  bool // map the chunk after tData
	}
	eas := []ea{
		{"mid", tData + 0x100, false},
		{"last 16", tData + 0xFFF0, false},
		{"16 straddles into unmapped", tData + 0xFFF1, false},
		{"8 straddles into unmapped", tData + 0xFFF9, false},
		{"4 straddles into unmapped", tData + 0xFFFD, false},
		{"16 straddles two chunks", tData + 0xFFF1, true},
		{"4 straddles two chunks", tData + 0xFFFD, true},
		{"code page", tCode + 0x800, false},
		{"unmapped", tData + 0x20000, false},
	}
	type form struct {
		tail  []byte
		isMem bool
		all   bool // every effective address (else the first only)
	}
	forms := []form{
		{[]byte{0xC1}, false, false},
		{[]byte{0xDB}, false, false},                        // reg == rm
		{[]byte{0x43, 0x08}, true, true},                    // [rbx+8]
		{[]byte{0x04, 0xCB}, true, false},                   // [rbx+rcx*8]
		{[]byte{0x05, 0x00, 0x20, 0x00, 0x00}, true, false}, // [rip+0x2000]: the code chunk
	}
	fails, cases := 0, 0
	for _, opc := range opcodes {
		for _, pfx := range prefixes {
			pf, plain := pNone, true
			for _, p := range pfx {
				switch p {
				case 0x66:
					if pf == pNone {
						pf = p66
					}
				case 0xF3:
					pf = pF3
				case 0xF2:
					pf = pF2
				case 0x67, 0xF0:
					plain = false
				}
			}
			for _, rex := range rexes {
				for _, f := range forms {
					instr := append([]byte{}, pfx...)
					if rex != 0 {
						instr = append(instr, rex)
					}
					instr = append(append(instr, 0x0F, opc), f.tail...)
					// twice: the second run finds the tables the first filled
					code := cat(instr, instr, []byte{0x48, 0x89, 0xC2}, stop())
					want := KindFallback
					if plain {
						want = sseQAWant(opc, pf, f.isMem)
					}
					if b := tMachine(t, EngineBlock, code, nil).decodeBlock(tCode); b == nil || b.Op(0).Kind != want {
						t.Errorf("% x: decoded as %v, want %v", instr, b.Op(0).Kind, want)
						fails++
					}
					n := 1
					switch {
					case rex != 0 && rex != 0x4D: // the other REX bytes: decoding only
						n = 0
					case f.all:
						n = len(eas)
					}
					for _, e := range eas[:n] {
						cases++
						setup := func(c *CPU) {
							if e.two {
								if _, err := c.Mem.Map(tData+mem.ChunkSize, mem.ChunkSize, mem.PageReadWrite, mem.MemPrivate, "data2"); err != nil {
									t.Fatal(err)
								}
							}
							r := rand.New(rand.NewSource(int64(opc)<<8 | int64(rex)))
							for i := range c.R {
								if i != RSP {
									c.R[i] = r.Uint64()
								}
							}
							for i := range c.X {
								r.Read(c.X[i][:])
							}
							c.R[RBX], c.R[11], c.R[RCX] = e.a-8, e.a-8, 1
							for _, p := range pfx {
								switch p {
								case 0x64:
									c.FSBase = 0x10
									c.R[RBX], c.R[11] = e.a-0x18, e.a-0x18
								case 0x65:
									c.GSBase = 0x20
									c.R[RBX], c.R[11] = e.a-0x28, e.a-0x28
								}
							}
							var fill [0x200]byte
							r.Read(fill[:])
							c.Mem.Write(tData+0x80, fill[:])
							c.Mem.Write(tData+0xFF00, fill[:0x100])
							c.Mem.Write(tCode+0x2000, fill[:0x40])
						}
						ref := sseQARun(tMachine(t, EngineInterp, code, setup), false)
						engines := []Engine{EngineBlock, EngineCheck}
						if rex != 0 { // the checker on the plain encodings only (cost)
							engines = engines[:1]
						}
						for _, eng := range engines {
							if d := sseQADiff(ref, sseQARun(tMachine(t, eng, code, setup), false)); d != "" {
								t.Errorf("% x at %s (engine %v): ref/new differ:%s", instr, e.name, eng, d)
								fails++
							}
						}
						if jitEngine != nil && !raceOn {
							if d := sseQADiff(ref, sseQARun(tMachine(t, EngineJIT, code, setup), true)); d != "" {
								t.Errorf("% x at %s (engine jit): ref/new differ:%s", instr, e.name, d)
								fails++
							}
						}
						if fails > 20 {
							t.Fatal("too many failures")
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases, jit %v", cases, jitEngine != nil)
}
