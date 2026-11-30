package cpu_test

// QA of J2e3: INC/DEC of memory that patches the code ahead in its own
// block (the watched code chunk is never in the store table: the op goes to
// Go, which kills the block) and of shared memory, under EngineJIT, the
// checker and directly.

import (
	"testing"

	"winemu/internal/cpu"
)

func TestJITQAIncDecMemCodeAndShared(t *testing.T) {
	x := newExec(t, 64<<20)
	x.SetCountMem(true)
	cases := []struct {
		name, code string
		set        func(c *cpu.CPU)
	}{
		// the imm32 of the mov that follows (RIP-relative, 1 byte past the inc)
		{"inc byte code", "fe 05 01 00 00 00 b8 ff 22 33 44 48 89 c3", nil},
		{"dec byte code", "fe 0d 01 00 00 00 b8 00 22 33 44 48 89 c3", nil},
		{"inc word code", "66 ff 05 01 00 00 00 b8 ff ff 33 44 48 89 c3", nil},
		{"dec dword code", "ff 0d 01 00 00 00 b8 00 00 00 00 48 89 c3", nil},
		{"inc qword code", "48 ff 05 02 00 00 00 48 b8 ff ff ff ff ff ff ff ff 48 89 c3", nil},
		// after a record of the block and after a shift by CL (run-time CF)
		{"sub; inc byte code; setb", "48 29 c8 fe 05 01 00 00 00 b8 7f 22 33 44 0f 92 c2 0f 90 c6", nil},
		{"shl cl; dec byte code; setb", "d3 e0 fe 0d 04 00 00 00 0f 92 c2 b8 80 22 33 44 0f 90 c6", nil},
		{"inc byte shared", "fe 43 08 0f 94 c2", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
		{"dec word shared", "66 ff 4b 08 0f 98 c2", func(c *cpu.CPU) { sharedSetup(c); c.R[3] = tShared }},
	}
	for _, tc := range cases {
		code := cpu.Cat(hexBytes(tc.code), cpu.Stop())
		for s := range int64(12) {
			setup := func(pending bool) func(c *cpu.CPU) {
				return func(c *cpu.CPU) {
					qaSetup(s, pending)(c)
					c.R[1] = uint64(s) * 3 // CL
					if tc.set != nil {
						tc.set(c)
					}
				}
			}
			set := setup(s%2 == 0)
			before := x.Stats().FastStores
			if _, d := cpu.CompareDirect(t, x, code, set, 100, warmData, false); d != "" {
				t.Fatalf("%s seed %d: direct: %s", tc.name, s, d)
			}
			if n := x.Stats().FastStores - before; n != 0 {
				t.Fatalf("%s seed %d: %d fast stores to code or shared memory", tc.name, s, n)
			}
			set = setup(false) // the reference of the engine comparisons reads Flags only
			if d := cpu.CompareEngineJIT(t, x, code, set, []int{100}); d != "" {
				t.Fatalf("%s seed %d: engine: %s", tc.name, s, d)
			}
			if d := cpu.CompareEngineJIT(t, x, code, set, []int{1, 1, 2, 100}); d != "" {
				t.Fatalf("%s seed %d: engine in slices: %s", tc.name, s, d)
			}
			if d := cpu.CompareCheckJIT(t, x, code, set, 100); d != "" {
				t.Fatalf("%s seed %d: checkjit: %s", tc.name, s, d)
			}
		}
	}
}
