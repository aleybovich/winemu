package cpu

import (
	"fmt"
	"math/rand"
	"testing"
)

// EngineJITDiff is CompareEngineJIT with the executor already registered
// (withExecutor / RegisterBlockExecutor by the caller): it writes no global,
// so several goroutines may call it at once, each with machines of its own.
func EngineJITDiff(t testing.TB, code []byte, setup func(c *CPU), budgets []int) string {
	ref := tMachine(t, EngineInterp, code, setup)
	got := tMachine(t, EngineJIT, code, setup)
	defer ReleaseCode(got.Mem)
	ref.flags()
	got.flags()
	for i, n := range budgets {
		a, b := runOutcome(ref, n), runOutcome(got, n)
		if d := diffOutcome(a, b); d != "" {
			return fmt.Sprintf("slice %d of %v: reference/jit differ:%s", i, budgets, d)
		}
		if a.panicked != "" {
			break
		}
	}
	return ""
}

// BlockFuzzCase returns the case of the block fuzz generator for seed: its code and
// setup (nil code: a time-dependent case, skipped).
func BlockFuzzCase(seed int64) (code []byte, setup func(c *CPU)) {
	r := rand.New(rand.NewSource(seed))
	code = fuzzCode(r)
	s := r.Int63()
	if timeDependent(code) {
		return nil, nil
	}
	return code, fuzzSetup(s)
}

// EngineDiffOne runs code for one slice of n instructions on the reference
// and on engine eng (EngineJIT, EngineCheckJIT: with the registered
// executor) and returns their difference ("": none).
func EngineDiffOne(t testing.TB, eng Engine, code []byte, setup func(c *CPU), n int) string {
	ref := tMachine(t, EngineInterp, code, setup)
	got := tMachine(t, eng, code, setup)
	defer ReleaseCode(got.Mem)
	ref.flags()
	got.flags()
	return diffOutcome(runOutcome(ref, n), runOutcome(got, n))
}

// EngineEnd runs code for one slice of n instructions on engine eng and
// returns how it ended: what it panicked with ("": nothing; "fault": a
// *mem.Fault at addr), and whether it reached its stop.
func EngineEnd(t testing.TB, eng Engine, code []byte, setup func(c *CPU), n int) (panicked string, addr uint64, stopped bool) {
	c := tMachine(t, eng, code, setup)
	defer ReleaseCode(c.Mem)
	c.flags()
	o := runOutcome(c, n)
	return o.panicked, o.faultAddr, o.stopped
}
