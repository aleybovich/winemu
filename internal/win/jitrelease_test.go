package win

import (
	"testing"

	"winemu/internal/cpu"
)

type releaseExec struct{}

func (releaseExec) ExecBlock(*cpu.CPU, *cpu.Block, int) cpu.BlockExit {
	return cpu.BlockExit{Reason: cpu.ExitDeclined}
}

type releaseSpace struct{ released int }

func (*releaseSpace) BlockDead(*cpu.Block) {}
func (s *releaseSpace) Release()           { s.released++ }

// Process exit releases the executors' code caches of the process's address
// space (docs/jit.md).
func TestEndProcessReleasesCodeCache(t *testing.T) {
	h := newTestEmu(t)
	b := sibling(t, h)
	sp := &releaseSpace{}
	cpu.SetExecSpace(b.E.Mem, releaseExec{}, sp)
	b.E.endProcess(0)
	if sp.released != 1 || cpu.ExecSpaceOf(b.E.Mem, releaseExec{}) != nil {
		t.Fatalf("space released %d times, still registered: %v", sp.released, cpu.ExecSpaceOf(b.E.Mem, releaseExec{}) != nil)
	}
}
