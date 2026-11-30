//go:build race

package cpu

// raceOn: the race detector makes the engines ~10x slower; the EngineJIT
// additions to the block tests (both, JITEngineFuzz) are scaled down so that
// the package stays within go test's default timeout.
const raceOn = true
