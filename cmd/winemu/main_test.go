package main

import (
	"testing"

	"winemu/internal/cpu"
)

func TestSelectEngine(t *testing.T) {
	for _, tc := range []struct {
		s    string
		jit  bool
		want cpu.Engine
		ok   bool
	}{
		{"", true, cpu.EngineJIT, true},
		{"", false, cpu.EngineBlock, true},
		{"block", true, cpu.EngineBlock, true},
		{"block", false, cpu.EngineBlock, true},
		{"interp", true, cpu.EngineInterp, true},
		{"interp", false, cpu.EngineInterp, true},
		{"check", true, cpu.EngineCheck, true},
		{"check", false, cpu.EngineCheck, true},
		{"jit", true, cpu.EngineJIT, true},
		{"jit", false, cpu.EngineJIT, true},
		{"checkjit", true, cpu.EngineCheckJIT, true},
		{"checkjit", false, cpu.EngineCheckJIT, true},
		{"JIT", true, cpu.EngineBlock, false},
		{" jit", true, cpu.EngineBlock, false},
		{"bogus", true, cpu.EngineBlock, false},
		{"bogus", false, cpu.EngineBlock, false},
	} {
		if got, ok := selectEngine(tc.s, tc.jit); got != tc.want || ok != tc.ok {
			t.Errorf("selectEngine(%q, %v) = %v, %v; want %v, %v", tc.s, tc.jit, got, ok, tc.want, tc.ok)
		}
	}
}
