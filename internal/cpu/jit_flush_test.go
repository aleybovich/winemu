package cpu_test

import (
	"testing"

	"winemu/internal/cpu"
)

// The flush counters (J7c): a flush of a space (here: a settings change,
// which flushes before the next block) makes every later translation of a
// block IP the flush dropped a re-translation, once per IP and flush; blocks
// first translated after it, and other spaces, are not counted.
func TestJITRetranslationCounter(t *testing.T) {
	x := newExec(t, 1<<20)
	withExecutor(t, x)
	var code []byte
	for i := range 3 { // three blocks at +0, +0x100, +0x200
		code = append(code, make([]byte, i*0x100-len(code))...)
		code = append(code, cpu.Cat(hexBytes("48 83 c0 01"), cpu.Stop())...)
	}
	c := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
	defer cpu.ReleaseCode(c.Mem)
	blocks := make([]*cpu.Block, 3)
	decode := func() {
		for i := range blocks {
			blocks[i] = cpu.NextBlock(c, cpu.TCode+uint64(i)*0x100) // in the block cache: a code write kills it
		}
	}
	decode()
	run := func(i int) { c.RIP = blocks[i].IP(); x.ExecBlock(c, blocks[i], 100) }
	want := func(step string, translated, retranslated, flushes, spaces, maxFlushes uint64) {
		t.Helper()
		st := x.Stats()
		if st.Translated != translated || st.Retranslated != retranslated || st.Flushes != flushes ||
			st.FlushSpaces != spaces || st.MaxSpaceFlushes != maxFlushes {
			t.Fatalf("%s: translated %d retranslated %d flushes %d flushSpaces %d maxSpaceFlushes %d; want %d %d %d %d %d",
				step, st.Translated, st.Retranslated, st.Flushes, st.FlushSpaces, st.MaxSpaceFlushes,
				translated, retranslated, flushes, spaces, maxFlushes)
		}
	}
	run(0)
	run(1)
	run(0)
	want("first translations", 2, 0, 0, 0, 0)
	x.SetCountMem(false) // flush before the next block: drops 0 and 1
	run(0)
	run(0)
	want("after flush 1", 3, 1, 1, 1, 1)
	run(2) // new code: not a re-translation
	run(1)
	want("rest after flush 1", 5, 2, 1, 1, 1)
	// a code write kills the three blocks (BlockDead): their next translations
	// are not re-translations, the flush's IPs were counted already (0, 1)
	// or were never dropped by a flush (2)
	c.Mem.Write(cpu.TCode, code[:4])
	if info, ok := x.SpaceInfo(c.Mem); !ok || info.Translations != 0 {
		t.Fatalf("after the code write: space info %+v %v", info, ok)
	}
	decode()
	run(0)
	run(1)
	run(2)
	want("after invalidation", 8, 2, 1, 1, 1)
	x.SetCountMem(false) // drops 0, 1, 2
	run(2)
	run(1)
	run(0)
	run(1)
	want("after flush 2", 11, 5, 2, 1, 2)

	// another space: its first flush counts it, its own IPs only
	d := cpu.TMachine(t, cpu.EngineJIT, code, func(*cpu.CPU) {})
	defer cpu.ReleaseCode(d.Mem)
	d.RIP = cpu.TCode
	b := cpu.DecodeBlock(d)
	x.ExecBlock(d, b, 100)
	want("other space", 12, 5, 2, 1, 2)
	x.SetCountMem(false)
	x.ExecBlock(d, b, 100)
	want("other space flushed", 13, 6, 3, 2, 2)
	if info, ok := x.SpaceInfo(d.Mem); !ok || info.Epoch != 1 {
		t.Fatalf("space info %+v %v", info, ok)
	}
}
