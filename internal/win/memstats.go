package win

// Memory diagnostics (WINEMU_MEMSTATS=<dir>): every 2 s a line per sample
// on stderr with the Go runtime's memory statistics and the footprint of
// every guest address space; a heap profile <dir>/heap-peak.pprof whenever
// the heap in use reaches a new high (by 5 %), <dir>/heap-<n>.pprof on
// SIGUSR1 (after a forced GC, so they show the live heap), and a last
// sample at exit. Address spaces are tracked through
// weak pointers, so a sample also shows whether exited processes are still
// reachable.

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"weak"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/mem"
)

type msEntry struct {
	m      weak.Pointer[mem.Memory]
	pid    uint32
	name   string
	exited atomic.Bool
}

var memStats struct {
	dir   string
	once  sync.Once
	mu    sync.Mutex
	procs []*msEntry
	t0    time.Time
	peak  uint64 // HeapInuse of the last peak profile
}

func init() { memStats.dir = os.Getenv("WINEMU_MEMSTATS") }

// memStatsRegister starts the reporter (once) and tracks e's address space.
// It returns the entry to mark at exit (nil: diagnostics off).
func memStatsRegister(e *Emu) *msEntry {
	if memStats.dir == "" {
		return nil
	}
	memStats.once.Do(func() {
		memStats.t0 = time.Now()
		go memStatsLoop()
	})
	en := &msEntry{m: weak.Make(e.Mem), pid: e.proc.pid, name: e.exeWin[strings.LastIndexByte(e.exeWin, '\\')+1:]}
	memStats.mu.Lock()
	memStats.procs = append(memStats.procs, en)
	memStats.mu.Unlock()
	return en
}

func memStatsLoop() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-tick.C:
			memStatsSample("tick")
		case <-sig:
			n++
			runtime.GC() // the sample and the profile show the live heap
			memStatsSample("signal")
			memStatsProfile(fmt.Sprintf("heap-%d.pprof", n))
		}
	}
}

// MemStatsFinal writes a last sample and profile (process exit).
func MemStatsFinal() {
	if memStats.dir == "" || memStats.t0.IsZero() {
		return
	}
	memStatsSample("exit")
	memStatsProfile("heap-exit.pprof")
}

func memStatsProfile(name string) {
	f, err := os.Create(filepath.Join(memStats.dir, name))
	if err != nil {
		fmt.Fprintln(os.Stderr, "memstats:", err)
		return
	}
	if err := pprof.Lookup("heap").WriteTo(f, 0); err != nil {
		fmt.Fprintln(os.Stderr, "memstats:", err)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "memstats:", err)
	}
}

func memStatsSample(why string) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	const MiB = 1 << 20
	var live, exitedLive int
	var chunks, l2 int64
	var per []string
	memStats.mu.Lock()
	for _, en := range memStats.procs {
		m := en.m.Value()
		if m == nil {
			continue
		}
		f := m.Footprint()
		live++
		chunks += f.Chunks
		l2 += f.L2Tables
		st := "run"
		if en.exited.Load() {
			exitedLive++
			st = "exited"
		}
		per = append(per, fmt.Sprintf("%s/%d/%s:%dM", en.name, en.pid, st, f.Bytes()/MiB))
	}
	total := len(memStats.procs)
	memStats.mu.Unlock()
	added, dropped, opBytes := cpu.BlockStats()
	an, ab := jit.ArenaTotals()
	fmt.Fprintf(os.Stderr, "memstats %s t=%.1f heapInuse=%dM heapIdle=%dM heapReleased=%dM heapSys=%dM stackInuse=%dM sys=%dM numGC=%d nextGC=%dM "+
		"spaces=%d/%d(exitedReachable=%d) privChunks=%dM l2=%dM sharedChunks=%dM blocks=%d-%d opBytes=%dM arenas=%d/%dM procs=%v\n",
		why, time.Since(memStats.t0).Seconds(), ms.HeapInuse/MiB, ms.HeapIdle/MiB, ms.HeapReleased/MiB, ms.HeapSys/MiB, ms.StackInuse/MiB, ms.Sys/MiB, ms.NumGC, ms.NextGC/MiB,
		live, total, exitedLive, chunks*mem.ChunkSize/MiB, l2*8<<16/MiB, mem.SharedChunks()*mem.ChunkSize/MiB, added, dropped, opBytes/MiB, an, ab/MiB, per)
	memStats.mu.Lock()
	peak := ms.HeapInuse > memStats.peak+memStats.peak/20
	if peak {
		memStats.peak = ms.HeapInuse
	}
	memStats.mu.Unlock()
	if peak && why == "tick" {
		memStatsProfile("heap-peak.pprof")
	}
}
