// Command winemu runs 64-bit Windows console programs on macOS and Linux.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"

	"winemu/internal/cpu"
	"winemu/internal/jit"
	"winemu/internal/win"
)

const version = "0.2.0"

func usage() {
	fmt.Fprintf(os.Stderr, `winemu %s - run 64-bit Windows console programs

Usage:
  winemu [options] program.exe [arguments...]

Options:
`, version)
	flag.PrintDefaults()
	fmt.Fprintf(os.Stderr, `
The virtual Windows environment ("prefix") lives in ~/.winemu by default:
  C:\  -> <prefix>/drive_c
  Z:\  -> your Mac's root directory (/)
Native DLLs are searched next to the .exe and in <prefix>/drive_c/windows/system32.

WINEMU_ENGINE selects the execution engine: jit (native translation; the
default on Apple Silicon Macs), block (the default elsewhere), interp,
check or checkjit (debugging).
`)
}

// selectEngine returns the engine for the WINEMU_ENGINE value s: the one it
// names; for "" (unset) the JIT where the host can run it, else the block
// engine; for any other value the block engine and false.
func selectEngine(s string, jitAvailable bool) (cpu.Engine, bool) {
	if s == "" {
		if jitAvailable {
			return cpu.EngineJIT, true
		}
		return cpu.EngineBlock, true
	}
	return cpu.ParseEngine(s)
}

func main() {
	// The native translator runs under the default engine where available,
	// WINEMU_ENGINE=jit and, checked against the reference,
	// WINEMU_ENGINE=checkjit.
	engineName := os.Getenv("WINEMU_ENGINE")
	engine, ok := selectEngine(engineName, jit.Available)
	if !ok {
		fmt.Fprintf(os.Stderr, "winemu: unknown WINEMU_ENGINE %q, using block\n", engineName)
	}
	if (engine == cpu.EngineJIT || engine == cpu.EngineCheckJIT) && jit.Available {
		if _, err := jit.Enable(); err != nil {
			fmt.Fprintln(os.Stderr, "winemu: jit:", err)
			if engineName == "" {
				engine = cpu.EngineBlock
			}
		} else {
			jit.EnableCache() // WINEMU_JITCACHE=1: persistent translation templates
		}
	}
	cpu.DefaultEngine = engine
	prefix := flag.String("prefix", os.Getenv("WINEMU_PREFIX"), "virtual environment directory (default ~/.winemu)")
	trace := flag.Bool("trace", false, "log every Windows API call to stderr")
	lenient := flag.Bool("lenient", false, "make unimplemented APIs return 0 instead of stopping")
	verbose := flag.Bool("v", false, "verbose diagnostics")
	showVersion := flag.Bool("version", false, "print version and exit")
	cmdline := flag.String("cmdline", "", "raw Windows command line (used for child processes)")
	cwd := flag.String("cwd", "", "initial Windows current directory")
	flag.Usage = usage
	flag.Parse()
	if *showVersion {
		fmt.Printf("winemu %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}
	if flag.NArg() < 1 {
		usage()
		os.Exit(2)
	}
	exe := flag.Arg(0)
	if _, err := os.Stat(exe); err != nil && filepath.Ext(exe) == "" {
		if _, err2 := os.Stat(exe + ".exe"); err2 == nil {
			exe += ".exe"
		}
	}
	// GOGC=200 unless the GOGC variable says otherwise: the heap may grow to
	// 3x the live heap (mostly guest memory); GOGC=100 lowers the peak by a
	// third and costs start-up time.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(200)
	}
	var env []string
	if v := os.Getenv("WINEMU_CHILD_ENV"); v != "" {
		if b, err := base64.StdEncoding.DecodeString(v); err == nil {
			env = strings.Split(string(b), "\x00")
		}
		os.Unsetenv("WINEMU_CHILD_ENV")
	}
	e := win.New(win.Options{Prefix: *prefix, Trace: *trace, Lenient: *lenient, Verbose: *verbose,
		CmdLine: *cmdline, Cwd: *cwd, Env: env})

	// restore the terminal if interrupted
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		s := <-sig
		e.Interrupted()
		saveJITCache()   // safe while guest threads translate
		appendJITStats() // counters only (atomics): also for a run that is stopped
		if s == os.Interrupt {
			os.Exit(0xC000013A & 0xFF)
		}
		os.Exit(1)
	}()

	// SIGQUIT / SIGINFO / WINEMU_HANGDUMP: dump the guest threads and go on
	e.EnableHangDump()

	code, err := e.Run(exe, flag.Args()[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "winemu: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	win.MemStatsFinal()
	saveJITCache()
	appendJITStats()
	os.Exit(code)
}

// appendJITStats appends the JIT executor's counters to the file
// WINEMU_JITSTATS names, at most once per process (a normal exit, or a
// SIGINT / SIGTERM).
var appendJITStats = sync.OnceFunc(func() {
	if p := os.Getenv("WINEMU_JITSTATS"); p != "" {
		if err := jit.AppendStats(p); err != nil {
			fmt.Fprintln(os.Stderr, "winemu: jit stats:", err)
		}
	}
})

// saveJITCache writes the persistent translation templates
// (WINEMU_JITCACHE=1) when the run made new ones: at a normal exit and on
// SIGINT / SIGTERM (the second caller waits for the first and finds nothing
// new).
func saveJITCache() {
	if err := jit.SaveCache(); err != nil {
		fmt.Fprintln(os.Stderr, "winemu:", err)
	}
}
