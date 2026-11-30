//go:build darwin || linux

package tests

// Host signals, console control events and console input, end to end. The
// terminals are pseudo terminals of the tests' own.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"winemu/internal/ptytest"
)

// session is a running guest.
type session struct {
	t     *testing.T
	cmd   *exec.Cmd
	in    *os.File // what the guest reads (pipe) or the terminal is typed on
	lines chan string
	seen  []string
	done  chan error
	stats string
}

// shellScript plays the shell of a terminal session: it runs its arguments,
// shows the terminal settings afterwards and, with LEFT set, reads a line.
const shellScript = `trap : INT TERM
"$@"
c=$?
echo "stty $(stty -a | tr '\n;' '  ')"
if [ -n "$LEFT" ]; then IFS= read -r l; echo "left [$l]"; fi
exit $c`

// startGuest runs exe with standard input from a pipe or, with tty, from a
// terminal of its own, where a shell (the session leader) runs winemu.
func startGuest(t *testing.T, tty bool, exe string, args ...string) *session {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "testdata", "bin", exe))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s not built (run `make testbins`): %v", exe, err)
	}
	work := t.TempDir()
	s := &session{t: t, lines: make(chan string, 20000), done: make(chan error, 1), stats: filepath.Join(work, "jitstats")}
	argv := append([]string{winemuBin, "-prefix", filepath.Join(work, "prefix"), path}, args...)
	if tty {
		argv = append([]string{"/bin/sh", "-c", shellScript, "sh"}, argv...)
	}
	s.cmd = exec.Command(argv[0], argv[1:]...)
	s.cmd.Dir = work
	s.cmd.Env = append(os.Environ(), "WINEMU_JITSTATS="+s.stats)
	var stdin *os.File
	if tty {
		s.in, stdin = ptytest.Open(t)
		defer stdin.Close() // only the session has the terminal open
		ptytest.SetSize(t, s.in, 80, 25)
		s.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		go io.Copy(io.Discard, s.in) // the echo
	} else {
		if stdin, s.in, err = os.Pipe(); err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		t.Cleanup(func() { s.in.Close() })
		s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	out, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	s.cmd.Stdin, s.cmd.Stdout, s.cmd.Stderr = stdin, w, w
	err = s.cmd.Start()
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL) // ESRCH: ended
		out.Close()
	})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			s.lines <- strings.TrimRight(sc.Text(), "\r")
		}
		close(s.lines)
	}()
	go func() { s.done <- s.cmd.Wait() }()
	return s
}

// expect reads output lines until want.
func (s *session) expect(want string) {
	s.t.Helper()
	limit := time.After(30 * time.Second)
	for {
		select {
		case l, ok := <-s.lines:
			if !ok {
				s.t.Fatalf("the guest ended before %q; output %q", want, s.seen)
			}
			s.seen = append(s.seen, l)
			if l == want {
				return
			}
		case <-limit:
			s.t.Fatalf("no %q; output %q", want, s.seen)
		}
	}
}

func (s *session) signal(sig syscall.Signal) {
	s.t.Helper()
	if err := syscall.Kill(-s.cmd.Process.Pid, sig); err != nil { // with a terminal: the shell too
		s.t.Fatal(err)
	}
}

func (s *session) write(b string) {
	s.t.Helper()
	if _, err := s.in.WriteString(b); err != nil {
		s.t.Fatal(err)
	}
}

// exit waits for the end and checks the exit code and the rest of the
// output, and that the terminal has its settings back.
func (s *session) exit(code int, rest ...string) {
	s.t.Helper()
	select {
	case <-s.done:
	case <-time.After(30 * time.Second):
		for len(s.lines) > 0 {
			s.seen = append(s.seen, <-s.lines)
		}
		s.t.Fatalf("the guest did not end; output %q", s.seen)
	}
	n := len(s.seen)
	for l := range s.lines {
		if set, ok := strings.CutPrefix(l, "stty"); ok {
			for _, f := range []string{" icanon ", " echo ", " isig ", " icrnl "} {
				if !strings.Contains(set, f) {
					s.t.Errorf("the terminal is not restored: no%s", f)
				}
			}
			continue
		}
		s.seen = append(s.seen, l)
	}
	if got := s.cmd.ProcessState.ExitCode(); got != code {
		s.t.Errorf("exit code %d, want %d; output %q", got, code, s.seen)
	}
	if got := strings.Join(s.seen[n:], "\n"); rest != nil && got != strings.Join(rest, "\n") {
		s.t.Errorf("output %q, want %q", got, rest)
	}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" && os.Getenv("WINEMU_ENGINE") == "" {
		if _, err := os.Stat(s.stats); err != nil {
			s.t.Errorf("JIT statistics: %v", err)
		}
	}
}

const ctrlCExit = 0x3A // low byte of STATUS_CONTROL_C_EXIT

func TestSignalGoNotify(t *testing.T) {
	s := startGuest(t, false, "con_ctrl.exe", "notify", "x", "2")
	s.expect("x ready")
	s.signal(syscall.SIGINT)
	s.expect("x got interrupt")
	s.signal(syscall.SIGINT)
	s.exit(0, "x got interrupt")
	// SIGTERM and SIGHUP are CTRL_CLOSE, which Go reports as SIGTERM
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		s = startGuest(t, false, "con_ctrl.exe", "notify", "x")
		s.expect("x ready")
		s.signal(sig)
		s.exit(0, "x got terminated")
	}
}

func TestSignalGoServer(t *testing.T) {
	s := startGuest(t, false, "con_ctrl.exe", "server")
	s.expect("in request")
	s.signal(syscall.SIGINT)
	s.exit(0, "shutting down", `client got "done\n"`, "bye")
}

func TestSignalDefault(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		for _, g := range [][]string{{"con_ctrl.exe", "plain"}, {"con_input.exe", "none"}, {"con_input.exe", "busy"}, {"con_input.exe", "line"}} {
			s := startGuest(t, false, g[0], g[1:]...)
			if g[1] == "line" {
				s.expect("child") // blocked in a read of standard input
				time.Sleep(50 * time.Millisecond)
			} else {
				s.expect("ready")
			}
			s.signal(sig)
			s.exit(ctrlCExit, "")
		}
	}
}

func TestSignalHandlers(t *testing.T) {
	s := startGuest(t, false, "con_input.exe", "handlers")
	s.expect("ready")
	s.signal(syscall.SIGINT)
	s.exit(5, "first 0", "second 0", "stopped, ticks 1")
	s = startGuest(t, false, "con_input.exe", "handlers")
	s.expect("ready")
	s.signal(syscall.SIGTERM) // the process ends when its handlers have returned
	s.exit(ctrlCExit, "first 2", "second 2")
	s = startGuest(t, false, "con_input.exe", "signal")
	s.expect("ready")
	s.signal(syscall.SIGINT)
	s.exit(6, "signal 2")
	s = startGuest(t, false, "con_input.exe", "system")
	s.expect("ready")
	s.signal(syscall.SIGINT)
	s.exit(8, "first 0", "second 0", "stopped, ticks 1", "system 5")
	s = startGuest(t, false, "con_input.exe", "ignore")
	s.expect("ready")
	s.signal(syscall.SIGINT)
	s.exit(7, "done")
}

// Guests that do not react are ended by more signals.
func TestSignalForce(t *testing.T) {
	s := startGuest(t, false, "con_input.exe", "slow") // the handler hangs
	s.expect("ready")
	s.signal(syscall.SIGINT)
	s.expect("slow 0")
	time.Sleep(1200 * time.Millisecond)
	s.signal(syscall.SIGINT)
	s.exit(ctrlCExit, "")
	s = startGuest(t, false, "con_input.exe", "deny") // the handler says it was handled
	s.expect("ready")
	for range 2 {
		s.signal(syscall.SIGINT)
		s.expect("deny 0")
	}
	s.signal(syscall.SIGINT)
	s.exit(ctrlCExit)
	s = startGuest(t, false, "con_ctrl.exe", "stubborn")
	s.expect("ready")
	s.signal(syscall.SIGTERM) // CTRL_CLOSE: five seconds
	start := time.Now()
	s.exit(ctrlCExit, "")
	if d := time.Since(start); d < 4*time.Second || d > 9*time.Second {
		t.Errorf("ended after %v", d)
	}
	s = startGuest(t, false, "con_ctrl.exe", "stubborn")
	s.expect("ready")
	s.signal(syscall.SIGTERM)
	time.Sleep(100 * time.Millisecond)
	s.signal(syscall.SIGTERM)
	start = time.Now()
	s.exit(ctrlCExit, "")
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("ended after %v", d)
	}
}

func TestCtrlProcessGroups(t *testing.T) {
	s := startGuest(t, false, "con_ctrl.exe", "parent")
	s.exit(0, "own ready", "ready", "same ready", "parent got interrupt", "same got interrupt", "exit 0x0",
		"own got interrupt", "exit 0x0", "exit 0xc000013a")
}

// A thread runs on while another one waits for standard input.
func TestStdinBlocksOneThread(t *testing.T) {
	for _, tty := range []bool{false, true} {
		t.Run(fmt.Sprintf("tty=%v", tty), func(t *testing.T) {
			s := startGuest(t, tty, "con_ctrl.exe", "reader")
			s.expect("ready")
			for _, l := range []string{"one", "two", "drei €"} {
				time.Sleep(250 * time.Millisecond)
				s.write(l + "\n")
				s.expect(fmt.Sprintf("line %q ticks true", l))
			}
			if tty {
				s.write("\x04")
			} else {
				s.in.Close()
			}
			s.exit(0, "eof <nil>")
		})
	}
}

// What parent and children do not consume is left for each other, and for
// the program that reads the host pipe after winemu.
func TestStdinShared(t *testing.T) {
	var in, want strings.Builder
	for i := range 4 {
		p, c := fmt.Sprintf("PARENT%04d", i), fmt.Sprintf("CHILD%05d", i)
		if i == 3 {
			c += strings.Repeat("the rest\n", 9000) + "end"
		}
		in.WriteString(p + c)
		fmt.Fprintf(&want, "parent %d: %s\nchild %d: %s <nil>\n", i, p, i, c)
	}
	s := startGuest(t, false, "con_ctrl.exe", "share")
	go func() {
		// in pieces that end anywhere
		for rest := in.String(); len(rest) > 0; {
			n := min(7, len(rest))
			if len(rest) > 200 && len(rest) < 80000 {
				n = 4001
			}
			n = min(n, len(rest))
			s.in.WriteString(rest[:n])
			rest = rest[n:]
			time.Sleep(time.Millisecond)
		}
		s.in.Close()
	}()
	s.exit(0)
	if got := strings.Join(s.seen, "\n") + "\n"; got != want.String() {
		t.Errorf("output differs:\n%.400s\nwant\n%.400s", got, want.String())
	}
	// winemu, then a host program, on one pipe
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	path, _ := filepath.Abs("../testdata/bin/con_ctrl.exe")
	pw.WriteString("0123456789rest for the shell\n")
	pw.Close()
	run := func(name string, args ...string) string {
		t.Helper()
		c := exec.Command(name, args...)
		c.Stdin = pr
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := run(winemuBin, "-prefix", filepath.Join(t.TempDir(), "p"), path, "copy", "10"); got != "0123456789" {
		t.Errorf("guest read %q", got)
	}
	if got := run("cat"); got != "rest for the shell\n" {
		t.Errorf("host read %q", got)
	}
}

func TestConsoleKeys(t *testing.T) {
	s := startGuest(t, true, "con_input.exe", "keys")
	s.expect("ready")
	for _, k := range []struct{ in, want string }{
		{"a", "key 41 1e 0061 0"}, {"Z", "key 5a 2c 005a 10"}, {"\r", "key 0d 1c 000d 0"}, {"\x7f", "key 08 0e 0008 0"},
		{"\x1b[A", "key 26 48 0000 100"}, {"\x1b[1;5D", "key 25 4b 0000 108"}, {"\x1b[H", "key 24 47 0000 100"}, {"\x1b[6~", "key 22 51 0000 100"},
		{"\x1b[3~", "key 2e 53 0000 100"}, {"\x1bOP", "key 70 3b 0000 0"}, {"\x1b[24;2~", "key 7b 58 0000 10"}, {"\x1bx", "key 58 2d 0078 2"},
		{"\x1a", "key 5a 2c 001a 8"}, {"\x13", "key 53 1f 0013 8"}, {"\x1b", "key 1b 01 001b 0"}, {"€", "key 00 00 20ac 0"},
	} {
		s.write(k.in)
		s.expect(k.want)
	}
	s.write("😀")
	s.expect("key 00 00 d83d 0")
	s.expect("key 00 00 de00 0")
	ptytest.SetSize(t, s.in, 123, 45)
	s.expect("size 123x45")
	if canon, echo, _ := ptytest.Local(t, s.in); canon || echo {
		t.Error("the terminal is not raw")
	}
	s.write("q")
	s.exit(0)
	s = startGuest(t, true, "con_input.exe", "getch")
	s.expect("ready")
	s.write("a\x1b[A\x1b[1;5C\x1bOP\rq")
	s.exit(0, "61 e0 48 e0 74 0 3b d ")
}

// Ctrl+C on the terminal.
func TestConsoleCtrlC(t *testing.T) {
	s := startGuest(t, true, "con_input.exe", "keys") // raw, processed input
	s.expect("ready")
	s.write("\x03")
	s.exit(ctrlCExit)
	s = startGuest(t, true, "con_input.exe", "rawc") // without processed input it is a key
	s.expect("ready")
	s.write("\x03")
	s.expect("read 3")
	s.expect("ready")
	s.write("\x03") // a signal again
	s.exit(ctrlCExit)
	s = startGuest(t, true, "con_input.exe", "lines")
	s.expect("ready")
	time.Sleep(100 * time.Millisecond)
	s.write("\x03")
	s.expect("read 1 [] err 995 ticks 1")
	time.Sleep(100 * time.Millisecond)
	s.write("on\x7fk €\n")
	s.expect("read 1 [ok €] err 0 ticks 1")
	time.Sleep(100 * time.Millisecond)
	s.write("\x04")
	s.exit(0, "read 1 [] err 0 ticks 1")
	if !strings.Contains(strings.Join(s.seen, "\n"), "deny 0") {
		t.Errorf("the handler did not run: %q", s.seen)
	}
	// a forced end restores the terminal as well
	s = startGuest(t, true, "con_input.exe", "getch")
	s.expect("ready")
	for range 3 {
		s.signal(syscall.SIGINT)
	}
	s.exit(ctrlCExit)
}

// Keys a guest has only peeked at go to the next reader: a child, or the
// shell after winemu.
func TestConsoleTypeAheadKept(t *testing.T) {
	t.Setenv("LEFT", "1")
	s := startGuest(t, true, "con_input.exe", "peek", "10")
	s.expect("ready")
	s.write("abcde")
	s.expect("consumed a")
	time.Sleep(300 * time.Millisecond) // the guest ends
	s.write("\n")
	s.exit(0, "left [bcde]")
	t.Setenv("LEFT", "")
	s = startGuest(t, true, "con_input.exe", "peek", "10", "child")
	s.expect("ready")
	s.write("abcde")
	s.expect("child")
	s.write("f\x7fg\n")
	s.exit(0, "line [bcdeg]")
}

// SIGQUIT still writes a hang dump and the run goes on.
func TestSignalHangDumpGoesOn(t *testing.T) {
	s := startGuest(t, false, "con_ctrl.exe", "notify", "x")
	s.expect("x ready")
	s.signal(syscall.SIGQUIT)
	for !strings.HasPrefix(s.seen[len(s.seen)-1], "=== winemu hang dump") {
		select {
		case l, ok := <-s.lines:
			if !ok {
				t.Fatalf("output %q", s.seen)
			}
			s.seen = append(s.seen, l)
		case <-time.After(20 * time.Second):
			t.Fatal("no hang dump")
		}
	}
	s.signal(syscall.SIGINT)
	s.exit(0)
	if !strings.Contains(strings.Join(s.seen, "\n"), "x got interrupt") {
		t.Error("SIGINT after the dump")
	}
}
