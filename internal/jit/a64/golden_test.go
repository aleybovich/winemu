package a64

import (
	"bufio"
	"debug/macho"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Regenerate the golden table from the system assembler with
//
//	go test ./internal/jit/a64 -run TestAssembler -update
var update = flag.Bool("update", false, "rewrite testdata/golden.txt from the assembler output")

const goldenPath = "testdata/golden.txt"

// The golden file has one line per case: hex words separated by ',', a tab,
// and the assembler source with lines joined by " | ".

func readGolden(t *testing.T) map[string][]uint32 {
	t.Helper()
	f, err := os.Open(goldenPath)
	if err != nil {
		t.Fatalf("golden table: %v (regenerate with -run TestAssembler -update)", err)
	}
	defer f.Close()
	g := map[string][]uint32{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		words, key, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			t.Fatalf("golden: bad line %q", sc.Text())
		}
		var ws []uint32
		for h := range strings.SplitSeq(words, ",") {
			var w uint32
			if _, err := fmt.Sscanf(h, "%08x", &w); err != nil {
				t.Fatalf("golden: bad word %q in %q", h, sc.Text())
			}
			ws = append(ws, w)
		}
		g[key] = ws
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return g
}

func encode(c encCase) ([]uint32, error) {
	var a Asm
	c.emit(&a)
	w, err := a.Finish()
	return append([]uint32(nil), w...), err
}

func hexWords(ws []uint32) string {
	s := make([]string, len(ws))
	for i, w := range ws {
		s[i] = fmt.Sprintf("%08x", w)
	}
	return strings.Join(s, ",")
}

// TestEncodings compares every case with the checked-in golden table, which
// was produced by the system assembler (see TestAssembler).
func TestEncodings(t *testing.T) {
	g := readGolden(t)
	cases := buildCases()
	seen := map[string]bool{}
	for _, c := range cases {
		k := goldenKey(c.asm)
		if seen[k] {
			t.Errorf("duplicate case %q", k)
		}
		seen[k] = true
		want, ok := g[k]
		if !ok {
			t.Errorf("%s: not in golden table (regenerate with -run TestAssembler -update)", k)
			continue
		}
		got, err := encode(c)
		if err != nil {
			t.Errorf("%s: %v", k, err)
			continue
		}
		if hexWords(got) != hexWords(want) {
			t.Errorf("%s: got %s, want %s", k, hexWords(got), hexWords(want))
		}
	}
	if len(g) != len(seen) {
		t.Errorf("golden table has %d entries, cases %d (stale; regenerate)", len(g), len(seen))
	}
	t.Logf("%d cases checked against the golden table", len(cases))
}

// TestAssembler assembles every case with clang and compares the words with
// the encoder and with the golden table. It is skipped when clang is not
// installed.
func TestAssembler(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		if *update {
			t.Fatal("-update needs clang")
		}
		t.Skip("clang not found: assembler cross-check skipped (golden table still checked by TestEncodings)")
	}
	cases := buildCases()
	dir := t.TempDir()
	var src strings.Builder
	for _, c := range cases {
		// A zero word (UDF #0, never produced by the encoder) separates cases.
		src.WriteString(c.asm + "\n.long 0\n")
	}
	srcPath, objPath := filepath.Join(dir, "cases.s"), filepath.Join(dir, "cases.o")
	if err := os.WriteFile(srcPath, []byte(src.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(clang, "-target", "arm64-apple-macos", "-c", srcPath, "-o", objPath).CombinedOutput()
	if err != nil {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	if len(out) != 0 {
		t.Logf("clang output:\n%s", out)
	}
	words := textWords(t, objPath)
	var chunks [][]uint32
	cur := []uint32{}
	for _, w := range words {
		if w == 0 {
			chunks = append(chunks, cur)
			cur = []uint32{}
			continue
		}
		cur = append(cur, w)
	}
	if len(chunks) != len(cases) {
		t.Fatalf("assembler produced %d cases, want %d", len(chunks), len(cases))
	}
	g := map[string][]uint32{}
	if !*update {
		g = readGolden(t)
	}
	var lines []string
	for i, c := range cases {
		k := goldenKey(c.asm)
		want := chunks[i]
		lines = append(lines, hexWords(want)+"\t"+k)
		got, err := encode(c)
		switch {
		case err != nil:
			t.Errorf("%s: %v", k, err)
		case hexWords(got) != hexWords(want):
			t.Errorf("%s: encoder %s, clang %s", k, hexWords(got), hexWords(want))
		}
		if !*update && hexWords(g[k]) != hexWords(want) {
			t.Errorf("%s: golden %s, clang %s (regenerate with -update)", k, hexWords(g[k]), hexWords(want))
		}
	}
	if *update {
		if err := os.WriteFile(goldenPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ver, _ := exec.Command(clang, "--version").Output()
	first, _, _ := strings.Cut(string(ver), "\n")
	t.Logf("%d cases (%d instructions) cross-checked against %s", len(cases), len(words)-len(cases), first)
}

// textWords returns the __text section of a Mach-O object as words and fails
// when the assembler left relocations (an unresolved label).
func textWords(t *testing.T, path string) []uint32 {
	t.Helper()
	f, err := macho.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := f.Section("__text")
	if s == nil {
		t.Fatal("no __text section")
	}
	if len(s.Relocs) != 0 {
		t.Fatalf("__text has %d relocations", len(s.Relocs))
	}
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	ws := make([]uint32, len(data)/4)
	for i := range ws {
		ws[i] = binary.LittleEndian.Uint32(data[4*i:])
	}
	return ws
}
