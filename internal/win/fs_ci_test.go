package win

import (
	"os"
	"path/filepath"
	"testing"
)

// Missing names in a case-insensitive directory skip the listing
// (missingInCIDir) but must resolve exactly as the full walk, including
// entries that only strings.EqualFold (U+017F, U+212A) relates to the name.
func TestResolveCaseInsensitiveDirMissing(t *testing.T) {
	root := t.TempDir()
	if caseSensitive(t, root) {
		t.Skip("needs a case-insensitive filesystem (TMPDIR)")
	}
	for _, n := range []string{"Base", "ſ_one", "K_two", "miſK"} {
		if err := os.WriteFile(filepath.Join(root, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	resolveCase(filepath.Join(root, "absent")) // lists root: records it as case-insensitive
	st, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := dirIDOf(st); !func() bool { _, ok := ciDirs.Load(id); return ok }() {
		t.Fatalf("root not recorded as case-insensitive")
	}
	for _, q := range []string{"absent", "base", "BASE", "S_ONE", "s_one", "K_TWO", "k_two", "MISK", "misk", "nos", "x/y", "base/z"} {
		h := filepath.Join(root, q)
		if got, want := resolveCase(h), resolveCaseWalk(h); got != want {
			t.Errorf("resolveCase(%s) = %s, want %s", q, got, want)
		}
	}
	if !missingInCIDir(root, st, "absent") || missingInCIDir(root, st, "S_ONE") || missingInCIDir(root, st, "é") {
		t.Errorf("missingInCIDir answers wrong")
	}
}

// A case-sensitive directory is never recorded.
func TestResolveCaseSensitiveDirNotRecorded(t *testing.T) {
	root := t.TempDir()
	if !caseSensitive(t, root) {
		t.Skip("needs a case-sensitive filesystem (TMPDIR)")
	}
	for _, n := range []string{"a", "A", "b"} {
		if err := os.WriteFile(filepath.Join(root, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	resolveCase(filepath.Join(root, "absent"))
	st, _ := os.Stat(root)
	if missingInCIDir(root, st, "absent") {
		t.Fatalf("case-sensitive directory treated as case-insensitive")
	}
	if got := resolveCase(filepath.Join(root, "B")); got != filepath.Join(root, "b") {
		t.Fatalf("resolveCase(B) = %s", got)
	}
}

// Adversarial names (QA): entries and queries with non-ASCII case pairs,
// special foldings and combining sequences, in a recorded directory. Every
// resolution matches the full walk; a non-ASCII or s/k-heavy name never
// takes the shortcut on the listing's behalf.
func TestResolveCaseInsensitiveDirAdversarial(t *testing.T) {
	root := t.TempDir()
	if caseSensitive(t, root) {
		t.Skip("needs a case-insensitive filesystem (TMPDIR)")
	}
	ents := []string{"Plain", "Éclair", "straße", "İstanbul", "e\u0301t", "\u212Aelvin", "ma\u017Fk", "ſſſſ", "Kiss", "ǅungla", "ΣΊΣΥΦΟΣ"}
	for _, n := range ents {
		if err := os.WriteFile(filepath.Join(root, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(root, "Sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "ſk"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	qs := []string{"plain", "PLAIN", "éclair", "ÉCLAIR", "eclair", "STRASSE", "STRAẞE", "straSSe", "istanbul", "i\u0307stanbul", "ISTANBUL",
		"ét", "ÉT", "E\u0301T", "kelvin", "KELVIN", "Kelvin", "mask", "MASK", "maSk", "ssss", "SSSS", "sSsS", "kiss", "KISS", "\u212Ai\u017F\u017F",
		"ǆungla", "Ǆungla", "σίσυφος", "σίσυφοσ", "missing", "MISSING.sks", "skskskSK",
		"sub/sk", "SUB/SK", "sub/Sk", "Sub/\u017FK", "sub/ks", "sub/missing", "nosub/sk", "plain/x"}
	for round := range 2 { // second round: listings cached, directories recorded
		for _, q := range qs {
			h := filepath.Join(root, q)
			if got, want := resolveCase(h), resolveCaseWalk(h); got != want {
				t.Errorf("round %d: resolveCase(%q) = %q, want %q", round, q, got, want)
			}
		}
		// a change invalidates the cached listing: the shortcut is all that is left
		if err := os.WriteFile(filepath.Join(root, "touch"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "touch"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"éclair", "STRAẞE", "ǆungla", "e\u0301t", "skskskSK", "ssss", "kelvin", "mask", "plain"} {
		if missingInCIDir(root, st, q) {
			t.Errorf("missingInCIDir(%q) = true", q)
		}
	}
	other := t.TempDir() // never listed: not recorded, no shortcut
	if st, err = os.Stat(other); err != nil || missingInCIDir(other, st, "absent") {
		t.Errorf("shortcut taken for a directory that was never recorded (%v)", err)
	}
}
