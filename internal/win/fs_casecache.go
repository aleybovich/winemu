package win

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Case-insensitive host path resolution with a directory-listing cache.
//
// resolveCase maps a host path to an existing path that matches it
// case-insensitively (the first match in directory order wins, an exact
// match always wins). Paths that exist exactly cost one lstat, as before.
// For other paths the parent directory is resolved recursively and its
// listing is taken from dirCache instead of walking every component from
// the root and re-reading the parent directory.
//
// Staleness: the cache is shared by all processes (goroutines) and never
// told about changes, whether made by winemu or by anyone else. Instead each
// use re-stats the directory and trusts the cached listing only if the
// directory's change time (st_ctime, which unlike the mtime cannot be set
// back by tools that restore timestamps) is unchanged and the listing was
// taken clearly after that time (more than the timestamp granularity later), so a
// change in the same timestamp tick as the listing cannot go unnoticed. A
// case-corrected match is lstat-ed before it is returned. The cache only
// avoids syscalls; it never yields a path the old full walk would not.

type dirListing struct {
	mtime  time.Time
	listed time.Time
	names  []string // directory order (sorted), as os.ReadDir returns them
}

var dirCache = struct {
	sync.Mutex
	m map[string]*dirListing
}{m: map[string]*dirListing{}}

// dirCacheMax bounds the cache; it is simply dropped when full.
const dirCacheMax = 4096

// mtimeSlack is how long after a directory's modification time a listing
// must have been taken to be trusted: generous for filesystems with whole-
// second (or 2 s) timestamps, small for sub-second ones (coarse kernel clock).
func mtimeSlack(mtime time.Time) time.Duration {
	if mtime.Nanosecond() == 0 {
		return 2 * time.Second
	}
	return 100 * time.Millisecond
}

// changeTime is st's inode change time, or its mtime where there is none.
func changeTime(st os.FileInfo) time.Time {
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s != nil {
		return statusChangeTime(s)
	}
	return st.ModTime()
}

// listDir returns the names in directory d, whose stat result is st.
func listDir(d string, st os.FileInfo) ([]string, bool) {
	mt := changeTime(st)
	dirCache.Lock()
	l := dirCache.m[d]
	dirCache.Unlock()
	if l != nil && l.mtime.Equal(mt) && l.listed.Sub(mt) > mtimeSlack(mt) {
		return l.names, true
	}
	listed := time.Now()
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil, false
	}
	names := make([]string, len(ents))
	for i, en := range ents {
		names[i] = en.Name()
	}
	dirCache.Lock()
	if len(dirCache.m) >= dirCacheMax {
		clear(dirCache.m)
	}
	dirCache.m[d] = &dirListing{mtime: mt, listed: listed, names: names}
	dirCache.Unlock()
	noteCaseInsensitive(d, st, names)
	return names, true
}

// Case-insensitive directories (APFS and HFS+ by default): there a failed
// lstat of a name already shows that no entry differs from it only in ASCII
// case, so a missing name need not be looked up in a fresh listing. The
// property is recorded per directory inode once a listing proves it: an
// entry whose ASCII-case-swapped name is not in the listing but lstat-s to
// the same file. Only on macOS, where case sensitivity belongs to the
// volume: where it is a directory attribute (ext4 casefold) a record could
// outlive its directory and describe a new one with the same inode number.
type dirID struct{ dev, ino uint64 }

var ciDirs sync.Map // dirID -> struct{}

func dirIDOf(st os.FileInfo) (dirID, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s == nil {
		return dirID{}, false
	}
	return dirID{uint64(s.Dev), uint64(s.Ino)}, true
}

func swapASCIICase(n string) string {
	b := []byte(n)
	for i, c := range b {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// noteCaseInsensitive records d (stat st, listing names) as case-insensitive
// when a listed name proves it.
func noteCaseInsensitive(d string, st os.FileInfo, names []string) {
	id, ok := dirIDOf(st)
	if !ok || runtime.GOOS != "darwin" {
		return
	}
	if _, known := ciDirs.Load(id); known {
		return
	}
	for _, n := range names {
		sw := swapASCIICase(n)
		if sw == n {
			continue
		}
		if slices.Contains(names, sw) {
			return // both spellings are separate entries: case-sensitive
		}
		a, err1 := os.Lstat(filepath.Join(d, n))
		b, err2 := os.Lstat(filepath.Join(d, sw))
		if err1 == nil && err2 == nil && os.SameFile(a, b) {
			ciDirs.Store(id, struct{}{})
		}
		return
	}
}

// missingInCIDir reports whether d (stat st) is known case-insensitive and
// has no entry that strings.EqualFold-matches base. For an ASCII base the
// only EqualFold variants beyond ASCII case are U+017F (s) and U+212A (k),
// which the file system may not fold; every spelling with those at the s/k
// positions is lstat-ed too. Any lstat that does not fail with "not exist"
// answers false (the caller then reads the listing as before).
func missingInCIDir(d string, st os.FileInfo, base string) bool {
	id, ok := dirIDOf(st)
	if !ok {
		return false
	}
	if _, ci := ciDirs.Load(id); !ci {
		return false
	}
	var sk []int
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c >= 0x80 {
			return false
		}
		if c|0x20 == 's' || c|0x20 == 'k' {
			sk = append(sk, i)
		}
	}
	if len(sk) > 3 {
		return false
	}
	for mask := 0; mask < 1<<len(sk); mask++ {
		var b strings.Builder
		prev := 0
		for j, i := range sk {
			if mask&(1<<j) == 0 {
				continue
			}
			b.WriteString(base[prev:i])
			if base[i]|0x20 == 's' {
				b.WriteString("\u017f")
			} else {
				b.WriteString("\u212a")
			}
			prev = i + 1
		}
		b.WriteString(base[prev:])
		if _, err := os.Lstat(filepath.Join(d, b.String())); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

// forgetDir drops d's cached listing (after a case-corrected match vanished).
func forgetDir(d string) {
	dirCache.Lock()
	delete(dirCache.m, d)
	dirCache.Unlock()
}

// resolveCase finds an existing path matching h case-insensitively; if there
// is none it returns the longest resolvable prefix with the rest of h
// appended unchanged.
func resolveCase(h string) string {
	if _, err := os.Lstat(h); err == nil {
		return h
	}
	return resolveMissing(filepath.Clean(h))
}

func lstatOK(p string) bool { _, err := os.Lstat(p); return err == nil }

// resolveMissing resolves h, which does not exist with exactly this case.
func resolveMissing(h string) string {
	dir, base := filepath.Dir(h), filepath.Base(h)
	if dir == h || base == "" {
		return h
	}
	st, err := os.Stat(dir)
	if err != nil {
		if _, lerr := os.Lstat(dir); lerr == nil {
			return h // exists (e.g. a dangling link) but cannot be listed
		}
		dir = resolveMissing(dir)
		if st, err = os.Stat(dir); err != nil {
			return filepath.Join(dir, base)
		}
		if p := filepath.Join(dir, base); lstatOK(p) { // exact case wins under the corrected parent too
			return p
		}
	}
	if missingInCIDir(dir, st, base) {
		return filepath.Join(dir, base)
	}
	for range 2 {
		names, ok := listDir(dir, st)
		if !ok {
			break
		}
		match := ""
		for _, n := range names {
			if strings.EqualFold(n, base) {
				match = n
				break
			}
		}
		if match == "" {
			break
		}
		if match != base { // base itself is missing, so match == base means stale
			if p := filepath.Join(dir, match); lstatOK(p) {
				return p
			}
		}
		forgetDir(dir) // stale listing: re-read once
		if st, err = os.Stat(dir); err != nil {
			break
		}
	}
	return filepath.Join(dir, base)
}
