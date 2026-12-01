package jit

// Persistent translation templates: the template store's second, immutable
// tier, a file of an earlier run mapped read-only (plan-jit.md I2;
// docs/jit.md "Persistent templates").
//
// A template is valid in another address space because its key holds
// everything the translator read and its code is position-independent
// (template.go). It is valid in another RUN for the same reason, provided
// the translator and the layouts are the same: the file's identity is a
// SHA-256 over the contents of the running executable, the format version,
// GOOS/GOARCH and the executor's ExitLayout and cpu.CPULayout, and a file is
// used only by the identity that wrote it (its name and its header carry
// it). Any rebuild is another identity.
//
// File (little-endian; all offsets from the start of the file):
//
//	header   80 bytes: magic[8] version u32 headerSize u32 identity[32]
//	         records u64 indexOff u64 fileSize u64 indexCRC u32 headerCRC u32
//	records  from 80, each a multiple of 8 bytes:
//	         recLen u32, crc u32, keyLen u32, codeLen u32, entry u32,
//	         chain u32, exits u32, targets u32, the key, the code, the exit
//	         records (12 bytes each: off u32 op u16 retired u16 link u16
//	         kind u8 bits u8), the link targets (u64 each), zero padding
//	index    at indexOff to the end of the file, 24 bytes per record:
//	         hash u64 (FNV-1a 64 of the key), offset u64, age u32, zero u32;
//	         sorted by hash, then offset
//
// Every checksum is CRC32-C: the header's over its first 76 bytes, the
// index's over the index, a record's over the record but its crc field.
//
// Reading. open checks the header and the whole index (checksums, identity,
// sizes, order, every offset inside the record area). A lookup searches the
// index for the key's hash and, for each record of that hash, checks the
// record's bounds and its checksum, then compares the WHOLE key; a match is
// decoded into a template (the key and the code alias the mapping, the exit
// records and targets are copied) after a structural check of everything
// install and ExecBlock index with. So nothing of a record is used before its
// checksum held, in every run and for every install. Any failure fails the
// tier: the lookup is a miss, the tier is off for the rest of the run, the
// file is deleted (when it is still the mapped one) and nothing was
// installed. The mapping itself stays (a template handed out a moment ago
// may still be copied from it) until the process ends.
//
// Writing never touches a file in place: the new file is written to a
// temporary file created with O_EXCL and mode 0600 in the same directory and
// renamed over the name. It holds the records of the mapped file that still
// pass their checks and are not too old, and the templates of the memory
// store whose key the mapped file does not have. Two instances writing at
// once leave the file of the one that renamed last; a mapping of a replaced
// or unlinked file stays valid (the inode lives while it is mapped).
//
// Ageing. Every run translates some blocks no other run will (a time slice
// ends at any instruction, and the block decoded from there has an address
// of its own; docs/jit.md), so a file that kept everything would grow for
// ever. A record's age is the number of rewrites in a row whose run did not
// hit it: a rewrite sets the age of the records hit in its run to 0 and adds
// 1 to the others', and leaves out those that reach tplMaxAge. The ages are
// those of the mapped file plus this run's hits, so a run that writes more
// than once (checkpoints) ages a record once. A run that does not rewrite
// ages nothing; needRewrite says when it must rewrite although it has little
// new, so that its hits are not lost.
//
// Trust. The directory must be a directory (not a symbolic link) of mode
// exactly 0700 owned by the effective user; the file is opened with
// O_NOFOLLOW and must be a regular file of mode exactly 0600 owned by the
// effective user. Otherwise the cache is ignored for the run: nothing is
// read, written or deleted. This keeps other users out. It is NOT protection
// against the same user (or root): whoever can write the file can write
// native code that this process will run, exactly as they could replace the
// executable; the checksums detect corruption, not tampering. Truncating the
// mapped file in place (which winemu never does) would fault the process.
//
// Concurrency inside the process: the mapping and the index are read-only
// and shared by all spaces without a lock; the hit marks are atomic bits.
// tplDisk.wmu serialises the writers (checkpoint, exit, signal); a writer
// takes each shard's mutex of the memory store only to copy the shard's
// queue of template pointers (templates are immutable), and does all hashing
// and file I/O without any store lock.

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"winemu/internal/cpu"
)

const (
	tplFileMagic   = "WEMUJTPL"
	tplFileVersion = 4 // 2: ages in the index; 3: the same layout, templates with the paged-table probe; 4: the probe is the executor's (translate.go emitWay)
	tplHdrSize     = 80
	tplRecHdrSize  = 32
	tplIdxSize     = 24
	tplExitSize    = 12

	// DefaultCacheFileBytes is the default cap of a template file.
	DefaultCacheFileBytes = 512 << 20
	// CacheReuseBytes is the cap of the memory store while a template file
	// is in use (EnableCache): a cold run must be able to keep everything it
	// translates until it is written.
	CacheReuseBytes = 256 << 20

	tplCheckpointEvery = 60 * time.Second // a checkpoint is due at most this often,
	tplCheckpointMin   = 5000             // and only with this many templates stored since the last write

	tplRewriteDiv = 100 // a mapped file is rewritten at exit only for at least records/tplRewriteDiv new or endangered templates (needRewrite)
	tplMaxAge     = 4   // a record is dropped by the tplMaxAge-th rewrite in a row whose run did not hit it

	tplFileKeep = 30 * 24 * time.Hour // files of other identities are deleted when older
	tplTempKeep = 24 * time.Hour      // and the temporary files left by a killed writer
)

var tplCRC = crc32.MakeTable(crc32.Castagnoli)

var errTplFile = errors.New("jit: template file")

func tplBad(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errTplFile, fmt.Sprintf(format, args...))
}

// CacheConfig configures the persistent tier of an executor's template store
// (Executor.OpenCache).
type CacheConfig struct {
	Dir      string // the directory of the template files
	MaxBytes int64  // cap of the file written; 0: DefaultCacheFileBytes
	Exe      string // the file whose contents identify the translator; "": os.Executable()
}

// CacheInfo describes the persistent tier of an executor (tests,
// measurements).
type CacheInfo struct {
	Path     string        // the template file of this identity; "": no tier
	Loaded   bool          // a mapped file is in use now
	Records  int           // records of the file mapped at open
	Bytes    int64         // its size
	Hits     uint64        // templates handed out from the file
	Misses   uint64        // lookups the file did not answer
	Writes   uint64        // files written
	Failures uint64        // integrity failures (each turned the tier off)
	Aged     uint64        // records the last write left out for their age
	HashTime time.Duration // computing the identity (hashing the executable)
	OpenTime time.Duration // opening, mapping and checking the file
	LastSave time.Duration // the last write
}

// fnv64 is FNV-1a: the index's hash. It is fixed (the memory store's maphash
// has a seed per run); a collision costs a key comparison, never a wrong hit.
func fnv64(b []byte) uint64 {
	h := uint64(14695981039346656037)
	for _, c := range b {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return h
}

// cacheIdentity is the identity of the translator: what must be equal for a
// stored translation to be the one this process would make of the same key.
func cacheIdentity(exe string, l ExitLayout, lay *cpu.CPULayout) (id [32]byte, err error) {
	f, err := os.Open(exe)
	if err != nil {
		return id, err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	if err = errors.Join(err, f.Close()); err != nil {
		return id, err
	}
	fmt.Fprintf(h, "\x00winemu jit templates v%d %s/%s\x00%#v\x00%#v", tplFileVersion, runtime.GOOS, runtime.GOARCH, l, *lay)
	h.Sum(id[:0])
	return id, nil
}

// tplFileName is the name of the template file of identity id.
func tplFileName(id [32]byte) string { return hex.EncodeToString(id[:8]) + ".tpl" }

// isTplName reports whether name is a template file's name, and isTplTemp
// whether it is a writer's temporary file.
func isTplName(name string) bool {
	return len(name) == 20 && name[16:] == ".tpl" && isLowerHex(name[:16])
}

func isTplTemp(name string) bool {
	const mid = ".tpl.tmp-"
	if len(name) <= 16+len(mid) || name[16:16+len(mid)] != mid || !isLowerHex(name[:16]) {
		return false
	}
	for _, c := range []byte(name[16+len(mid):]) {
		if (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// tplFile is a mapped template file that passed the checks of open.
type tplFile struct {
	data     []byte          // the mapping
	recEnd   uint64          // end of the record area = start of the index
	nrec     int             //
	hit      []atomic.Uint32 // one bit per index entry: handed out in this run
	info     os.FileInfo     // of the mapped file (fail deletes the path only while it is this file)
	unmapped bool            // close was called (tests)
}

func (f *tplFile) idxHash(i int) uint64 {
	return binary.LittleEndian.Uint64(f.data[f.recEnd+uint64(i)*tplIdxSize:])
}

func (f *tplFile) idxOff(i int) uint64 {
	return binary.LittleEndian.Uint64(f.data[f.recEnd+uint64(i)*tplIdxSize+8:])
}

// age is the age of the record of index entry i: the rewrites in a row
// (before this run) whose run did not hit it.
func (f *tplFile) age(i int) uint32 {
	return binary.LittleEndian.Uint32(f.data[f.recEnd+uint64(i)*tplIdxSize+16:])
}

// parseTplFile checks the header and the index of data against id.
func parseTplFile(data []byte, id [32]byte) (*tplFile, error) {
	le := binary.LittleEndian
	if len(data) < tplHdrSize {
		return nil, tplBad("%d bytes: shorter than a header", len(data))
	}
	if string(data[:8]) != tplFileMagic || le.Uint32(data[8:]) != tplFileVersion || le.Uint32(data[12:]) != tplHdrSize {
		return nil, tplBad("not a version %d template file", tplFileVersion)
	}
	if crc32.Checksum(data[:76], tplCRC) != le.Uint32(data[76:]) {
		return nil, tplBad("header checksum")
	}
	if !bytes.Equal(data[16:48], id[:]) {
		return nil, tplBad("written by another build")
	}
	nrec, indexOff, size := le.Uint64(data[48:]), le.Uint64(data[56:]), le.Uint64(data[64:])
	if size != uint64(len(data)) || indexOff < tplHdrSize || indexOff > size || indexOff%8 != 0 ||
		(size-indexOff)%tplIdxSize != 0 || nrec != (size-indexOff)/tplIdxSize {
		return nil, tplBad("size %d, index at %d, %d records: inconsistent with %d bytes", size, indexOff, nrec, len(data))
	}
	if crc32.Checksum(data[indexOff:], tplCRC) != le.Uint32(data[72:]) {
		return nil, tplBad("index checksum")
	}
	f := &tplFile{data: data, recEnd: indexOff, nrec: int(nrec)}
	var prevH, prevO uint64
	for i := range f.nrec {
		h, o := f.idxHash(i), f.idxOff(i)
		if o < tplHdrSize || o%8 != 0 || o > indexOff-tplRecHdrSize { // indexOff >= tplHdrSize > tplRecHdrSize
			return nil, tplBad("index entry %d: record at %d outside the records", i, o)
		}
		if i > 0 && (h < prevH || h == prevH && o <= prevO) {
			return nil, tplBad("index entry %d out of order", i)
		}
		if f.age(i) >= tplMaxAge || le.Uint32(data[indexOff+uint64(i)*tplIdxSize+20:]) != 0 {
			return nil, tplBad("index entry %d: age %d", i, f.age(i))
		}
		prevH, prevO = h, o
	}
	f.hit = make([]atomic.Uint32, (f.nrec+31)/32)
	return f, nil
}

// tplRec is a record of a mapped file whose bounds were checked.
type tplRec struct {
	raw                                             []byte // the whole record
	keyLen, codeLen, entry, chain, nExits, nTargets uint32
}

func (r *tplRec) key() []byte { return r.raw[tplRecHdrSize : tplRecHdrSize+r.keyLen] }

// tplRecLen is the length of a record with these parts.
func tplRecLen(keyLen, codeLen, nExits, nTargets uint64) uint64 {
	return (tplRecHdrSize + keyLen + codeLen + tplExitSize*nExits + 8*nTargets + 7) &^ 7
}

// record returns the record at off (an offset of the index) after checking
// that it lies in the record area and that its lengths add up, and, with
// sum, its checksum.
func (f *tplFile) record(off uint64, sum bool) (r tplRec, err error) {
	le := binary.LittleEndian
	if off < tplHdrSize || off > f.recEnd || f.recEnd-off < tplRecHdrSize {
		return r, tplBad("record at %d outside the records", off)
	}
	h := f.data[off : off+tplRecHdrSize]
	n := uint64(le.Uint32(h))
	r.keyLen, r.codeLen, r.entry, r.chain, r.nExits, r.nTargets = le.Uint32(h[8:]), le.Uint32(h[12:]), le.Uint32(h[16:]), le.Uint32(h[20:]), le.Uint32(h[24:]), le.Uint32(h[28:])
	if n > f.recEnd-off || n != tplRecLen(uint64(r.keyLen), uint64(r.codeLen), uint64(r.nExits), uint64(r.nTargets)) {
		return r, tplBad("record at %d: length %d inconsistent", off, n)
	}
	r.raw = f.data[off : off+n : off+n]
	if sum && crc32.Update(crc32.Checksum(r.raw[:4], tplCRC), tplCRC, r.raw[8:]) != le.Uint32(r.raw[4:]) {
		return r, tplBad("record at %d: checksum", off)
	}
	return r, nil
}

// template decodes r (checksum checked) after checking everything install,
// space.exitAt and ExecBlock rely on: the entries and every exit inside the
// code, the exits sorted, every link index one of the targets, the packed
// reasons in range.
func (r *tplRec) template() (*template, error) {
	le := binary.LittleEndian
	if r.codeLen == 0 || r.codeLen%4 != 0 || r.entry >= r.codeLen || r.chain >= r.codeLen || r.entry%4 != 0 || r.chain%4 != 0 || r.nTargets >= uint32(noLink) {
		return nil, tplBad("record: code %d entry %d chain %d targets %d", r.codeLen, r.entry, r.chain, r.nTargets)
	}
	t := &template{blob: r.raw[tplRecHdrSize : tplRecHdrSize+r.keyLen+r.codeLen], keyLen: r.keyLen, entry: r.entry, chain: r.chain}
	p := r.raw[tplRecHdrSize+r.keyLen+r.codeLen:]
	t.exits = make([]exitRec, r.nExits)
	links := uint32(0)
	for i := range t.exits {
		e := exitRec{off: le.Uint32(p), op: le.Uint16(p[4:]), retired: le.Uint16(p[6:]), link: le.Uint16(p[8:]), kind: cpu.OpKind(p[10]), bits: p[11]}
		p = p[tplExitSize:]
		if e.off >= r.codeLen || e.off%4 != 0 || i > 0 && e.off <= t.exits[i-1].off || e.native() == ExitReasonNone || e.reason() > cpu.ExitBudget ||
			e.link != noLink && uint32(e.link) >= r.nTargets {
			return nil, tplBad("record: exit %d %+v", i, e)
		}
		if e.link != noLink {
			links++
		}
		t.exits[i] = e
	}
	if links != r.nTargets {
		return nil, tplBad("record: %d linkable exits, %d targets", links, r.nTargets)
	}
	if r.nTargets != 0 {
		t.targets = make([]uint64, r.nTargets)
		for i := range t.targets {
			t.targets[i] = le.Uint64(p[8*i:])
		}
	}
	return t, nil
}

// search returns the first index entry whose hash is >= h.
func (f *tplFile) search(h uint64) int {
	lo, hi := 0, f.nrec
	for lo < hi {
		if m := int(uint(lo+hi) >> 1); f.idxHash(m) < h {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo
}

// find returns the template of key and its index entry; nil: the file has
// none. An error is an integrity failure.
func (f *tplFile) find(key []byte) (*template, int, error) {
	h := fnv64(key)
	for i := f.search(h); i < f.nrec && f.idxHash(i) == h; i++ {
		r, err := f.record(f.idxOff(i), true)
		if err != nil {
			return nil, 0, err
		}
		if bytes.Equal(r.key(), key) {
			t, err := r.template()
			return t, i, err
		}
	}
	return nil, 0, nil
}

// has reports whether the file has a record of key (bounds checked, no
// checksum: the writer checks every record it copies).
func (f *tplFile) has(key []byte) (bool, error) {
	h := fnv64(key)
	for i := f.search(h); i < f.nrec && f.idxHash(i) == h; i++ {
		r, err := f.record(f.idxOff(i), false)
		if err != nil {
			return false, err
		}
		if bytes.Equal(r.key(), key) {
			return true, nil
		}
	}
	return false, nil
}

func (f *tplFile) markHit(i int)     { f.hit[i>>5].Or(1 << (i & 31)) }
func (f *tplFile) wasHit(i int) bool { return f.hit[i>>5].Load()&(1<<(i&31)) != 0 }
func (f *tplFile) sameAs(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && f.info != nil && os.SameFile(fi, f.info)
}

// tplDisk is the persistent tier of a template store.
type tplDisk struct {
	dir, path string
	id        [32]byte
	maxBytes  int64

	f atomic.Pointer[tplFile] // the mapped file; nil: none (none found, or failed)

	records                        int   // of the file mapped at open
	bytes                          int64 //
	hits, misses, writes, failures atomic.Uint64
	hashTime, openTime             time.Duration

	lastSave atomic.Int64 // duration of the last write, ns

	aged atomic.Uint64 // records the last write left out for their age

	wmu        sync.Mutex // one writer at a time; guards the fields below
	lastWrite  time.Time  // of the last write (or the open)
	lastStored uint64     // tplStore.stored at the last write
	partial    bool       // the last write was a checkpoint: the file knows only a part of this run's hits
}

var tplTempSeq atomic.Uint64

// openTplDisk opens the persistent tier in cfg.Dir for the identity id. An
// error means the cache is ignored (not trusted, not supported): nothing was
// read and nothing will be written. A file that is missing is no error (the
// tier starts empty), and neither is one that fails its checks: it is
// deleted and counted, and the tier starts empty.
func openTplDisk(cfg CacheConfig, id [32]byte, now time.Time) (*tplDisk, error) {
	if cfg.Dir == "" {
		return nil, errors.New("jit: template cache: no directory")
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultCacheFileBytes
	}
	d := &tplDisk{dir: cfg.Dir, path: filepath.Join(cfg.Dir, tplFileName(id)), id: id, maxBytes: cfg.MaxBytes, lastWrite: now}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("jit: template cache: %w", err)
	}
	di, err := os.Lstat(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("jit: template cache: %w", err)
	}
	if err := tplTrusted(di, true); err != nil {
		return nil, fmt.Errorf("jit: template cache: directory %s: %w", cfg.Dir, err)
	}
	t0 := time.Now()
	fh, err := tplOpenNoFollow(d.path)
	if errors.Is(err, os.ErrNotExist) {
		d.sweep(now)
		return d, nil
	}
	if err != nil {
		return nil, fmt.Errorf("jit: template cache: %w", err)
	}
	defer fh.Close() // read-only; the mapping outlives the descriptor
	fi, err := fh.Stat()
	if err != nil {
		return nil, fmt.Errorf("jit: template cache: %w", err)
	}
	if err := tplTrusted(fi, false); err != nil {
		return nil, fmt.Errorf("jit: template cache: file %s: %w", d.path, err)
	}
	f, err := mapTplFile(fh, fi, id)
	if err != nil {
		if !errors.Is(err, errTplFile) { // the mapping failed: not the file's fault
			return nil, fmt.Errorf("jit: template cache: %w", err)
		}
		d.failures.Add(1)
		if li, lerr := os.Lstat(d.path); lerr == nil && os.SameFile(li, fi) {
			os.Remove(d.path) // best effort: a file left behind fails again and is replaced by the next write
		}
		warnOnce(&warn.cache, "winemu: jit: template cache %s: %v; deleted, starting empty\n", d.path, err)
	} else {
		d.f.Store(f)
		d.records, d.bytes = f.nrec, int64(len(f.data))
		if now.Sub(fi.ModTime()) > tplTempKeep { // in use: keep it from other builds' sweeps
			os.Chtimes(d.path, now, now) // best effort
		}
	}
	d.openTime = time.Since(t0)
	d.sweep(now)
	return d, nil
}

// mapTplFile maps fh and checks it. An error wrapping errTplFile is the
// file's (nothing stays mapped).
func mapTplFile(fh *os.File, fi os.FileInfo, id [32]byte) (*tplFile, error) {
	size := fi.Size()
	if size < tplHdrSize {
		return nil, tplBad("%d bytes: shorter than a header", size)
	}
	if int64(int(size)) != size {
		return nil, tplBad("%d bytes: too large to map", size)
	}
	data, err := tplMap(fh, int(size))
	if err != nil {
		return nil, err
	}
	f, err := parseTplFile(data, id)
	if err != nil {
		return nil, errors.Join(err, tplUnmap(data))
	}
	f.info = fi
	return f, nil
}

// sweep deletes the template files of other identities not modified for
// tplFileKeep and writers' temporary files older than tplTempKeep. Only
// regular files whose names have the form of ours are touched.
func (d *tplDisk) sweep(now time.Time) {
	ents, err := os.ReadDir(d.dir)
	if err != nil {
		return
	}
	own := filepath.Base(d.path)
	for _, e := range ents {
		name := e.Name()
		keep := time.Duration(0)
		switch {
		case isTplName(name) && name != own:
			keep = tplFileKeep
		case isTplTemp(name):
			keep = tplTempKeep
		default:
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > keep {
			os.Remove(filepath.Join(d.dir, name)) // best effort: the next open tries again
		}
	}
}

// fail records an integrity failure of f: the tier is off for the rest of
// the run and the file is deleted (when the name still holds f).
func (d *tplDisk) fail(f *tplFile, err error) {
	if !d.f.CompareAndSwap(f, nil) {
		return
	}
	d.failures.Add(1)
	if f.sameAs(d.path) {
		os.Remove(d.path) // best effort, as in openTplDisk
	}
	warnOnce(&warn.cache, "winemu: jit: template cache %s: %v; deleted, not used for the rest of this run\n", d.path, err)
}

// get returns the template of key from the mapped file; nil: none.
func (d *tplDisk) get(key []byte) *template {
	f := d.f.Load()
	if f == nil {
		return nil
	}
	t, i, err := f.find(key)
	if err != nil {
		d.fail(f, err)
		t = nil
	}
	if t == nil {
		d.misses.Add(1)
		return nil
	}
	f.markHit(i)
	d.hits.Add(1)
	return t
}

// appendTplRecord appends t as a record.
func appendTplRecord(dst []byte, t *template) []byte {
	le := binary.LittleEndian
	at := len(dst)
	n := tplRecLen(uint64(t.keyLen), uint64(len(t.blob))-uint64(t.keyLen), uint64(len(t.exits)), uint64(len(t.targets)))
	dst = le.AppendUint32(dst, uint32(n))
	dst = le.AppendUint32(dst, 0)
	dst = le.AppendUint32(dst, t.keyLen)
	dst = le.AppendUint32(dst, uint32(len(t.blob))-t.keyLen)
	dst = le.AppendUint32(dst, t.entry)
	dst = le.AppendUint32(dst, t.chain)
	dst = le.AppendUint32(dst, uint32(len(t.exits)))
	dst = le.AppendUint32(dst, uint32(len(t.targets)))
	dst = append(dst, t.blob...)
	for i := range t.exits {
		e := &t.exits[i]
		dst = le.AppendUint32(dst, e.off)
		dst = le.AppendUint16(dst, e.op)
		dst = le.AppendUint16(dst, e.retired)
		dst = le.AppendUint16(dst, e.link)
		dst = append(dst, byte(e.kind), e.bits)
	}
	for _, v := range t.targets {
		dst = le.AppendUint64(dst, v)
	}
	for uint64(len(dst)-at) < n {
		dst = append(dst, 0)
	}
	rec := dst[at:]
	le.PutUint32(rec[4:], crc32.Update(crc32.Checksum(rec[:4], tplCRC), tplCRC, rec[8:]))
	return dst
}

// tplOut is a record of the file being written: raw (a checked record of the
// mapped file) or tpl (a template of the memory store).
type tplOut struct {
	hash uint64
	size uint64
	age  uint32
	raw  []byte
	tpl  *template
}

// due reports whether a periodic checkpoint is due at now with stored
// templates stored so far (d.wmu held).
func (d *tplDisk) due(now time.Time, stored uint64) bool {
	return now.Sub(d.lastWrite) >= tplCheckpointEvery && stored-d.lastStored >= tplCheckpointMin
}

// needRewrite reports whether the write at exit is worth copying the mapped
// file f, with fresh templates stored since the last write (d.wmu held): when
//
//   - the new templates are at least records/tplRewriteDiv: translating fewer
//     again next time is cheaper than copying the file now (a guest with
//     threads translates a few other blocks in every run); or
//   - the last write was a checkpoint: it counted the records hit only after
//     it as not hit; or
//   - nothing was written in this run yet and at least that many of the
//     records it hit are at the last age: the next rewrite of a run without
//     them (another guest's, with the same cache) would drop them. Without
//     this a guest that never has anything new would lose its records to one
//     that always has.
func (d *tplDisk) needRewrite(f *tplFile, fresh uint64) bool {
	if d.partial || fresh != 0 && fresh*tplRewriteDiv >= uint64(f.nrec) {
		return true
	}
	if d.writes.Load() != 0 { // this run's hits are in the file
		return false
	}
	endangered := 0
	for i := range f.nrec {
		if f.age(i) == tplMaxAge-1 && f.wasHit(i) {
			endangered++
		}
	}
	return endangered > 0 && endangered*tplRewriteDiv >= f.nrec
}

// save writes the template file from the mapped file and st's templates: with
// checkpoint when a checkpoint is due at now; otherwise, with a mapped file in
// use, when needRewrite says so, and without one when st stored templates
// since the last write. It reports whether a file was written.
func (d *tplDisk) save(st *tplStore, now time.Time, checkpoint bool) (bool, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	stored := st.stored.Load()
	f := d.f.Load()
	switch {
	case checkpoint:
		if !d.due(now, stored) {
			return false, nil
		}
	case f != nil:
		if !d.needRewrite(f, stored-d.lastStored) {
			return false, nil
		}
	case stored == d.lastStored:
		return false, nil
	}
	t0 := time.Now()
	// the memory store's templates: each shard's lock only for the copy of
	// its queue (templates are immutable but for next and used, not read here)
	var mem []*template
	for i := range st.shards {
		sh := &st.shards[i]
		sh.mu.Lock()
		mem = append(mem, sh.queue[sh.head:]...)
		sh.mu.Unlock()
	}
	// the records, most valuable first: those of the mapped file handed out
	// in this run, the memory store's (all translated in this run), then the
	// mapped file's others, the youngest first, without the too old
	var out []tplOut
	var cold [tplMaxAge][]tplOut // by age
	aged := uint64(0)
	if f != nil {
		for i := range f.nrec {
			age := uint32(0)
			if !f.wasHit(i) {
				if age = f.age(i) + 1; age >= tplMaxAge {
					aged++
					continue
				}
			}
			r, err := f.record(f.idxOff(i), true)
			if err != nil { // the others that pass are kept; the tier is off from here on
				d.fail(f, err)
				continue
			}
			o := tplOut{hash: f.idxHash(i), size: uint64(len(r.raw)), age: age, raw: r.raw}
			if age == 0 {
				out = append(out, o)
			} else {
				cold[age] = append(cold[age], o)
			}
		}
	}
	for _, t := range mem {
		if f != nil {
			dup, err := f.has(t.key())
			if err != nil {
				d.fail(f, err)
			}
			if dup {
				continue
			}
		}
		out = append(out, tplOut{hash: fnv64(t.key()), size: tplRecLen(uint64(t.keyLen), uint64(len(t.blob))-uint64(t.keyLen), uint64(len(t.exits)), uint64(len(t.targets))), tpl: t})
	}
	out = slices.Concat(append([][]tplOut{out}, cold[:]...)...)
	// the cap: the tail goes (the records not hit for longest first)
	total, n := uint64(tplHdrSize), 0
	for n < len(out) && total+out[n].size+tplIdxSize <= uint64(d.maxBytes) {
		total += out[n].size + tplIdxSize
		n++
	}
	out = out[:n]
	type idxEntry struct {
		hash, off uint64
		age       uint32
	}
	idx := make([]idxEntry, len(out))
	off := uint64(tplHdrSize)
	for i := range out {
		idx[i] = idxEntry{out[i].hash, off, out[i].age}
		off += out[i].size
	}
	slices.SortFunc(idx, func(a, b idxEntry) int {
		return cmp.Or(cmp.Compare(a.hash, b.hash), cmp.Compare(a.off, b.off))
	})
	le := binary.LittleEndian
	index := make([]byte, 0, len(idx)*tplIdxSize)
	for _, e := range idx {
		index = le.AppendUint64(le.AppendUint64(index, e.hash), e.off)
		index = le.AppendUint32(le.AppendUint32(index, e.age), 0)
	}
	hdr := make([]byte, 0, tplHdrSize)
	hdr = append(hdr, tplFileMagic...)
	hdr = le.AppendUint32(hdr, tplFileVersion)
	hdr = le.AppendUint32(hdr, tplHdrSize)
	hdr = append(hdr, d.id[:]...)
	hdr = le.AppendUint64(hdr, uint64(len(out)))
	hdr = le.AppendUint64(hdr, off)
	hdr = le.AppendUint64(hdr, total)
	hdr = le.AppendUint32(hdr, crc32.Checksum(index, tplCRC))
	hdr = le.AppendUint32(hdr, crc32.Checksum(hdr, tplCRC))

	tmp, fh, err := d.createTemp()
	if err != nil {
		return false, fmt.Errorf("jit: template cache: %w", err)
	}
	w := bufio.NewWriterSize(fh, 1<<20)
	w.Write(hdr) // bufio keeps the first error: Flush reports it
	var rec []byte
	for i := range out {
		if o := &out[i]; o.tpl != nil {
			rec = appendTplRecord(rec[:0], o.tpl)
			w.Write(rec)
		} else {
			w.Write(o.raw)
		}
	}
	w.Write(index)
	err = errors.Join(w.Flush(), fh.Close())
	if err == nil {
		err = os.Rename(tmp, d.path)
	}
	if err != nil {
		os.Remove(tmp) // best effort: sweep removes what is left
		return false, fmt.Errorf("jit: template cache: %w", err)
	}
	d.writes.Add(1)
	d.lastWrite, d.lastStored, d.partial = now, stored, checkpoint
	d.aged.Store(aged)
	d.lastSave.Store(int64(time.Since(t0)))
	return true, nil
}

// createTemp creates a new temporary file (O_EXCL, mode 0600) in the
// directory.
func (d *tplDisk) createTemp() (string, *os.File, error) {
	var err error
	for range 16 {
		name := fmt.Sprintf("%s.tmp-%d-%d", d.path, os.Getpid(), tplTempSeq.Add(1))
		var fh *os.File
		if fh, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			if err = fh.Chmod(0o600); err != nil { // whatever the umask
				err = errors.Join(err, fh.Close(), os.Remove(name))
				break
			}
			return name, fh, nil
		}
		if !errors.Is(err, os.ErrExist) { // a file left by a process of this id: the next name
			break
		}
	}
	return "", nil, err
}

// close unmaps the file (tests: nothing may use the tier any more).
func (d *tplDisk) close() error {
	f := d.f.Swap(nil)
	if f == nil || f.unmapped {
		return nil
	}
	f.unmapped = true
	return tplUnmap(f.data)
}

// OpenCache attaches the persistent tier in cfg.Dir to x's current template
// store (SetReuse replaces the store, and with it the tier). An error means
// the cache is not used: reuse is off, the directory or the file is not
// trusted (see the top of tplfile.go), or the host has no support.
func (x *Executor) OpenCache(cfg CacheConfig) error {
	st := x.reuse.Load()
	if st == nil {
		return errors.New("jit: template cache: reuse is off")
	}
	exe := cfg.Exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return fmt.Errorf("jit: template cache: %w", err)
		}
	}
	t0 := time.Now()
	id, err := cacheIdentity(exe, x.layout, &x.lay)
	if err != nil {
		return fmt.Errorf("jit: template cache: %w", err)
	}
	hashTime := time.Since(t0)
	d, err := openTplDisk(cfg, id, time.Now())
	if err != nil {
		return err
	}
	d.hashTime = hashTime
	st.disk.Store(d)
	return nil
}

// SaveCache writes x's template file when this run has enough for it: with a
// mapped file see needRewrite, without one any new template. It may run while guest code translates.
func (x *Executor) SaveCache() error {
	_, err := x.saveCache(time.Now(), false)
	return err
}

// CacheCheckpoint writes x's template file when a periodic checkpoint is due
// at now: tplCheckpointEvery after the last write (or the open) with at
// least tplCheckpointMin templates stored since. It reports whether it wrote.
func (x *Executor) CacheCheckpoint(now time.Time) (bool, error) {
	return x.saveCache(now, true)
}

func (x *Executor) saveCache(now time.Time, checkpoint bool) (bool, error) {
	st := x.reuse.Load()
	if st == nil {
		return false, nil
	}
	d := st.disk.Load()
	if d == nil {
		return false, nil
	}
	return d.save(st, now, checkpoint)
}

// CacheInfo returns the state of x's persistent tier.
func (x *Executor) CacheInfo() (info CacheInfo) {
	st := x.reuse.Load()
	if st == nil {
		return info
	}
	d := st.disk.Load()
	if d == nil {
		return info
	}
	info.LastSave = time.Duration(d.lastSave.Load()) // no lock: Stats must not wait for a writer
	info.Path, info.Loaded, info.Records, info.Bytes = d.path, d.f.Load() != nil, d.records, d.bytes
	info.Hits, info.Misses, info.Writes, info.Failures = d.hits.Load(), d.misses.Load(), d.writes.Load(), d.failures.Load()
	info.Aged = d.aged.Load()
	info.HashTime, info.OpenTime = d.hashTime, d.openTime
	return info
}

// EnableCache turns on the persistent tier of the executor installed by
// Enable when WINEMU_JITCACHE is "1" and reuse is not off
// (WINEMU_JITREUSE=0): the directory is WINEMU_JITCACHE_DIR or
// os.UserCacheDir()/winemu/jit, the memory store's cap becomes
// CacheReuseBytes, and a goroutine checkpoints the file (CacheCheckpoint)
// for the life of the process. Call it once, after Enable and before any CPU
// runs. A cache that cannot be used is reported in one line and ignored.
func EnableCache() {
	if enabled == nil || os.Getenv("WINEMU_JITCACHE") != "1" {
		return
	}
	cfg := reuseEnv()
	if cfg.Mode == ReuseOff {
		return
	}
	dir := os.Getenv("WINEMU_JITCACHE_DIR")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			warnOnce(&warn.cache, "winemu: jit: template cache not used: %v\n", err)
			return
		}
		dir = filepath.Join(base, "winemu", "jit")
	}
	cfg.MaxBytes = CacheReuseBytes
	enabled.SetReuse(cfg)
	if err := enabled.OpenCache(CacheConfig{Dir: dir}); err != nil {
		warnOnce(&warn.cache, "winemu: %v; not used\n", err)
		return
	}
	// Owner: the process (it never stops; os.Exit ends it). A write in
	// progress at exit is waited for by SaveCache through tplDisk.wmu.
	go func() {
		tick := time.NewTicker(tplCheckpointEvery / 6)
		defer tick.Stop()
		for now := range tick.C {
			if _, err := enabled.CacheCheckpoint(now); err != nil {
				warnOnce(&warn.cache, "winemu: %v\n", err)
			}
		}
	}()
}

// SaveCache writes the template file of the executor installed by Enable
// (Executor.SaveCache); it does nothing without one or without a cache.
func SaveCache() error {
	if enabled == nil {
		return nil
	}
	return enabled.SaveCache()
}
