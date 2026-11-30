package win

// DLL search order (LoadLibrary, LoadLibraryEx, imports).
//
// A DLL that is already loaded is found by its base name when no path is
// given, and by its full path otherwise (two files of the same name in
// different directories are two modules). The emulated system DLLs
// (builtinOnly, API sets) play the part of the KnownDLLs: they are always
// found, whatever the path says. Other names are searched in:
//
//	standard     application directory, C:\windows\system32,
//	             C:\windows\system, C:\windows, current directory, PATH
//	             after SetDllDirectory(dir): dir follows the application
//	             directory and the current directory is not searched;
//	             SetDllDirectory("") only drops the current directory
//	altered      (LOAD_WITH_ALTERED_SEARCH_PATH and an absolute path) as
//	             standard, with the DLL's directory in place of the
//	             application directory
//	LOAD_LIBRARY_SEARCH_* flags, or SetDefaultDllDirectories when none are
//	             given: DLL's directory (DLL_LOAD_DIR), application
//	             directory, AddDllDirectory and SetDllDirectory directories,
//	             system32, each only if its flag is set; DEFAULT_DIRS stands
//	             for all but the first. The current directory and PATH are
//	             not searched.
//
// The order chosen for a LoadLibraryEx call holds for the whole load,
// imports of the DLL included. A relative path with directories is tried in
// every directory of the order; an absolute path is not searched at all. A
// name without extension gets ".dll"; a trailing dot means "no extension".

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	loadLibrarySearchDLLLoadDir = 0x100
	loadLibrarySearchAppDir     = 0x200
	loadLibrarySearchUserDirs   = 0x400
	loadLibrarySearchDefault    = 0x1000
)

// dllSearch is a process's DLL search state.
type dllSearch struct {
	defFlags uint32 // SetDefaultDllDirectories
	dirSet   bool   // SetDllDirectory was called with a string
	dir      string // its argument ("" : no current directory)
	user     []userDLLDir
	cur      []string // host directories of the LoadLibraryEx in progress, or nil
}

type userDLLDir struct {
	cookie uint64
	dir    string
}

// dllError is a failed load with the Win32 error LoadLibrary reports.
type dllError struct {
	code uint32
	err  error
}

func (d *dllError) Error() string { return d.err.Error() }
func (d *dllError) Unwrap() error { return d.err }

// dllErrCode is the Win32 error of a failed load.
func dllErrCode(err error) uint32 {
	var d *dllError
	if errors.As(err, &d) {
		return d.code
	}
	return errModNotFound
}

// standardDLLDirs is the search order without LOAD_LIBRARY_SEARCH_* flags;
// first is the host directory searched first (application or DLL directory).
func (e *Emu) standardDLLDirs(first string) []string {
	dirs := []string{first}
	if e.fs == nil {
		return dirs
	}
	if e.dll.dirSet && e.dll.dir != "" {
		dirs = append(dirs, e.fs.toHost(e.dll.dir))
	}
	for _, d := range []string{`C:\windows\system32`, `C:\windows\system`, `C:\windows`} {
		dirs = append(dirs, e.fs.toHost(d))
	}
	if !e.dll.dirSet {
		dirs = append(dirs, e.fs.hostCwd())
	}
	if p, ok := e.getEnv("PATH"); ok {
		for _, d := range strings.Split(p, ";") {
			if d = strings.Trim(d, `"`); d != "" {
				dirs = append(dirs, e.fs.toHost(d))
			}
		}
	}
	return dirs
}

// dllDirs is the search order of a load of name with LoadLibraryEx flags.
func (e *Emu) dllDirs(name string, flags uint32) ([]string, uint32) {
	abs := isAbsWin(name)
	if flags&loadWithAlteredSearchPath != 0 {
		if flags&loadLibrarySearchMask != 0 {
			return nil, errInvalidParameter
		}
		if e.dll.defFlags != 0 {
			flags |= e.dll.defFlags | loadLibrarySearchDLLLoadDir
		}
	} else if flags&loadLibrarySearchMask == 0 {
		flags |= e.dll.defFlags
	}
	app := filepath.Dir(e.exeHost)
	if flags&loadLibrarySearchMask == 0 {
		if flags&loadWithAlteredSearchPath != 0 && abs {
			return e.standardDLLDirs(filepath.Dir(e.fs.toHost(name))), 0
		}
		return e.standardDLLDirs(app), 0
	}
	if flags&loadLibrarySearchDefault != 0 {
		flags |= loadLibrarySearchAppDir | loadLibrarySearchUserDirs | loadLibrarySearchSystem32
	}
	dirs := []string{}
	if flags&loadLibrarySearchDLLLoadDir != 0 {
		if !abs {
			return nil, errInvalidParameter
		}
		dirs = append(dirs, filepath.Dir(e.fs.toHost(name)))
	}
	if flags&loadLibrarySearchAppDir != 0 {
		dirs = append(dirs, app)
	}
	if flags&loadLibrarySearchUserDirs != 0 {
		for _, u := range e.dll.user {
			dirs = append(dirs, e.fs.toHost(u.dir))
		}
		if e.dll.dirSet && e.dll.dir != "" {
			dirs = append(dirs, e.fs.toHost(e.dll.dir))
		}
	}
	if flags&loadLibrarySearchSystem32 != 0 {
		dirs = append(dirs, e.fs.toHost(`C:\windows\system32`))
	}
	return dirs, 0
}

// isAbsWin reports a fully qualified Windows path (drive and root, or UNC /
// device path).
func isAbsWin(p string) bool {
	p = strings.ReplaceAll(p, "/", `\`)
	return len(p) >= 3 && isLetter(p[0]) && p[1:3] == `:\` || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `\??\`)
}

func hasDirPart(p string) bool {
	return strings.ContainsAny(p, `\/`) || len(p) >= 2 && p[1] == ':'
}

// dllFileName completes the file name of p: ".dll" without an extension,
// and without the dot that says there is none.
func dllFileName(p string) string {
	base := p[strings.LastIndexAny(p, `\/:`)+1:]
	if strings.HasSuffix(base, ".") {
		return strings.TrimSuffix(p, ".")
	}
	if !strings.Contains(base, ".") {
		return p + ".dll"
	}
	return p
}

func isFileAt(host string) bool {
	st, err := os.Stat(host)
	return err == nil && !st.IsDir()
}

// findDLLFile returns the host path of the native DLL a load of name (file
// name completed) finds in dirs, or "".
func (e *Emu) findDLLFile(name string, dirs []string) string {
	if isAbsWin(name) || strings.HasPrefix(name, `\`) || strings.HasPrefix(name, "/") || len(name) >= 2 && name[1] == ':' {
		if h := e.fs.toHost(name); isFileAt(h) {
			return h
		}
		return ""
	}
	rel := filepath.FromSlash(strings.ReplaceAll(name, `\`, "/"))
	for _, d := range dirs {
		if h := resolveCase(filepath.Join(d, rel)); isFileAt(h) {
			return h
		}
	}
	return ""
}

func alwaysBuiltin(key string) bool {
	return builtinOnly[key] || strings.HasPrefix(key, "api-ms-") || strings.HasPrefix(key, "ext-ms-")
}

// inSystemDir reports whether an absolute path names a file in the Windows
// system directories, where the emulated DLLs live.
func (e *Emu) inSystemDir(name string) bool {
	full := lower(e.fs.full(name))
	dir := full[:strings.LastIndexByte(full, '\\')+1]
	return dir == `c:\windows\system32\` || dir == `c:\windows\`
}

// loadedModule finds a loaded module the way GetModuleHandle does.
func (e *Emu) loadedModule(name string) *Module {
	key := normDLL(name)
	if !hasDirPart(name) || alwaysBuiltin(key) {
		return e.modByName[key]
	}
	if m := e.moduleByHost(e.fs.toHost(dllFileName(name))); m != nil {
		return m
	}
	if m := e.modByName[key]; m != nil && !m.Native && e.inSystemDir(name) {
		return m
	}
	return nil
}

func (e *Emu) moduleByHost(host string) *Module {
	for _, m := range e.modules {
		if m.Native && strings.EqualFold(m.HostPath, host) {
			return m
		}
	}
	return nil
}

// loadDLL loads (or returns an already loaded) module; native DLLs are
// searched in dirs (host directories, nil: the order of the load in
// progress, or the standard one).
func (e *Emu) loadDLL(name string, dirs []string) (*Module, error) {
	name = strings.TrimSpace(name)
	key := normDLL(name)
	known := alwaysBuiltin(key)
	if m := e.modByName[key]; m != nil && (known || !hasDirPart(name)) {
		return m, nil
	}
	if dirs == nil {
		if dirs = e.dll.cur; dirs == nil {
			dirs = e.defaultDLLDirs()
		}
	}
	if !known {
		if host := e.findDLLFile(dllFileName(name), dirs); host != "" {
			if m := e.moduleByHost(host); m != nil {
				return m, nil
			}
			return e.loadNativeFile(host)
		}
	}
	// emulated DLLs live in system32: not found under another path
	if known || !isAbsWin(name) || e.inSystemDir(name) {
		if m := e.loadBuiltin(key); m != nil {
			return m, nil
		}
	}
	return nil, &dllError{errModNotFound, fmt.Errorf("%s not found (searched: %s)", name, e.describeDirs(name, dirs))}
}

// defaultDLLDirs is the order of a load without flags.
func (e *Emu) defaultDLLDirs() []string {
	dirs, _ := e.dllDirs("", 0)
	return dirs
}

func (e *Emu) describeDirs(name string, dirs []string) string {
	if isAbsWin(name) {
		return "that path only"
	}
	return strings.Join(dirs, "; ")
}

// loadBuiltin returns the emulated DLL key, or nil if there is none.
func (e *Emu) loadBuiltin(key string) *Module {
	canon, _ := canonicalBuiltin(key)
	if m := e.modByName[key]; m != nil && !m.Native {
		return m
	}
	if strings.HasPrefix(canon, "api-ms-") || strings.HasPrefix(canon, "ext-ms-") {
		return e.makeBuiltin(key, nil, true)
	}
	if t := registry[canon]; t != nil {
		m := e.modByName[canon]
		if m == nil || m.Native {
			m = e.makeBuiltin(canon, t, false)
		}
		if e.modByName[key] == nil {
			e.modByName[key] = m
		}
		return m
	}
	if builtinOnly[key] {
		// known system DLL without a table: provide an empty builtin
		// (a fresh table: the registry is only written by init, other
		// processes read it concurrently)
		return e.makeBuiltin(key, &apiTable{name: key, funcs: map[string]*apiDef{}, ords: map[uint32]string{}}, false)
	}
	return nil
}

// dropModules undoes a failed load: the native modules registered since
// there were n modules (and ntls TLS modules) are unmapped again.
func (e *Emu) dropModules(n, ntls int) {
	keep := e.modules[:n:n]
	for _, m := range e.modules[n:] {
		if !m.Native {
			keep = append(keep, m)
			continue
		}
		for key, mm := range e.modByName {
			if mm == m {
				delete(e.modByName, key)
			}
		}
		e.removeLdrEntry(m)
		e.Mem.Unmap(m.Base)
	}
	e.modules = keep
	if len(e.tlsModules) > ntls {
		for _, t := range e.threads {
			if arr := e.Mem.R64(t.TEB + 0x58); arr != 0 {
				for i := ntls; i < len(e.tlsModules); i++ {
					if e.heapSize(arr) >= 8*uint64(i+1) {
						e.Mem.W64(arr+8*uint64(i), 0)
					}
				}
			}
		}
		e.tlsModules = e.tlsModules[:ntls]
	}
	for _, t := range e.threads {
		t.CPU.InvalidateCode()
	}
}

// removeLdrEntry unlinks m from the PEB loader lists.
func (e *Emu) removeLdrEntry(mod *Module) {
	if mod.ldrEntry == 0 {
		return
	}
	for i := range uint64(3) {
		link := mod.ldrEntry + i*0x10
		next, prev := e.Mem.R64(link), e.Mem.R64(link+8)
		e.Mem.W64(prev, next)
		e.Mem.W64(next+8, prev)
	}
	mod.ldrEntry = 0
}

// ---------------------------------------------------------------------------
// log of failed lookups

// loadLogW is where WINEMU_LOADLOG sends the log of failed LoadLibrary and
// GetProcAddress calls and of imports without an implementation: "1" is
// stderr, anything else a file to append to. Nil: no log.
var loadLogW = sync.OnceValue(func() io.Writer {
	p := os.Getenv("WINEMU_LOADLOG")
	switch p {
	case "", "0":
		return nil
	case "1":
		return os.Stderr
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "winemu: WINEMU_LOADLOG:", err)
		return nil
	}
	return f
})

// loadLog logs a failed lookup once per process and message.
func (e *Emu) loadLog(format string, a ...any) {
	w := loadLogW()
	if w == nil {
		return
	}
	s := fmt.Sprintf(format, a...)
	if e.warned["loadlog "+s] {
		return
	}
	e.warned["loadlog "+s] = true
	fmt.Fprintf(w, "winemu: [%d %s] %s\n", e.proc.pid, filepath.Base(e.exeHost), s)
}

// ---------------------------------------------------------------------------
// APIs

func init() {
	k := dK32
	reg(k, "AddDllDirectory", func(e *Emu) uint64 {
		p := e.strArg(0, true)
		if !isAbsWin(p) {
			return e.fail(errInvalidParameter)
		}
		if st, err := os.Stat(e.fs.toHost(p)); err != nil {
			return e.fail(winErr(err))
		} else if !st.IsDir() {
			return e.fail(errFileNotFound)
		}
		c := e.heapAlloc(16, true)
		// newest first, like LdrAddDllDirectory
		e.dll.user = append([]userDLLDir{{c, e.fs.full(p)}}, e.dll.user...)
		return c
	})
	reg(k, "RemoveDllDirectory", func(e *Emu) uint64 {
		for i, u := range e.dll.user {
			if u.cookie == e.Arg(0) {
				e.dll.user = append(e.dll.user[:i:i], e.dll.user[i+1:]...)
				e.heap.freeBlock(u.cookie)
				return 1
			}
		}
		return e.fail(errInvalidParameter)
	})
	reg(k, "SetDefaultDllDirectories", func(e *Emu) uint64 {
		const valid = loadLibrarySearchAppDir | loadLibrarySearchUserDirs | loadLibrarySearchSystem32 | loadLibrarySearchDefault
		f := e.Arg32(0)
		if f == 0 || f&^uint32(valid) != 0 {
			return e.fail(errInvalidParameter)
		}
		e.dll.defFlags = f
		return 1
	})
	regAW(k, "SetDllDirectory", func(e *Emu, w bool) uint64 {
		if e.Arg(0) == 0 {
			e.dll.dirSet, e.dll.dir = false, ""
			return 1
		}
		s := e.strArg(0, w)
		if strings.Contains(s, ";") {
			return e.fail(errInvalidParameter)
		}
		e.dll.dirSet, e.dll.dir = true, s
		return 1
	})
	regAW(k, "GetDllDirectory", func(e *Emu, w bool) uint64 {
		r := e.putStr(w, e.Arg(1), e.Arg32(0), e.dll.dir)
		e.SetLastError(0)
		return r
	})
}
