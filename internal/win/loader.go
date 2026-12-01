package win

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"winemu/internal/mem"
	"winemu/internal/pe"
)

// Module is a loaded image, native (from a file) or builtin (emulated).
type Module struct {
	Name     string // base name as loaded, e.g. "KERNEL32.dll"
	WinPath  string
	HostPath string
	Base     uint64
	Size     uint64
	Entry    uint64
	Native   bool
	PE       *pe.File

	exports  map[string]uint64
	ordinals map[uint32]uint64
	forward  map[string]string // export name -> "DLL.Func"
	ordFwd   map[uint32]string

	// builtin
	table  *apiTable
	apiset bool
	bodies []guestBody // guest-code bodies of exports (guestcrt.go)

	// TLS
	tlsIndex    int
	tlsStart    uint64
	tlsEnd      uint64
	tlsZero     uint64
	tlsIndexPtr uint64
	tlsCallback uint64 // address of callback array

	pdata, pdataSize uint64

	deps       []*Module // modules imported from or forwarded to
	resolved   bool      // the imports are resolved (or being resolved)
	initing    bool      // initModule is at work
	attaching  bool      // in the DLL_PROCESS_ATTACH call
	initDone   bool      // attached
	fwdNew     bool      // deps has new modules (forwarders) to initialise
	noThreadCB bool
	static     bool // loaded with the program
	flat       bool // a data file: has the layout of the file
	pinned     bool
	refs       int // of LoadLibrary and GetModuleHandleEx
	ldrEntry   uint64
}

// ---------------------------------------------------------------------------
// builtin API registry

type apiDef struct {
	fn       Fn
	body     *guestBlob // guest-code version of fn (guestcrt.go), or nil
	dataSize int
	dataInit func(e *Emu, addr uint64)
}

type apiTable struct {
	name  string // canonical dll file name, e.g. "kernel32.dll"
	funcs map[string]*apiDef
	ords  map[uint32]string
}

var registry = map[string]*apiTable{}

func table(dll string) *apiTable {
	dll = lower(dll)
	t := registry[dll]
	if t == nil {
		t = &apiTable{name: dll, funcs: map[string]*apiDef{}, ords: map[uint32]string{}}
		registry[dll] = t
	}
	return t
}

// regDups records "dll!name" for every registration that replaced an
// earlier one (the later one wins, in init order); tests require it empty.
var regDups []string

func regDef(dlls, name string, def *apiDef) {
	for _, d := range strings.Split(dlls, ",") {
		t := table(d)
		if t.funcs[name] != nil {
			regDups = append(regDups, t.name+"!"+name)
		}
		t.funcs[name] = def
	}
}

// reg registers fn under each of the given dlls.
func reg(dlls string, name string, fn Fn) { regDef(dlls, name, &apiDef{fn: fn}) }

// regData registers a data export.
func regData(dlls, name string, size int, init func(e *Emu, addr uint64)) {
	regDef(dlls, name, &apiDef{dataSize: size, dataInit: init})
}

func regOrd(dll string, ord uint32, name string) { table(dll).ords[ord] = name }

const (
	dK32   = "kernel32.dll"
	dNt    = "ntdll.dll"
	dUcrt  = "ucrtbase.dll"
	dMsvc  = "msvcrt.dll"
	dVc    = "vcruntime140.dll"
	dAdv   = "advapi32.dll"
	dUser  = "user32.dll"
	dShell = "shell32.dll"
)

// builtinOnly lists DLLs that are always emulated even if a native copy exists.
var builtinOnly = map[string]bool{
	"kernel32.dll": true, "kernelbase.dll": true, "ntdll.dll": true, "ucrtbase.dll": true,
	"msvcrt.dll": true, "advapi32.dll": true, "user32.dll": true, "gdi32.dll": true,
	"shell32.dll": true, "bcrypt.dll": true, "bcryptprimitives.dll": true, "ws2_32.dll": true,
	"ole32.dll": true, "oleaut32.dll": true, "userenv.dll": true, "secur32.dll": true,
	"crypt32.dll": true, "shlwapi.dll": true, "psapi.dll": true, "version.dll": true,
	"dbghelp.dll": true, "winmm.dll": true, "powrprof.dll": true, "iphlpapi.dll": true,
	"ntoskrnl.exe": true, "rpcrt4.dll": true, "sechost.dll": true, "cfgmgr32.dll": true,
	"msvcrt40.dll": true, "crtdll.dll": true, "comctl32.dll": true, "comdlg32.dll": true,
	"imm32.dll": true, "netapi32.dll": true, "mswsock.dll": true, "dwmapi.dll": true,
	"uxtheme.dll": true, "setupapi.dll": true, "wtsapi32.dll": true, "winhttp.dll": true,
	"wininet.dll": true, "synchronization.dll": true, "pdh.dll": true, "ncrypt.dll": true,
	"wldap32.dll": true,
	// Microsoft C/C++ runtime (redistributable): never load a native copy
	"msvcp140.dll": true, "msvcp140_1.dll": true, "msvcp140_2.dll": true, "msvcp140_atomic_wait.dll": true,
	"msvcp140_codecvt_ids.dll": true, "vcruntime140.dll": true, "vcruntime140_1.dll": true, "concrt140.dll": true,
}

// aliases maps alternative names onto canonical builtin tables.
func canonicalBuiltin(name string) (string, bool) {
	n := lower(name)
	switch {
	case strings.HasPrefix(n, "api-ms-win-crt-"):
		return dUcrt, true
	case strings.HasPrefix(n, "api-ms-win-") || strings.HasPrefix(n, "ext-ms-win-"):
		return n, true // resolved through apiset lookup
	case n == "kernelbase.dll":
		return dK32, true
	case n == "msvcr100.dll" || n == "msvcr110.dll" || n == "msvcr120.dll" || n == "msvcr90.dll" || n == "msvcr80.dll" || n == "crtdll.dll" || n == "msvcrt40.dll":
		return dMsvc, true
	case n == "vcruntime140_1.dll":
		return "vcruntime140_1.dll", true
	}
	return n, true
}

// ---------------------------------------------------------------------------
// DLL resolution

func normDLL(name string) string {
	n := strings.TrimSpace(name)
	if i := strings.LastIndexAny(n, `\/`); i >= 0 {
		n = n[i+1:]
	}
	return lower(dllFileName(n))
}

// LoadDLL loads (or returns an already loaded) module by name.
func (e *Emu) LoadDLL(name string) (*Module, error) { return e.loadDLL(name, nil, loadFull) }

// ---------------------------------------------------------------------------
// builtin images

func (e *Emu) makeBuiltin(name string, t *apiTable, apiset bool) *Module {
	m := &Module{Name: name, WinPath: `C:\windows\system32\` + name, exports: map[string]uint64{},
		ordinals: map[uint32]uint64{}, table: t, apiset: apiset}
	var names []string
	if t != nil {
		names = sortedKeys(t.funcs)
	}
	// layout: headers page, export dir, thunks, data; the last page of the
	// mapping holds the guest-code bodies (guestcrt.go)
	exportSize := 40 + 4*len(names)*3 + 64
	for _, n := range names {
		exportSize += len(n) + 1
	}
	exportSize = (exportSize + 15) &^ 15
	thunkOff := uint64(0x1000 + exportSize)
	thunkOff = (thunkOff + 0xFFF) &^ 0xFFF
	nfuncs := 0
	dataSize := 0
	if t != nil {
		for _, d := range t.funcs {
			if d.fn != nil {
				nfuncs++
			} else {
				dataSize += (d.dataSize + 15) &^ 15
			}
		}
	}
	dataOff := thunkOff + uint64(nfuncs*thunkSize)
	dataOff = (dataOff + 0xFFF) &^ 0xFFF
	size := dataOff + uint64(dataSize) + 0x1000
	if e.builtinTop == 0 {
		e.builtinTop = 0x7FF800000000
	}
	r, err := e.Mem.AllocFrom(e.builtinTop, size, mem.PageExecuteRead, mem.MemImage, name)
	if err != nil {
		panic(err)
	}
	e.builtinTop = r.Base + r.Size
	m.Base, m.Size = r.Base, r.Size
	base := m.Base

	// headers
	hdr := make([]byte, 0x400)
	hdr[0], hdr[1] = 'M', 'Z'
	le.PutUint32(hdr[0x3C:], 0x80)
	copy(hdr[0x80:], "PE\x00\x00")
	fh := hdr[0x84:]
	le.PutUint16(fh[0:], pe.MachineAMD64)
	le.PutUint16(fh[2:], 1)
	le.PutUint16(fh[16:], 240)
	le.PutUint16(fh[18:], 0x2022)
	oh := hdr[0x98:]
	le.PutUint16(oh[0:], 0x20B)
	le.PutUint64(oh[24:], base)
	le.PutUint32(oh[32:], 0x1000)
	le.PutUint32(oh[36:], 0x200)
	le.PutUint16(oh[40:], 10)
	le.PutUint32(oh[56:], uint32(size))
	le.PutUint32(oh[60:], 0x400)
	le.PutUint16(oh[68:], 3)
	le.PutUint32(oh[108:], 16)
	le.PutUint32(oh[112:], 0x1000)
	le.PutUint32(oh[116:], uint32(exportSize))
	sec := hdr[0x98+240:]
	copy(sec, ".text")
	le.PutUint32(sec[8:], uint32(size-0x1000))
	le.PutUint32(sec[12:], 0x1000)
	le.PutUint32(sec[36:], 0x60000020)
	e.Mem.Write(base, hdr)

	// thunks and data
	ti := 0
	doff := dataOff
	funcAddr := map[string]uint64{}
	guest := e.guestCRTEnabled()
	// Bodies go into the last page of the mapping (its size is rounded up
	// to 64 KiB and ends at least a page behind the data): a page without
	// data exports, so no store to one ever hits a page of decoded code.
	boff := m.Size - 0x1000
	for _, n := range names {
		d := t.funcs[n]
		if d.fn != nil {
			a := base + thunkOff + uint64(ti*thunkSize)
			e.writeThunk(a, e.addHLE(strings.TrimSuffix(name, ".dll"), n, d.fn))
			funcAddr[n] = a
			ti++
			if bl := uint64(len(d.bodyCode())); guest && bl != 0 && boff+bl <= m.Size {
				// the export is the body; the thunk stays as its fallback
				e.placeGuestBody(base+boff, d.body, a)
				m.bodies = append(m.bodies, guestBody{name: n, addr: base + boff, size: bl, thunk: a})
				funcAddr[n] = base + boff
				boff += (bl + 15) &^ 15
			}
		} else {
			a := base + doff
			doff += uint64((d.dataSize + 15) &^ 15)
			funcAddr[n] = a
		}
	}
	if len(m.bodies) != 0 { // the image and its section reach to the bodies
		e.Mem.W32(base+0x98+56, uint32(m.Size))
		e.Mem.W32(base+0x98+240+8, uint32(m.Size-0x1000))
	}
	// export directory
	ed := base + 0x1000
	nn := uint32(len(names))
	aof := ed + 40
	aon := aof + uint64(4*nn)
	aoo := aon + uint64(4*nn)
	strs := aoo + uint64(2*nn)
	e.Mem.W32(ed+12, uint32(strs-base)) // name
	e.Mem.WriteCStr(strs, name)
	strs += uint64(len(name) + 1)
	e.Mem.W32(ed+16, 1)
	e.Mem.W32(ed+20, nn)
	e.Mem.W32(ed+24, nn)
	e.Mem.W32(ed+28, uint32(aof-base))
	e.Mem.W32(ed+32, uint32(aon-base))
	e.Mem.W32(ed+36, uint32(aoo-base))
	for i, n := range names {
		e.Mem.W32(aof+uint64(4*i), uint32(funcAddr[n]-base))
		e.Mem.W32(aon+uint64(4*i), uint32(strs-base))
		e.Mem.W16(aoo+uint64(2*i), uint16(i))
		e.Mem.WriteCStr(strs, n)
		strs += uint64(len(n) + 1)
		m.exports[n] = funcAddr[n]
	}
	if t != nil {
		for o, n := range t.ords {
			if a, ok := funcAddr[n]; ok {
				m.ordinals[o] = a
			}
		}
	}
	e.registerModule(m)
	// initialise data exports
	if t != nil {
		for _, n := range names {
			if d := t.funcs[n]; d.fn == nil && d.dataInit != nil {
				d.dataInit(e, funcAddr[n])
			}
		}
	}
	m.initDone = true
	return m
}

func (e *Emu) registerModule(m *Module) {
	e.modules = append(e.modules, m)
	if key := lower(m.Name); e.modByName[key] == nil { // found by base name: the first one
		e.modByName[key] = m
	}
	if e.peb != 0 {
		e.addLdrEntry(m)
	}
}

// ---------------------------------------------------------------------------
// export lookup

var apisetOrder = []string{dK32, dNt, dAdv, dUcrt, "bcryptprimitives.dll", dUser, "synchronization.dll", "shlwapi.dll", "ole32.dll"}

// GetExport resolves name (or "#ord") in module m. ok=false if not found.
func (e *Emu) GetExport(m *Module, name string, ord uint32, byOrd bool) (uint64, bool) {
	if m.apiset {
		if byOrd {
			return 0, false
		}
		for _, d := range apisetOrder {
			if t := registry[d]; t != nil && t.funcs[name] != nil {
				mm, err := e.LoadDLL(d)
				if err == nil {
					return e.GetExport(mm, name, 0, false)
				}
			}
		}
		return 0, false
	}
	var a uint64
	var ok bool
	var fwd string
	if byOrd {
		a, ok = m.ordinals[ord]
		if !ok {
			fwd = m.ordFwd[ord]
		}
	} else {
		a, ok = m.exports[name]
		if !ok {
			fwd = m.forward[name]
		}
	}
	if ok {
		return a, true
	}
	if fwd != "" {
		i := strings.LastIndex(fwd, ".")
		if i > 0 {
			dm, err := e.LoadDLL(fwd[:i])
			if err == nil {
				fn := fwd[i+1:]
				var o uint32
				if strings.HasPrefix(fn, "#") {
					fmt.Sscanf(fn[1:], "%d", &o)
					a, ok = e.GetExport(dm, "", o, true)
				} else {
					a, ok = e.GetExport(dm, fn, 0, false)
				}
				if ok && dm.Native { // it stays loaded as long as m
					if !slices.Contains(m.deps, dm) {
						m.deps = append(m.deps, dm)
					}
					m.fwdNew = m.fwdNew || !dm.initDone || dm.fwdNew
				}
				return a, ok
			}
		}
	}
	return 0, false
}

// resolveImport returns an address for an import, creating an
// "unimplemented" stub for missing builtin functions.
func (e *Emu) resolveImport(m *Module, dllName, name string, ord uint32, byOrd bool) (uint64, error) {
	if a, ok := e.GetExport(m, name, ord, byOrd); ok {
		return a, nil
	}
	if m.Native {
		if byOrd {
			return 0, &dllError{errProcNotFound, fmt.Errorf("ordinal %d not found in %s", ord, m.Name)}
		}
		return 0, &dllError{errProcNotFound, fmt.Errorf("%s not found in %s", name, m.Name)}
	}
	fname := name
	if byOrd {
		fname = fmt.Sprintf("#%d", ord)
	}
	dll := strings.TrimSuffix(lower(dllName), ".dll")
	e.loadLog("import %s!%s has no implementation", dll, fname)
	return e.stub(dll, fname, func(e *Emu) uint64 {
		return e.unimplemented(dll, fname)
	}), nil
}

func (e *Emu) unimplemented(dll, name string) uint64 {
	if e.Opt.Lenient {
		e.warnOnce(dll+name, "unimplemented API %s!%s called, returning 0", dll, name)
		return 0
	}
	c := e.Cur.CPU
	ret := e.Mem.R64(c.R[4])
	e.logf("unimplemented API called: %s!%s (from %s)", dll, name, e.symbolize(ret))
	e.logf("run with -lenient to make unimplemented APIs return 0 instead")
	e.exitProcess(0xC0000139) // STATUS_ENTRYPOINT_NOT_FOUND
	return 0
}

// ---------------------------------------------------------------------------
// native PE loading

var le = binary.LittleEndian

// loadMode says what a load does with a native DLL that is not loaded yet.
type loadMode int

const (
	loadFull      loadMode = iota
	loadNoResolve          // maps the image, leaves its imports alone
	loadData               // only maps the file, not as a module
	loadImageRes           // only maps the image, not as a module
)

// loadNativeFile loads a DLL file. A DLL whose imports fail is left
// unresolved, for the caller of the whole load to drop (unloadUnused).
func (e *Emu) loadNativeFile(hostPath string, mode loadMode) (*Module, error) {
	data, err := os.ReadFile(hostPath)
	if err != nil {
		return nil, err
	}
	m, err := e.mapNative(hostPath, e.fs.toWin(hostPath), data, mode)
	if err == nil && mode == loadFull {
		err = e.resolveModule(m)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(hostPath), err)
	}
	return m, nil
}

func (e *Emu) loadNative(hostPath, winPath string, data []byte) (*Module, error) {
	m, err := e.mapNative(hostPath, winPath, data, loadFull)
	if err != nil {
		return nil, err
	}
	return m, e.resolveModule(m)
}

// checkSections reports an image with headers or sections that do not lie in it.
func checkSections(f *pe.File) error {
	size := (uint64(f.SizeOfImage) + 0xFFF) &^ 0xFFF
	bad := size == 0 || uint64(f.SizeOfHeaders) > size
	for _, s := range f.Sections {
		n := s.RawSize
		if s.VirtualSize != 0 {
			n = min(n, s.VirtualSize)
		}
		bad = bad || n != 0 && s.RawOffset != 0 && uint64(s.VirtualAddress)+uint64(n) > size
	}
	if bad {
		return errors.New("headers or sections outside the image")
	}
	return nil
}

// mapNative maps an image; except for loadData and loadImageRes it registers
// the module.
func (e *Emu) mapNative(hostPath, winPath string, data []byte, mode loadMode) (*Module, error) {
	name := filepath.Base(hostPath)
	if mode == loadData && len(data) == 0 { // an empty file cannot be mapped
		return nil, &dllError{errFileInvalid, errors.New("empty file")}
	}
	parse := pe.Parse
	if mode >= loadData {
		parse = pe.ParseAny
	}
	f, err := parse(data)
	if err != nil {
		return nil, &dllError{193, err} // ERROR_BAD_EXE_FORMAT
	}
	size := uint64(f.SizeOfImage)
	if mode == loadData {
		size = uint64(len(data))
	} else if err := checkSections(f); err != nil {
		return nil, &dllError{193, err}
	}
	base := f.ImageBase
	var r *mem.Region
	if mode >= loadData { // leaves the image base to a real load
		if r, err = e.Mem.Alloc(size, mem.PageReadOnly, mem.MemImage, name); err != nil {
			return nil, err
		}
	} else if base != 0 && e.Mem.IsFree(base, (size+0xFFFF)&^0xFFFF) {
		r, err = e.Mem.Map(base, size, mem.PageExecuteReadWrite, mem.MemImage, name)
	}
	if r == nil {
		if f.Dirs[pe.DirBaseReloc].Size == 0 && !f.IsDLL() {
			return nil, fmt.Errorf("image base %#x unavailable and image has no relocations", base)
		}
		start := uint64(0x180000000)
		if !f.IsDLL() {
			start = 0x140000000
		}
		r, err = e.Mem.AllocFrom(start, size, mem.PageExecuteReadWrite, mem.MemImage, name)
		if err != nil {
			return nil, err
		}
	}
	m := &Module{Name: name, HostPath: hostPath, WinPath: winPath, Base: r.Base, Size: r.Size, Native: true, PE: f,
		exports: map[string]uint64{}, ordinals: map[uint32]uint64{}, forward: map[string]string{}, ordFwd: map[uint32]string{}}
	if mode == loadData {
		m.flat = true
		e.Mem.Write(m.Base, data)
		e.ldr.data = append(e.ldr.data, m)
		return m, nil
	}
	// headers
	hs := uint64(f.SizeOfHeaders)
	if hs > uint64(len(data)) {
		hs = uint64(len(data))
	}
	e.Mem.Write(m.Base, data[:hs])
	for _, s := range f.Sections {
		n := s.RawSize
		if s.VirtualSize != 0 && n > s.VirtualSize {
			n = s.VirtualSize
		}
		if s.RawOffset == 0 || n == 0 {
			continue
		}
		end := uint64(s.RawOffset) + uint64(n)
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		if uint64(s.RawOffset) < end {
			e.Mem.Write(m.Base+uint64(s.VirtualAddress), data[s.RawOffset:end])
		}
	}
	if mode == loadImageRes {
		e.ldr.data = append(e.ldr.data, m)
		return m, nil
	}
	if delta := m.Base - f.ImageBase; delta != 0 {
		e.relocate(m, delta)
		// patch ImageBase in the mapped header
		peOff := uint64(e.Mem.R32(m.Base + 0x3C))
		e.Mem.W64(m.Base+peOff+24+24, m.Base)
	}
	if f.Entry != 0 {
		m.Entry = m.Base + uint64(f.Entry)
	}
	if d := f.Dirs[pe.DirException]; d.Size != 0 {
		m.pdata, m.pdataSize = m.Base+uint64(d.VA), uint64(d.Size)
	}
	e.parseExports(m)
	e.registerModule(m)
	return m, nil
}

// resolveUndo is a module resolved in the load in progress, and what its deps
// were.
type resolveUndo struct {
	m    *Module
	deps []*Module
}

// resolveModule resolves the imports of m, loading what it needs, and sets
// up its static TLS.
func (e *Emu) resolveModule(m *Module) error {
	if !m.Native || m.resolved {
		return nil
	}
	m.resolved = true // for circular imports
	done, n := false, len(e.ldr.resolving)
	e.ldr.resolving = append(e.ldr.resolving, resolveUndo{m, m.deps})
	defer func() {
		if !done { // nor can those rely on m that have been resolved meanwhile
			for _, u := range e.ldr.resolving[n:] {
				u.m.resolved, u.m.deps = false, u.deps
				e.freeTLS(u.m)
			}
		}
		if !done || n == 0 {
			e.ldr.resolving = e.ldr.resolving[:n]
		}
	}()
	if err := e.resolveImports(m); err != nil {
		return err
	}
	e.setupTLS(m)
	done = true
	return nil
}

func (e *Emu) relocate(m *Module, delta uint64) {
	d := m.PE.Dirs[pe.DirBaseReloc]
	p := m.Base + uint64(d.VA)
	end := p + uint64(d.Size)
	for p+8 <= end {
		page := uint64(e.Mem.R32(p))
		bs := uint64(e.Mem.R32(p + 4))
		if bs < 8 {
			break
		}
		for q := p + 8; q < p+bs; q += 2 {
			v := e.Mem.R16(q)
			typ, off := v>>12, uint64(v&0xFFF)
			a := m.Base + page + off
			switch typ {
			case 10:
				e.Mem.W64(a, e.Mem.R64(a)+delta)
			case 3:
				e.Mem.W32(a, e.Mem.R32(a)+uint32(delta))
			}
		}
		p += bs
	}
}

func (e *Emu) parseExports(m *Module) {
	d := m.PE.Dirs[pe.DirExport]
	if d.Size == 0 {
		return
	}
	ed := m.Base + uint64(d.VA)
	edEnd := ed + uint64(d.Size)
	ordBase := e.Mem.R32(ed + 16)
	nf := e.Mem.R32(ed + 20)
	nn := e.Mem.R32(ed + 24)
	aof := m.Base + uint64(e.Mem.R32(ed+28))
	aon := m.Base + uint64(e.Mem.R32(ed+32))
	aoo := m.Base + uint64(e.Mem.R32(ed+36))
	addrOf := func(i uint32) (uint64, string) {
		rva := uint64(e.Mem.R32(aof + 4*uint64(i)))
		a := m.Base + rva
		if a >= ed && a < edEnd {
			return 0, e.Mem.CStr(a)
		}
		return a, ""
	}
	for i := uint32(0); i < nf; i++ {
		a, fwd := addrOf(i)
		if fwd != "" {
			m.ordFwd[ordBase+i] = fwd
		} else if a != m.Base {
			m.ordinals[ordBase+i] = a
		}
	}
	for i := uint32(0); i < nn; i++ {
		name := e.Mem.CStr(m.Base + uint64(e.Mem.R32(aon+4*uint64(i))))
		idx := uint32(e.Mem.R16(aoo + 2*uint64(i)))
		a, fwd := addrOf(idx)
		if fwd != "" {
			m.forward[name] = fwd
		} else {
			m.exports[name] = a
		}
	}
}

func (e *Emu) resolveImports(m *Module) error {
	d := m.PE.Dirs[pe.DirImport]
	if d.Size == 0 {
		return nil
	}
	for p := m.Base + uint64(d.VA); ; p += 20 {
		ilt := uint64(e.Mem.R32(p))
		nameRVA := e.Mem.R32(p + 12)
		iat := uint64(e.Mem.R32(p + 16))
		if nameRVA == 0 && iat == 0 {
			break
		}
		dll := e.Mem.CStr(m.Base + uint64(nameRVA))
		dm, err := e.LoadDLL(dll)
		if err != nil {
			return err
		}
		if !slices.Contains(m.deps, dm) {
			m.deps = append(m.deps, dm)
		}
		if ilt == 0 {
			ilt = iat
		}
		for i := uint64(0); ; i++ {
			v := e.Mem.R64(m.Base + ilt + 8*i)
			if v == 0 {
				break
			}
			var a uint64
			if v>>63 != 0 {
				a, err = e.resolveImport(dm, dll, "", uint32(v&0xFFFF), true)
			} else {
				name := e.Mem.CStr(m.Base + (v & 0x7FFFFFFF) + 2)
				a, err = e.resolveImport(dm, dll, name, 0, false)
			}
			if err != nil {
				return err
			}
			e.Mem.W64(m.Base+iat+8*i, a)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// static TLS

func (e *Emu) setupTLS(m *Module) {
	d := m.PE.Dirs[pe.DirTLS]
	if d.Size == 0 {
		return
	}
	td := m.Base + uint64(d.VA)
	m.tlsStart = e.Mem.R64(td)
	m.tlsEnd = e.Mem.R64(td + 8)
	m.tlsIndexPtr = e.Mem.R64(td + 16)
	m.tlsCallback = e.Mem.R64(td + 24)
	m.tlsZero = uint64(e.Mem.R32(td + 32))
	if i := slices.Index(e.tlsModules, nil); i >= 0 { // of an unloaded DLL
		m.tlsIndex = i
		e.tlsModules[i] = m
	} else {
		m.tlsIndex = len(e.tlsModules)
		e.tlsModules = append(e.tlsModules, m)
	}
	if m.tlsIndexPtr != 0 {
		e.Mem.W32(m.tlsIndexPtr, uint32(m.tlsIndex))
	}
	// allocate for existing threads
	for _, t := range e.threads {
		e.allocThreadTLS(t)
	}
}

// allocThreadTLS (re)builds the ThreadLocalStoragePointer array for t.
func (e *Emu) allocThreadTLS(t *Thread) {
	if len(e.tlsModules) == 0 {
		return
	}
	arr := e.Mem.R64(t.TEB + 0x58)
	n := uint64(len(e.tlsModules))
	newArr := e.heapAlloc(8*(n+8), true)
	if arr != 0 {
		// copy existing pointers
		for i := uint64(0); i < n; i++ {
			// old array might be shorter; it is zero-filled by heap on growth
			v := uint64(0)
			if e.heapSize(arr) >= 8*(i+1) {
				v = e.Mem.R64(arr + 8*i)
			}
			e.Mem.W64(newArr+8*i, v)
		}
	}
	for i, m := range e.tlsModules {
		slot := newArr + 8*uint64(i)
		if m == nil || e.Mem.R64(slot) != 0 {
			continue
		}
		tsize := m.tlsEnd - m.tlsStart
		blk := e.heapAlloc(tsize+m.tlsZero+16, true)
		if tsize > 0 {
			e.Mem.Move(blk, m.tlsStart, tsize)
		}
		e.Mem.W64(slot, blk)
	}
	e.Mem.W64(t.TEB+0x58, newArr)
}

// callTLSCallbacks invokes the module's TLS callbacks with reason.
func (e *Emu) callTLSCallbacks(m *Module, reason uint64) {
	if m.tlsCallback == 0 {
		return
	}
	for p := m.tlsCallback; ; p += 8 {
		cb := e.Mem.R64(p)
		if cb == 0 {
			break
		}
		if m == e.exe && reason != dllProcessDetach {
			e.CallGuest(cb, m.Base, reason, 0)
		} else if _, g := e.callGuarded(cb, m.Base, reason, 0); g.raised {
			e.dllException(m, g)
			break
		}
	}
}

func (e *Emu) dllException(m *Module, g excGuard) {
	e.warnOnce("dllexc"+m.Name, "%s: exception %#08x (%s) in DllMain or a TLS callback", m.Name, g.code, excName(g.code))
}

const (
	dllProcessDetach = 0
	dllProcessAttach = 1
	dllThreadAttach  = 2
	dllThreadDetach  = 3
)

// callDllMain calls the TLS callbacks and the entry point of a native DLL.
// The error of an attach call that fails has the code for LoadLibrary.
func (e *Emu) callDllMain(m *Module, reason, reserved uint64) error {
	e.callTLSCallbacks(m, reason)
	if m.Entry == 0 || !m.PE.IsDLL() {
		return nil
	}
	r, g := e.callGuarded(m.Entry, m.Base, reason, reserved)
	if g.raised {
		e.dllException(m, g)
		return &dllError{ntToWin(g.code), fmt.Errorf("exception %#08x in DllMain of %s", g.code, m.Name)}
	}
	if uint32(r) == 0 {
		return &dllError{errDLLInitFailed, fmt.Errorf("DllMain of %s failed", m.Name)}
	}
	return nil
}

// initModule attaches a native DLL, deps first. When it or one of them fails
// nothing is undone here (but the failing one gets its detach call).
func (e *Emu) initModule(m *Module) error {
	if !m.Native || m.initing || m.initDone && !m.fwdNew {
		return nil
	}
	m.initing = true
	defer func() { m.initing = false }()
	if err := e.initDeps(m); err != nil || m.initDone {
		return err
	}
	if m == e.exe {
		m.initDone = true
		return nil
	}
	if err := e.attachModule(m); err != nil {
		e.callDllMain(m, dllProcessDetach, 0)
		return err
	}
	m.initDone = true
	e.ldr.initOrder = append(e.ldr.initOrder, m)
	return nil
}

func (e *Emu) attachModule(m *Module) error {
	m.attaching = true
	defer func() { m.attaching = false }()
	return e.callDllMain(m, dllProcessAttach, b2u(m.static))
}

func (e *Emu) initDeps(m *Module) error {
	m.fwdNew = false
	for i := 0; i < len(m.deps); i++ {
		dm := m.deps[i]
		if err := e.initModule(dm); err != nil {
			m.fwdNew = true
			if (m.initDone || m.attaching) && !dm.initDone { // m goes on without it
				m.deps = slices.DeleteFunc(m.deps, func(x *Module) bool { return x == dm })
			}
			return err
		}
	}
	return nil
}

// threadAttach prepares a new thread; false: it has to wait for the loader
// lock first.
func (e *Emu) threadAttach(t *Thread) bool {
	if t.kernel {
		return true
	}
	if !e.ldrEnter() {
		return false
	}
	defer e.ldrLeave(t)
	e.allocThreadTLS(t)
	for _, m := range slices.Clone(e.ldr.initOrder) {
		if m.wantsThreadCB() {
			e.callDllMain(m, dllThreadAttach, 0)
		}
	}
	e.exeThreadCB(dllThreadAttach)
	return true
}

// threadDetach is the end of a thread that holds the loader lock.
func (e *Emu) threadDetach(t *Thread) {
	// best effort, but a process exit requested meanwhile (by a callback, or
	// by another thread scheduled during it) must still end the process
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(processExit); ok {
				panic(r)
			}
		}
	}()
	e.detachThread(t)
	e.flsThreadExit(t)
}

func (e *Emu) detachThread(t *Thread) {
	defer e.ldrLeave(t)
	for _, m := range slices.Backward(slices.Clone(e.ldr.initOrder)) {
		if m.wantsThreadCB() {
			e.callDllMain(m, dllThreadDetach, 0)
		}
	}
	e.exeThreadCB(dllThreadDetach)
}

// wantsThreadCB reports whether m gets DLL_THREAD_ATTACH and _DETACH.
func (m *Module) wantsThreadCB() bool { return m.initDone && !m.noThreadCB }

// exeThreadCB calls the TLS callbacks of the program, always after the DLLs.
func (e *Emu) exeThreadCB(reason uint64) {
	if e.exe != nil && e.exe.wantsThreadCB() {
		e.callTLSCallbacks(e.exe, reason)
	}
}
