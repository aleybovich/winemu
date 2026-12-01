package win

// Process, thread and module enumeration: Toolhelp32 snapshots and psapi.
// They show the guest processes of the session; another process's threads
// and modules are read with that process stopped (withProcess).

import (
	"strings"

	"winemu/internal/mem"
)

const (
	th32Heaplist = 0x1
	th32Process  = 0x2
	th32Thread   = 0x4
	th32Module   = 0x8
	th32Module32 = 0x10
	th32Inherit  = 0x80000000
)

// modInfo is a module as the enumerations see it.
type modInfo struct {
	name, path  string
	base, entry uint64
	size        uint32
}

// threadInfo is a live thread.
type threadInfo struct{ tid, pid uint32 }

// snapObj is a Toolhelp32 snapshot.
type snapObj struct {
	procs   []procInfo
	nthread map[uint32]uint32 // pid -> live threads
	threads []threadInfo
	mods    []modInfo
	modPID  uint32
	pi, ti  int // next entry of Process32Next, Thread32Next
	mi      int
}

// modulesOf lists p's modules, the image first; ok is false for a process
// that has exited.
func (e *Emu) modulesOf(p *Process) (out []modInfo, ok bool) {
	if _, done := p.exitStatus(); done {
		return nil, false
	}
	e.withProcess(p, func(c *Emu) {
		if _, done := p.exitStatus(); done {
			return
		}
		ok = true
		add := func(m *Module) {
			out = append(out, modInfo{m.Name, m.winPath(), m.Base, m.Entry, uint32(m.Size)})
		}
		if c.exe != nil {
			add(c.exe)
		}
		for _, m := range c.modules {
			if m != c.exe {
				add(m)
			}
		}
	})
	return out, ok
}

// winPath is the module's Windows path.
func (m *Module) winPath() string {
	if m.WinPath != "" {
		return m.WinPath
	}
	return `C:\windows\system32\` + m.Name
}

// threadsOf lists p's live threads: of a process that ends, the one that
// ends it.
func (e *Emu) threadsOf(p *Process) (out []threadInfo) {
	e.withProcess(p, func(c *Emu) {
		for _, t := range c.threads {
			if x := c.ldr.exitThread; !t.exited && (x == nil || x == t) {
				out = append(out, threadInfo{t.ID, p.pid})
			}
		}
	})
	return out
}

func (e *Emu) createSnapshot(flags, pid uint32) uint64 {
	if flags&^uint32(th32Heaplist|th32Process|th32Thread|th32Module|th32Module32|th32Inherit) != 0 || flags&^uint32(th32Inherit) == 0 {
		return e.failH(errInvalidParameter)
	}
	s := &snapObj{nthread: map[uint32]uint32{}}
	if flags&(th32Process|th32Thread) != 0 {
		s.procs = e.k.processList()
		for _, p := range s.procs {
			ts := e.threadsOf(p.p)
			s.nthread[p.p.pid] = uint32(len(ts))
			s.threads = append(s.threads, ts...)
		}
	}
	if flags&(th32Module|th32Module32) != 0 {
		p := e.proc
		if pid != 0 && pid != p.pid {
			if p = e.k.process(pid); p == nil {
				return e.failH(errInvalidParameter)
			}
		}
		mods, ok := e.modulesOf(p)
		if !ok {
			return e.failH(errPartialCopy)
		}
		s.mods, s.modPID = mods, p.pid
	}
	if flags&th32Process == 0 {
		s.procs = nil
	}
	if flags&th32Thread == 0 {
		s.threads = nil
	}
	h := e.handles.add(s)
	e.handles.setInherit(h, flags&th32Inherit != 0)
	return h
}

// baseName is the last component of a Windows path.
func baseName(p string) string { return p[strings.LastIndexAny(p, `\/`)+1:] }

// putFixed writes s into a fixed array of n characters (truncated, NUL
// terminated).
func (e *Emu) putFixed(wide bool, a uint64, n int, s string) {
	if wide {
		u := utf8ToUnits([]byte(s))
		u = u[:min(len(u), n-1)]
		e.Mem.WriteUnits(a, append(u, 0))
		return
	}
	e.Mem.WriteCStr(a, s[:min(len(s), n-1)])
}

// snapNext is the common part of the First/Next functions: entry i of n.
// first resets the position. It returns -1 with the last error set at the
// end of the list or for a bad handle or entry size.
func (e *Emu) snapNext(size uint32, first bool, pos func(*snapObj) (*int, int)) (*snapObj, int) {
	s, ok := e.handles.get(e.Arg(0)).(*snapObj)
	if !ok {
		e.SetLastError(errInvalidHandle)
		return nil, -1
	}
	if e.Arg(1) == 0 {
		e.SetLastError(errInvalidParameter)
		return nil, -1
	}
	if e.Mem.R32(e.Arg(1)) < size { // dwSize
		e.SetLastError(errBadLength)
		return nil, -1
	}
	p, n := pos(s)
	if first {
		*p = 0
	}
	if *p >= n {
		e.SetLastError(errNoMoreFiles)
		return nil, -1
	}
	*p++
	return s, *p - 1
}

// charSize is the size of n characters.
func charSize(wide bool, n uint32) uint32 {
	if wide {
		return 2 * n
	}
	return n
}

func (e *Emu) process32(wide, first bool) uint64 {
	size := (44 + charSize(wide, 260) + 7) &^ 7
	s, i := e.snapNext(size, first, func(s *snapObj) (*int, int) { return &s.pi, len(s.procs) })
	if i < 0 {
		return 0
	}
	p, a, m := s.procs[i], e.Arg(1), e.Mem
	m.Fill(a+4, 0, uint64(size-4))
	m.W32(a+8, p.p.pid)
	m.W32(a+28, s.nthread[p.p.pid])
	m.W32(a+32, p.parent)
	m.W32(a+36, 8) // normal priority class
	e.putFixed(wide, a+44, 260, baseName(p.image))
	return 1
}

func (e *Emu) thread32(first bool) uint64 {
	s, i := e.snapNext(28, first, func(s *snapObj) (*int, int) { return &s.ti, len(s.threads) })
	if i < 0 {
		return 0
	}
	t, a, m := s.threads[i], e.Arg(1), e.Mem
	m.Fill(a+4, 0, 24)
	m.W32(a+8, t.tid)
	m.W32(a+12, t.pid)
	m.W32(a+16, 8)
	return 1
}

func (e *Emu) module32(wide, first bool) uint64 {
	size := (48 + charSize(wide, 256) + charSize(wide, 260) + 7) &^ 7
	s, i := e.snapNext(size, first, func(s *snapObj) (*int, int) { return &s.mi, len(s.mods) })
	if i < 0 {
		return 0
	}
	o, a, m := s.mods[i], e.Arg(1), e.Mem
	m.Fill(a+4, 0, uint64(size-4))
	m.W32(a+4, 1)
	m.W32(a+8, s.modPID)
	m.W32(a+12, 0xFFFF)
	m.W32(a+16, 0xFFFF)
	m.W64(a+24, o.base)
	m.W32(a+32, o.size)
	m.W64(a+40, o.base)
	e.putFixed(wide, a+48, 256, o.name)
	e.putFixed(wide, a+48+uint64(charSize(wide, 256)), 260, o.path)
	return 1
}

// moduleOf finds the module hmod (0: the image) of the process handle in
// argument 0.
func (e *Emu) moduleOf(hmod uint64) (modInfo, uint32) {
	p := e.procArg(0)
	if p == nil {
		return modInfo{}, errInvalidHandle
	}
	mods, ok := e.modulesOf(p)
	if !ok {
		return modInfo{}, errPartialCopy
	}
	for _, m := range mods {
		if hmod == 0 || m.base == hmod {
			return m, 0
		}
	}
	return modInfo{}, errInvalidHandle
}

// enumU writes as many of vals (32 or 64 bit) as fit in cb bytes at buf and
// the bytes needed (psapi style).
func (e *Emu) enumVals(buf uint64, cb uint32, needed uint64, size uint32, vals []uint64, all bool) uint64 {
	if needed == 0 || buf == 0 && cb != 0 {
		return e.fail(errNoAccess)
	}
	n := uint32(0)
	for _, v := range vals {
		if n+size > cb {
			break
		}
		if size == 8 {
			e.Mem.W64(buf+uint64(n), v)
		} else {
			e.Mem.W32(buf+uint64(n), uint32(v))
		}
		n += size
	}
	if all {
		n = size * uint32(len(vals))
	}
	e.Mem.W32(needed, n)
	return 1
}

func init() {
	k := dK32
	reg(k, "CreateToolhelp32Snapshot", func(e *Emu) uint64 { return e.createSnapshot(e.Arg32(0), e.Arg32(1)) })
	// the ANSI forms have no suffix
	for suffix, wide := range map[string]bool{"": false, "W": true} {
		reg(k, "Process32First"+suffix, func(e *Emu) uint64 { return e.process32(wide, true) })
		reg(k, "Process32Next"+suffix, func(e *Emu) uint64 { return e.process32(wide, false) })
		reg(k, "Module32First"+suffix, func(e *Emu) uint64 { return e.module32(wide, true) })
		reg(k, "Module32Next"+suffix, func(e *Emu) uint64 { return e.module32(wide, false) })
	}
	reg(k, "Thread32First", func(e *Emu) uint64 { return e.thread32(true) })
	reg(k, "Thread32Next", func(e *Emu) uint64 { return e.thread32(false) })

	regAW(k, "QueryFullProcessImageName", func(e *Emu, w bool) uint64 {
		p := e.procArg(0)
		if p == nil {
			return e.fail(errInvalidHandle)
		}
		path := p.imagePath()
		if e.Arg32(1)&1 != 0 { // PROCESS_NAME_NATIVE
			path = e.nativePath(path)
		}
		n := e.Mem.R32(e.Arg(3))
		if strLen(path, w) >= n {
			return e.fail(errInsufficientBuf)
		}
		e.Mem.W32(e.Arg(3), uint32(e.putStr(w, e.Arg(2), n, path)))
		return 1
	})

	// psapi.dll, and the same functions with a K32 prefix in kernel32
	ps := func(name string, f Fn) {
		reg("psapi.dll", name, f)
		reg(k, "K32"+name, f)
	}
	psAW := func(name string, f func(e *Emu, w bool) uint64) {
		regAW("psapi.dll", name, f)
		regAW(k, "K32"+name, f)
	}
	ps("GetProcessMemoryInfo", func(e *Emu) uint64 { return processMemInfo(e, e.Arg(1), e.Arg32(2)) })
	ps("EnumProcesses", func(e *Emu) uint64 {
		var pids []uint64
		for _, p := range e.k.processList() {
			pids = append(pids, uint64(p.p.pid))
		}
		return e.enumVals(e.Arg(0), e.Arg32(1), e.Arg(2), 4, pids, false)
	})
	enumModules := func(e *Emu) uint64 {
		p := e.procArg(0)
		if p == nil {
			return e.fail(errInvalidHandle)
		}
		mods, ok := e.modulesOf(p)
		if !ok {
			return e.fail(errPartialCopy)
		}
		var bases []uint64
		for _, m := range mods {
			bases = append(bases, m.base)
		}
		return e.enumVals(e.Arg(1), e.Arg32(2), e.Arg(3), 8, bases, true)
	}
	ps("EnumProcessModules", enumModules)
	ps("EnumProcessModulesEx", func(e *Emu) uint64 {
		if f := e.Arg32(4); f > 3 {
			return e.fail(errInvalidParameter)
		} else if f == 1 { // LIST_MODULES_32BIT: none
			return e.enumVals(e.Arg(1), e.Arg32(2), e.Arg(3), 8, nil, true)
		}
		return enumModules(e)
	})
	ps("GetModuleInformation", func(e *Emu) uint64 {
		m, code := e.moduleOf(e.Arg(1))
		if code != 0 {
			return e.fail(code)
		}
		if e.Arg32(3) < 24 {
			return e.fail(errInsufficientBuf)
		}
		a := e.Arg(2)
		e.Mem.W64(a, m.base)
		e.Mem.W32(a+8, m.size)
		e.Mem.W32(a+12, 0)
		e.Mem.W64(a+16, m.entry)
		return 1
	})
	modName := func(base bool) func(e *Emu, w bool) uint64 {
		return func(e *Emu, w bool) uint64 {
			m, code := e.moduleOf(e.Arg(1))
			if code != 0 {
				return e.fail(code)
			}
			s := m.path
			if base {
				s = m.name
			}
			return e.truncStr(w, e.Arg(2), e.Arg32(3), s)
		}
	}
	psAW("GetModuleFileNameEx", modName(false))
	psAW("GetModuleBaseName", modName(true))
	psAW("GetProcessImageFileName", func(e *Emu, w bool) uint64 {
		p := e.procArg(0)
		if p == nil {
			return e.fail(errInvalidHandle)
		}
		s := e.nativePath(p.imagePath())
		if strLen(s, w) >= e.Arg32(2) {
			return e.fail(errInsufficientBuf)
		}
		return e.putStr(w, e.Arg(1), e.Arg32(2), s)
	})
	ps("QueryWorkingSetEx", func(e *Emu) uint64 {
		p := e.procArg(0)
		if p == nil {
			return e.fail(errInvalidHandle)
		}
		n := uint64(e.Arg32(2)) / 16
		if e.Arg32(2)%16 != 0 || n == 0 {
			return e.fail(errBadLength)
		}
		addrs := make([]uint64, n)
		for i := range addrs {
			addrs[i] = e.Mem.R64(e.Arg(1) + 16*uint64(i))
		}
		attrs := make([]uint64, n)
		e.withProcess(p, func(c *Emu) {
			for i, a := range addrs {
				in := vmQuery(c.Mem, a)
				if in.state != memCommitFlag {
					continue
				}
				// Valid, ShareCount 1, protection; Shared for sections
				v := 1 | 1<<1 | uint64(in.prot&0x7FF)<<4
				if in.typ == mem.MemMapped {
					v |= 1 << 15
				}
				attrs[i] = v
			}
		})
		for i, v := range attrs {
			e.Mem.W64(e.Arg(1)+16*uint64(i)+8, v)
		}
		return 1
	})
}
