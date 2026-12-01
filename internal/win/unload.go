package win

// Reference counts and unloading of DLLs.
//
// A native module stays while it is in use: the program itself, modules
// pinned (GetModuleHandleEx) or with references of LoadLibrary and
// GetModuleHandleEx, modules whose DllMain is being called to attach, and
// what those import or forward to. The rest is detached, the last
// initialised first, and then unmapped, all at once when the detach calls
// are over. Emulated DLLs are never unloaded.

import "slices"

// ldrState is the state of the loader of a process.
type ldrState struct {
	initOrder []*Module // initialised DLLs, in the order of their DllMain calls
	data      []*Module // data-file and image-resource mappings
	unloading bool      // unloadUnused is at work
	users     map[*Thread]int
	// the thread that ends the process: it detaches the DLLs, and nothing is
	// unloaded any more
	exitThread *Thread
	exitCode   uint32 // of the process, once there is an exitThread
	resolving  []resolveUndo
}

// The loader lock: a thread that loads or unloads, starts or ends waits while
// another one is doing so. One that is back from a DllMain, but has Go frames
// of others above its own (parked), is not waited for: those may be the ones
// of the waiting thread.

// ldrEnter takes the loader lock for the current API call; if it has to wait
// (false) the call must return at once, it is executed again later.
func (e *Emu) ldrEnter() bool {
	t := e.Cur
	free := func() bool {
		for u := range e.ldr.users {
			if u != t && !u.exited && !u.parked {
				return false
			}
		}
		return true
	}
	if !free() {
		e.block(free, infinite)
		return false
	}
	e.endWaitIf()
	e.ldrHold()
	return true
}

// ldrHold makes others wait without waiting itself.
func (e *Emu) ldrHold() {
	if e.ldr.users == nil {
		e.ldr.users = map[*Thread]int{}
	}
	e.ldr.users[e.Cur]++
}

// ldrLeave undoes ldrEnter or ldrHold of thread t.
func (e *Emu) ldrLeave(t *Thread) {
	if e.ldr.users[t]--; e.ldr.users[t] <= 0 {
		delete(e.ldr.users, t)
	}
}

// frozen reports a thread that must not run any more: the process is ending,
// and its exit thread can go on or will when a timeout is over. If it waits
// for something without one, the others run to bring that about.
func (e *Emu) frozen(t *Thread) bool {
	x := e.ldr.exitThread
	return x != nil && t != x && !t.kernel && !x.exited && !x.parked && x.suspend == 0 &&
		!(x.waiting && x.waitDeadline.IsZero())
}

// exitLocked is called by a thread that has to wait for a lock. The exit
// thread would wait for one that has ended: the process is over.
func (e *Emu) exitLocked() {
	if e.ldr.exitThread == e.Cur {
		e.exitProcess(e.ldr.exitCode)
	}
}

// moduleByBase finds the module with the handle h.
func (e *Emu) moduleByBase(h uint64) *Module {
	for _, m := range e.modules {
		if m.Base == h {
			return m
		}
	}
	return nil
}

// freeModule is FreeLibrary: it drops a reference to the module h, and
// unloads what is not used any more. It returns 0 or a Win32 error. The
// caller holds the loader lock.
func (e *Emu) freeModule(h uint64) uint32 {
	if h == 0 {
		return errInvalidHandle
	}
	if h&3 != 0 { // a data-file or image-resource mapping
		i := slices.IndexFunc(e.ldr.data, func(m *Module) bool { return m.Base == h&^3 })
		if i < 0 {
			return 193 // ERROR_BAD_EXE_FORMAT
		}
		e.unmapImage(e.ldr.data[i])
		e.ldr.data = slices.Delete(e.ldr.data, i, i+1)
		return 0
	}
	m := e.moduleByBase(h)
	if m == nil {
		return errModNotFound
	}
	if !m.Native || e.ldr.exitThread != nil {
		return 0
	}
	if m.refs > 0 {
		m.refs--
	}
	if m.refs == 0 {
		e.unloadUnused()
	}
	return 0
}

// usedModules is the set of native modules in use.
func (e *Emu) usedModules() map[*Module]bool {
	used := map[*Module]bool{}
	var add func(m *Module)
	add = func(m *Module) {
		if m.Native && !used[m] {
			used[m] = true
			for _, dm := range m.deps {
				add(dm)
			}
		}
	}
	for _, m := range e.modules {
		if m == e.exe || m.refs > 0 || m.pinned || m.initing {
			add(m)
		}
	}
	return used
}

// unloadUnused detaches and unmaps the modules not in use. Called by a
// detach call, it leaves that to the caller further up.
func (e *Emu) unloadUnused() {
	if e.ldr.unloading || e.ldr.exitThread != nil {
		return
	}
	e.ldr.unloading = true
	defer func() { e.ldr.unloading = false }()
	for {
		// the detach calls may load and free others
		used := e.usedModules()
		i := len(e.ldr.initOrder) - 1
		for i >= 0 && used[e.ldr.initOrder[i]] {
			i--
		}
		if i < 0 {
			e.dropModules(used)
			return
		}
		e.detachModule(e.ldr.initOrder[i], 0)
	}
}

// detachModule sends DLL_PROCESS_DETACH; reserved is 0 for an unload.
func (e *Emu) detachModule(m *Module, reserved uint64) {
	i := slices.Index(e.ldr.initOrder, m)
	e.ldr.initOrder = slices.Delete(e.ldr.initOrder, i, i+1)
	m.initDone = false
	e.callDllMain(m, dllProcessDetach, reserved)
}

// dropModules removes the native modules that are not in used.
func (e *Emu) dropModules(used map[*Module]bool) {
	var keep, dead []*Module // keep is a new slice: e.modules may be being walked
	for _, m := range e.modules {
		if m.Native && !used[m] {
			dead = append(dead, m)
		} else {
			keep = append(keep, m)
		}
	}
	if dead == nil {
		return
	}
	e.modules = keep
	for _, m := range dead {
		for key, mm := range e.modByName {
			if mm != m {
				continue
			}
			delete(e.modByName, key)
			if i := slices.IndexFunc(keep, func(o *Module) bool { return lower(o.Name) == key }); i >= 0 {
				e.modByName[key] = keep[i]
			}
		}
		e.removeLdrEntry(m)
		e.freeTLS(m)
		in := func(t dynFuncTable) bool { return t.table-m.Base < m.Size }
		e.funcTables = slices.DeleteFunc(e.funcTables, in)
		e.unmapImage(m)
	}
}

// unmapImage unmaps the image of m.
func (e *Emu) unmapImage(m *Module) {
	e.Mem.Unmap(m.Base)
}

// removeLdrEntry unlinks m from the PEB loader lists.
func (e *Emu) removeLdrEntry(mod *Module) {
	ent := mod.ldrEntry
	if ent == 0 {
		return
	}
	for i := range uint64(3) {
		link := ent + i*0x10
		next, prev := e.Mem.R64(link), e.Mem.R64(link+8)
		e.Mem.W64(prev, next)
		e.Mem.W64(next+8, prev)
	}
	for _, a := range []uint64{e.Mem.R64(ent + 0x50), e.Mem.R64(ent + 0x60), ent} { // the names
		e.heap.freeBlock(a)
	}
	mod.ldrEntry = 0
}

// freeTLS frees the static TLS slot of m and its blocks in all threads.
func (e *Emu) freeTLS(m *Module) {
	i := slices.Index(e.tlsModules, m)
	if i < 0 {
		return
	}
	e.tlsModules[i] = nil
	for _, t := range e.threads {
		arr := e.Mem.R64(t.TEB + 0x58)
		if arr == 0 || e.heapSize(arr) < 8*uint64(i+1) {
			continue
		}
		e.heap.freeBlock(e.Mem.R64(arr + 8*uint64(i)))
		e.Mem.W64(arr+8*uint64(i), 0)
	}
}

func init() {
	k := dK32
	free := func(e *Emu) (code uint32, ok bool) {
		if !e.ldrEnter() {
			return 0, false
		}
		defer e.ldrLeave(e.Cur)
		return e.freeModule(e.Arg(0)), true
	}
	reg(k, "FreeLibrary", func(e *Emu) uint64 {
		if code, ok := free(e); ok && code != 0 {
			return e.fail(code)
		}
		return 1
	})
	reg(k, "FreeLibraryAndExitThread", func(e *Emu) uint64 {
		code := e.Arg32(1)
		if _, ok := free(e); ok {
			e.exitThread(code)
		}
		return 0
	})
	reg(dNt, "LdrUnloadDll", func(e *Emu) uint64 {
		if code, ok := free(e); ok && code != 0 {
			return statusDLLNotFd
		}
		return 0
	})
}
