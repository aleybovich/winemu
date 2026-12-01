package win

// Small kernel32 / ntdll functions that belong to no larger group.

import (
	"net"
	"os"
	"strings"
	"unicode/utf16"

	"winemu/internal/mem"
)

const statusFailFast = 0xC0000602 // STATUS_FAIL_FAST_EXCEPTION

// raiseFailFast implements RaiseFailFastException: no handler sees the
// exception, the process ends with its code.
func (e *Emu) raiseFailFast(rec, ctx uint64, flags uint32) uint64 {
	x := e.callerContext()
	if ctx != 0 {
		x = e.readContext(ctx)
	}
	g := &guestException{code: statusFailFast, flags: excNoncontinuable, ctx: x, addr: x.Rip}
	if rec != 0 {
		g.code = e.Mem.R32(rec)
		for i := range min(e.Mem.R32(rec+0x18), 15) {
			g.params = append(g.params, e.Mem.R64(rec+0x20+8*uint64(i)))
		}
	}
	e.fatalException(g, "raised by RaiseFailFastException")
	return 0
}

// captureStack implements RtlCaptureStackBackTrace: the return addresses on
// the caller's stack, its own first.
func (e *Emu) captureStack(skip, n uint32, out, hash uint64) uint64 {
	x := e.callerContext()
	var frames []uint64
	r := e.protect(func() {
		for len(frames) < int(n) {
			switch {
			case x.Rip == e.retThunk: // an emulated API that called back: no frame of its own
			case skip > 0:
				skip--
			default:
				frames = append(frames, x.Rip)
			}
			if _, _, _, _, _, ok := e.unwindFrame(0, &x); !ok || x.Rip == 0 || x.Rip == e.exitThunk {
				return
			}
		}
	})
	if _, fault := r.(*mem.Fault); r != nil && !fault { // a fault ends the walk
		panic(r)
	}
	sum := uint32(0)
	for i, f := range frames {
		e.Mem.W64(out+8*uint64(i), f)
		sum += uint32(f)
	}
	if hash != 0 {
		e.Mem.W32(hash, sum)
	}
	return uint64(len(frames))
}

// needCurrentDirectory implements NeedCurrentDirectoryForExePath.
func (e *Emu) needCurrentDirectory(name string) bool {
	if strings.Contains(name, `\`) {
		return true
	}
	_, set := e.getEnv("NoDefaultCurrentDirectoryInExePath")
	return !set
}

// growFind returns the index in e.funcTables of a growable function table.
func (e *Emu) growFind(h uint64) int {
	id, ok := e.growTables[h]
	if !ok {
		return -1
	}
	for i, t := range e.funcTables {
		if t.table == id.table && t.base == id.base {
			return i
		}
	}
	return -1
}

// resNames lists the names of the resources of a type.
func (e *Emu) resNames(hmod uint64, typ resKey) (names []resKey, code uint32) {
	defer resFault(&code)
	rs, code := e.resourceSection(hmod)
	if code != 0 {
		return nil, code
	}
	td, ok := e.resFind(rs, rs, typ)
	if !ok {
		return nil, errResTypeNotFound
	}
	e.resEntries(td, func(n, _ uint32) bool {
		if n&0x80000000 == 0 {
			names = append(names, resKey{id: n & 0xFFFF})
			return true
		}
		s := rs + uint64(n&0x7FFFFFFF)
		u := make([]uint16, e.Mem.R16(s))
		for i := range u {
			u[i] = e.Mem.R16(s + 2 + 2*uint64(i))
		}
		names = append(names, resKey{name: string(utf16.Decode(u)), isStr: true})
		return true
	})
	return names, 0
}

// enumResourceNames implements EnumResourceNames(Ex)A/W.
func (e *Emu) enumResourceNames(wide bool) uint64 {
	hmod, typ, fn, lp := e.Arg(0), e.Arg(1), e.Arg(2), e.Arg(3)
	tk, ok := e.resKeyArg(typ, wide)
	if !ok {
		return e.fail(errInvalidParameter)
	}
	keys, code := e.resNames(hmod, tk)
	if code != 0 {
		return e.fail(code)
	}
	var names []uint64
	for _, k := range keys {
		switch u := utf16.Encode([]rune(k.name)); {
		case !k.isStr:
			names = append(names, uint64(k.id)) // MAKEINTRESOURCE
		case wide:
			a := e.heapAlloc(uint64(2*len(u)+2), true)
			e.Mem.WriteUnits(a, append(u, 0))
			names = append(names, a)
		default:
			a := e.heapAlloc(uint64(len(k.name)+1), true)
			e.Mem.WriteCStr(a, k.name)
			names = append(names, a)
		}
	}
	stopped := false
	for _, n := range names {
		if uint32(e.CallGuest(fn, hmod, typ, n, lp)) == 0 {
			stopped = true
			break
		}
	}
	for _, n := range names {
		if n >= 0x10000 {
			e.heap.freeBlock(n)
		}
	}
	if stopped {
		return e.fail(errResEnumUserStop)
	}
	return 1
}

// findStreamObj is a FindFirstStream handle: files have one stream.
type findStreamObj struct{}

func init() {
	k := dK32
	reg(k, "RaiseFailFastException", func(e *Emu) uint64 { return e.raiseFailFast(e.Arg(0), e.Arg(1), e.Arg32(2)) })
	capture := func(e *Emu) uint64 { return e.captureStack(e.Arg32(0), e.Arg32(1), e.Arg(2), e.Arg(3)) }
	reg(k+","+dNt, "RtlCaptureStackBackTrace", capture)
	reg(k, "CaptureStackBackTrace", capture)
	reg(k, "GetCurrentThreadStackLimits", func(e *Emu) uint64 {
		e.Mem.W64(e.Arg(0), e.Mem.R64(e.Cur.TEB+0x1478)) // DeallocationStack
		e.Mem.W64(e.Arg(1), e.Mem.R64(e.Cur.TEB+8))      // StackBase
		return 0
	})
	// Guest threads of a process run one at a time on one goroutine, and
	// stores to memory shared between processes are sequentially consistent.
	reg(k, "FlushProcessWriteBuffers", retZero)
	reg(k, "SetHandleCount", func(e *Emu) uint64 { return uint64(e.Arg32(0)) })
	regAW(k, "NeedCurrentDirectoryForExePath", func(e *Emu, w bool) uint64 {
		return b2u(e.needCurrentDirectory(e.strArg(0, w)))
	})
	regAW(k, "GetNamedPipeHandleState", func(e *Emu, w bool) uint64 {
		state, inst, coll, timeout, user, nuser := e.Arg(1), e.Arg(2), e.Arg(3), e.Arg(4), e.Arg(5), e.Arg32(6)
		x := e.npEndOf(e.Arg(0))
		var mode, n uint32
		client := ""
		switch {
		case x != nil:
			if coll != 0 || timeout != 0 { // both ends are on this computer
				return e.fail(errInvalidParameter)
			}
			x.k().mu.Lock()
			if x.readMsg {
				mode |= pipeReadmodeMessage
			}
			if x.nowait {
				mode |= pipeNowait
			}
			n = uint32(len(x.inst.p.insts))
			if x.server && x.inst.state == npConnected {
				client = e.fs.user
			}
			x.k().mu.Unlock()
			if user != 0 && client == "" {
				return e.fail(errCannotImpersonate)
			}
		default:
			fo := e.fileObj(e.Arg(0))
			if fo == nil {
				return e.fail(errInvalidHandle)
			}
			if fo.kind != filePipe || user != 0 {
				return e.fail(errInvalidFunction)
			}
			n = 1
		}
		if user != 0 {
			if strLen(client, w) >= nuser {
				return e.fail(errInsufficientBuf)
			}
			e.writeStr(w, user, client)
		}
		if state != 0 {
			e.Mem.W32(state, mode)
		}
		if inst != 0 {
			e.Mem.W32(inst, n)
		}
		return 1
	})

	// NUMA: one node with every processor
	reg(k, "GetNumaHighestNodeNumber", func(e *Emu) uint64 { e.Mem.W32(e.Arg(0), 0); return 1 })
	reg(k, "GetNumaNodeProcessorMask", func(e *Emu) uint64 {
		if e.Arg32(0)&0xFF != 0 {
			return e.fail(errInvalidParameter)
		}
		e.Mem.W64(e.Arg(1), 0xF)
		return 1
	})
	reg(k, "GetNumaNodeProcessorMaskEx", func(e *Emu) uint64 {
		if uint16(e.Arg(0)) != 0 {
			return e.fail(errInvalidParameter)
		}
		e.Mem.Fill(e.Arg(1), 0, 16)
		e.Mem.W64(e.Arg(1), 0xF)
		return 1
	})
	reg(k, "GetNumaProcessorNodeEx", func(e *Emu) uint64 {
		if e.Mem.R16(e.Arg(0)) != 0 || e.Mem.R8(e.Arg(0)+2) >= 4 {
			e.Mem.W16(e.Arg(1), 0xFFFF)
			return e.fail(errInvalidParameter)
		}
		e.Mem.W16(e.Arg(1), 0)
		return 1
	})
	reg(k, "GetProcessGroupAffinity", func(e *Emu) uint64 {
		if e.procArg(0) == nil {
			return e.fail(errInvalidHandle)
		}
		n := e.Mem.R16(e.Arg(1))
		e.Mem.W16(e.Arg(1), 1)
		if n < 1 {
			return e.fail(errInsufficientBuf)
		}
		e.Mem.W16(e.Arg(2), 0)
		return 1
	})
	reg(k, "GetThreadIdealProcessorEx", func(e *Emu) uint64 {
		if e.anyThreadOf(e.Arg(0)) == nil {
			return e.fail(errInvalidHandle)
		}
		e.Mem.W32(e.Arg(1), 0)
		return 1
	})
	reg(k, "VirtualAllocExNuma", func(e *Emu) uint64 {
		if n := e.Arg32(5); n != 0 && n != 0xFFFFFFFF { // NUMA_NO_PREFERRED_NODE
			return e.fail(errInvalidParameter)
		}
		return e.callAPI(k, "VirtualAllocEx")
	})

	// growable function tables
	reg(k+","+dNt, "RtlAddGrowableFunctionTable", func(e *Emu) uint64 {
		out, table, n, capacity, base := e.Arg(0), e.Arg(1), e.Arg32(2), e.Arg32(3), e.Arg(4)
		if n > capacity || out == 0 {
			return statusInvalidParam
		}
		h := e.heapAlloc(16, true)
		if e.growTables == nil {
			e.growTables = map[uint64]dynFuncTable{}
		}
		t := dynFuncTable{table, uint64(n), base}
		e.growTables[h] = t
		e.funcTables = append(e.funcTables, t)
		e.Mem.W64(out, h)
		return statusSuccess
	})
	reg(k+","+dNt, "RtlGrowFunctionTable", func(e *Emu) uint64 {
		if i := e.growFind(e.Arg(0)); i >= 0 {
			e.funcTables[i].count = uint64(e.Arg32(1))
		}
		return 0
	})
	reg(k+","+dNt, "RtlDeleteGrowableFunctionTable", func(e *Emu) uint64 {
		h := e.Arg(0)
		if i := e.growFind(h); i >= 0 {
			e.funcTables = append(e.funcTables[:i:i], e.funcTables[i+1:]...)
			delete(e.growTables, h)
			e.heap.freeBlock(h)
		}
		return 0
	})

	regAW(k, "EnumResourceNames", func(e *Emu, w bool) uint64 { return e.enumResourceNames(w) })
	regAW(k, "EnumResourceNamesEx", func(e *Emu, w bool) uint64 { return e.enumResourceNames(w) })

	// alternate data streams do not exist here: a file has its unnamed
	// stream, a directory none
	reg(k, "FindFirstStreamW", func(e *Emu) uint64 {
		if e.Arg32(1) != 0 || e.Arg32(3) != 0 { // FindStreamInfoStandard, no flags
			return e.failH(errInvalidParameter)
		}
		h := e.fs.toHost(e.strArg(0, true))
		st, err := os.Stat(h)
		if err != nil {
			return e.failH(winErrPath(err, h))
		}
		if st.IsDir() {
			return e.failH(errHandleEOF)
		}
		e.Mem.W64(e.Arg(2), uint64(st.Size()))
		e.putFixed(true, e.Arg(2)+8, 296, "::$DATA")
		return e.handles.add(&findStreamObj{})
	})
	reg(k, "FindNextStreamW", func(e *Emu) uint64 {
		if _, ok := e.handles.get(e.Arg(0)).(*findStreamObj); !ok {
			return e.fail(errInvalidHandle)
		}
		return e.fail(errHandleEOF)
	})

	reg(dNt, "RtlIsDosDeviceName_U", func(e *Emu) uint64 {
		return uint64(dosDeviceName(e.WStr(e.Arg(0))))
	})

	// dbghelp: image headers
	reg("dbghelp.dll", "ImageNtHeader", func(e *Emu) uint64 { return e.ntHeader(e.Arg(0)) })
	reg("dbghelp.dll", "ImageDirectoryEntryToData", func(e *Emu) uint64 {
		base, mapped, dir, psize := e.Arg(0), e.Arg32(1)&0xFF != 0, uint64(e.Arg32(2)&0xFFFF), e.Arg(3)
		if psize != 0 {
			e.Mem.W32(psize, 0)
		}
		nt := e.ntHeader(base)
		if nt == 0 {
			return e.fail(errInvalidParameter)
		}
		dirs := nt + 24 + 112
		if e.Mem.R16(nt+24) == 0x10B {
			dirs = nt + 24 + 96
		}
		if dir >= uint64(e.Mem.R32(dirs-4)) {
			return e.fail(errInvalidParameter)
		}
		rva, size := e.Mem.R32(dirs+8*dir), e.Mem.R32(dirs+8*dir+4)
		if rva == 0 {
			return 0
		}
		a := base + uint64(rva)
		if !mapped { // a file image: the data is at the section's file offset
			a = 0
			sh := nt + 24 + uint64(e.Mem.R16(nt+20))
			for i := range uint64(e.Mem.R16(nt + 6)) {
				s := sh + 40*i
				va, raw := e.Mem.R32(s+12), e.Mem.R32(s+16)
				if rva >= va && rva-va < raw {
					a = base + uint64(e.Mem.R32(s+20)+rva-va)
				}
			}
			if a == 0 {
				return 0
			}
		}
		if psize != 0 {
			e.Mem.W32(psize, size)
		}
		return a
	})
}

// ntHeader returns the address of the IMAGE_NT_HEADERS of the image at
// base, or 0.
func (e *Emu) ntHeader(base uint64) uint64 {
	if base == 0 || !e.Mem.CanAccess(base, 0x40) || e.Mem.R16(base) != 0x5A4D {
		return 0
	}
	nt := base + uint64(e.Mem.R32(base+0x3C))
	if !e.Mem.CanAccess(nt, 0x108) || e.Mem.R32(nt) != 0x4550 {
		return 0
	}
	return nt
}

// dosDeviceName is RtlIsDosDeviceName_U: 0, or the byte length of the DOS
// device name at the end of path in the low word and its byte offset in the
// high word.
func dosDeviceName(path string) uint32 {
	p := strings.ReplaceAll(path, "/", `\`)
	if strings.HasPrefix(p, `\\`) {
		if strings.EqualFold(p, `\\.\CON`) {
			return 8<<16 | 6
		}
		return 0
	}
	start := strings.LastIndexAny(p, `\:`) + 1
	if start == len(p) && strings.HasSuffix(p, ":") { // "NUL:"
		p = p[:len(p)-1]
		start = strings.LastIndexAny(p, `\:`) + 1
	}
	name := p[start:]
	if i := strings.IndexAny(name, ".:"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimRight(name, " ")
	up := strings.ToUpper(name)
	ok := false
	switch up {
	case "AUX", "CON", "NUL", "PRN", "CONIN$", "CONOUT$":
		ok = true
	default:
		ok = len(up) == 4 && (strings.HasPrefix(up, "COM") || strings.HasPrefix(up, "LPT")) && up[3] >= '1' && up[3] <= '9'
	}
	if !ok {
		return 0
	}
	off := uint32(2 * len(utf16.Encode([]rune(p[:start]))))
	return off<<16 | uint32(2*len(name))
}

func init() {
	u := "userenv.dll"
	reg(u, "CreateEnvironmentBlock", func(e *Emu) uint64 {
		out, tok, inherit := e.Arg(0), e.Arg(1), e.Arg32(2) != 0
		if out == 0 {
			return e.fail(errInvalidParameter)
		}
		if tok != 0 && e.token(tok) == nil {
			return e.fail(errInvalidHandle)
		}
		env := buildEnv(e) // the user's environment
		if inherit {       // plus the variables of this process
			names := map[string]bool{}
			for _, kv := range env {
				n, _, _ := strings.Cut(kv, "=")
				names[strings.ToUpper(n)] = true
			}
			for _, kv := range e.env {
				if n, _, _ := strings.Cut(kv, "="); n != "" && !names[strings.ToUpper(n)] {
					env = append(env, kv)
				}
			}
		}
		n := 2
		for _, kv := range env {
			n += 2*mem.UTF16Len(kv) + 2
		}
		a := e.heapAlloc(uint64(n), true)
		p := a
		for _, kv := range env {
			p += uint64(2*e.Mem.WriteWStr(p, kv) + 2)
		}
		e.Mem.W64(out, a)
		return 1
	})
	reg(u, "DestroyEnvironmentBlock", func(e *Emu) uint64 {
		if !e.heap.freeBlock(e.Arg(0)) {
			return e.fail(errInvalidParameter)
		}
		return 1
	})
	ip := "iphlpapi.dll"
	reg(ip, "if_nametoindex", func(e *Emu) uint64 {
		i, err := net.InterfaceByName(e.CStr(e.Arg(0)))
		if err != nil {
			return 0
		}
		return uint64(i.Index)
	})
	reg(ip, "if_indextoname", func(e *Emu) uint64 {
		i, err := net.InterfaceByIndex(int(e.Arg32(0)))
		if err != nil || len(i.Name) >= 256 { // IF_NAMESIZE
			return 0
		}
		e.Mem.WriteCStr(e.Arg(1), i.Name)
		return e.Arg(1)
	})
}
