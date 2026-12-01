package win

import (
	"fmt"
	"testing"

	"winemu/internal/cpu"
)

// Commit state is enforced per 4 KiB page, also inside a 64 KiB chunk whose
// other pages are in use (internal/mem/commit.go).

func TestVirtualPagesInsideChunk(t *testing.T) {
	h := newTestEmu(t)
	base := h.call(dK32, "VirtualAlloc", 0, 0x40000, memReserve, pageRW)
	if r := h.call(dK32, "VirtualAlloc", base+0x11000, 0x1000, memCommit, pageRW); r != base+0x11000 {
		t.Fatalf("commit = %#x err %d", r, h.lastError())
	}
	h.w32(base+0x11234, 7) // the chunk exists now
	for _, a := range []uint64{base + 0x10FFF, base + 0x12000, base + 0x1F000} {
		if !faults(h.E.Mem, a) {
			t.Errorf("uncommitted %#x beside a committed, used page is accessible", a)
		}
	}
	// API copies stop at the page: nothing reaches the uncommitted one
	buf, n := h.alloc(64), h.alloc(8)
	if h.call(dK32, "ReadProcessMemory", pseudoProcess, base+0x11FF0, buf, 32, n) != 0 || h.lastError() != errPartialCopy || h.r64(n) != 16 {
		t.Errorf("read across the commit end: err %d n %d", h.lastError(), h.r64(n))
	}
	if h.call(dK32, "WriteProcessMemory", pseudoProcess, base+0x11FF0, buf, 32, n) != 0 || h.lastError() != errPartialCopy || h.r64(n) != 16 {
		t.Errorf("write across the commit end: err %d n %d", h.lastError(), h.r64(n))
	}
	h.call(dK32, "VirtualAlloc", base+0x12000, 0x1000, memCommit, pageRW)
	if v := h.r64(base + 0x12000); v != 0 {
		t.Errorf("newly committed page holds %#x", v)
	}
	// decommit one of two used pages: at once, and zero when it comes back
	h.w64(base+0x12008, 0x55)
	if h.call(dK32, "VirtualFree", base+0x12000, 0x1000, memDecommit) != 1 {
		t.Fatalf("decommit err %d", h.lastError())
	}
	if !faults(h.E.Mem, base+0x12008) || h.r32(base+0x11234) != 7 {
		t.Error("decommit inside a used chunk")
	}
	if _, size, st, _ := query(h, base+0x11000); size != 0x1000 || st != memCommit {
		t.Errorf("VirtualQuery: size %#x state %#x", size, st)
	}
	h.call(dK32, "VirtualAlloc", base+0x12000, 0x1000, memCommit, pageRW)
	if v := h.r64(base + 0x12008); v != 0 {
		t.Errorf("recommitted page holds %#x", v)
	}
}

// Another process changes the commit state of pages of a chunk in use.
func TestXprocPagesInsideChunk(t *testing.T) {
	h := newTestEmu(t)
	b := sibling(t, h)
	hb := procHandle(h, b)
	const addr = 0x31000000
	if r := h.call(dK32, "VirtualAllocEx", hb, addr, 0x20000, memReserve, pageRW); r != addr {
		t.Fatalf("reserve = %#x err %d", r, h.lastError())
	}
	h.call(dK32, "VirtualAllocEx", hb, addr, 0x2000, memCommit, pageRW)
	b.E.Mem.W64(addr+8, 1)
	b.E.Mem.W64(addr+0x1008, 2)
	if !faults(b.E.Mem, addr+0x2000) {
		t.Error("uncommitted page of a used chunk is accessible in the target")
	}
	if h.call(dK32, "VirtualFreeEx", hb, addr, 0x1000, memDecommit) != 1 {
		t.Fatalf("VirtualFreeEx err %d", h.lastError())
	}
	if !faults(b.E.Mem, addr+8) || b.E.Mem.R64(addr+0x1008) != 2 {
		t.Error("decommit by another process inside a used chunk")
	}
	h.call(dK32, "VirtualAllocEx", hb, addr, 0x1000, memCommit, pageRW)
	if b.E.Mem.R64(addr+8) != 0 {
		t.Error("page recommitted by another process is not zero")
	}
}

// A vectored handler that commits the faulting page and continues: the
// instruction runs again and succeeds, under every engine.
func TestVirtualCommitOnFault(t *testing.T) {
	for _, eng := range []cpu.Engine{cpu.EngineInterp, cpu.EngineBlock, cpu.EngineCheck, cpu.EngineJIT, cpu.EngineCheckJIT} {
		t.Run(fmt.Sprint(eng), func(t *testing.T) {
			h := gcEmu(t, eng)
			e := h.E
			base := h.call(dK32, "VirtualAlloc", 0, 0x20000, memReserve, pageRW)
			h.call(dK32, "VirtualAlloc", base, 0x1000, memCommit, pageRW)
			h.w64(base+8, 0x1234)
			type fault struct{ write, addr, rip uint64 }
			var seen []fault
			handler := e.stub("vmem-test", fmt.Sprintf("veh%d", len(e.hle)), func(e *Emu) uint64 {
				rec, ctx := e.Mem.R64(e.Arg(0)), e.Mem.R64(e.Arg(0)+8)
				if e.Mem.R32(rec) != cpu.ExcAccessViolation {
					return 0 // EXCEPTION_CONTINUE_SEARCH
				}
				f := fault{e.Mem.R64(rec + 0x20), e.Mem.R64(rec + 0x28), e.Mem.R64(ctx + ctxRip)}
				seen = append(seen, f)
				if _, err := vmAlloc(e.Mem, f.addr, 1, memCommit, pageRW); err != 0 {
					return 0
				}
				return 0xFFFFFFFF // EXCEPTION_CONTINUE_EXECUTION
			})
			if h.call(dK32, "AddVectoredExceptionHandler", 1, handler) == 0 {
				t.Fatal("AddVectoredExceptionHandler")
			}
			// mov rax, [rcx] ; add rax, [rcx+0x1000] ; mov [rcx+0x2ff4], rax ; mov rax, [rcx+0x2ff4] ; ret
			fn := h.gcCode([]byte{0x48, 0x8B, 0x01, 0x48, 0x03, 0x81, 0x00, 0x10, 0x00, 0x00,
				0x48, 0x89, 0x81, 0xF4, 0x2F, 0x00, 0x00, 0x48, 0x8B, 0x81, 0xF4, 0x2F, 0x00, 0x00, 0xC3})
			for round := range 3 {
				if ret, _ := h.at(fn, base+8); ret != 0x1234 || h.r64(base+0x2FFC) != 0x1234 {
					t.Fatalf("round %d: ret %#x, stored %#x", round, ret, h.r64(base+0x2FFC))
				}
			}
			// the load of page 1; the store straddles pages 2 and 3: page 2, then page 3
			want := []fault{{0, base + 0x1008, fn + 3}, {1, base + 0x2FFC, fn + 10}, {1, base + 0x3000, fn + 10}}
			if fmt.Sprint(seen) != fmt.Sprint(want) {
				t.Errorf("faults %#x, want %#x", seen, want)
			}
		})
	}
}

// VirtualFree(MEM_DECOMMIT) of a mapped view fails (Windows: a view is
// unmapped, not decommitted) and leaves its bytes alone.
func TestDecommitMappedView(t *testing.T) {
	h := newTestEmu(t)
	m := h.call(dK32, "CreateFileMappingW", invalidHandle, 0, pageRW, 0, 0x20000, 0)
	v := h.call(dK32, "MapViewOfFile", m, 6, 0, 0, 0) // FILE_MAP_READ | FILE_MAP_WRITE
	if m == 0 || v == 0 {
		t.Fatalf("mapping %#x view %#x err %d", m, v, h.lastError())
	}
	h.w64(v+0x1008, 0x55)
	if h.call(dK32, "VirtualFree", v+0x1000, 0x1000, memDecommit) != 0 || h.lastError() != errInvalidParameter {
		t.Errorf("decommit of a view: err %d, want %d", h.lastError(), errInvalidParameter)
	}
	if got := h.r64(v + 0x1008); got != 0x55 {
		t.Errorf("the view holds %#x after the refused decommit", got)
	}
}
