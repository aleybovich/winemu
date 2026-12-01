package jit

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Available reports whether this host can run generated code.
const Available = true

// libSystem functions are reached without cgo, as the Go runtime and package
// syscall do on darwin:
//   - //go:cgo_import_dynamic binds the dylib symbol (allowed outside
//     cgo-generated files: cmd/compile/internal/noder/noder.go, case
//     "go:cgo_import_dynamic", "permitted for general use");
//   - a one-instruction assembly trampoline jumps to it (rt_darwin_arm64.s),
//     and its address is published in a RODATA variable;
//   - syscall.syscall (pulled with //go:linkname; package syscall pushes it,
//     syscall/syscall_darwin.go "//go:linkname syscall") calls that address
//     with the C ABI on the system stack: syscall.syscall → runtime
//     syscall_syscalln (entersyscall/exitsyscall) → libcCall → asmcgocall
//     (runtime/sys_darwin.go, runtime/sys_libc.go). Both functions here
//     return void, so syscall.syscall's r1/errno results are meaningless and
//     ignored.

//go:cgo_import_dynamic libc_pthread_jit_write_protect_np pthread_jit_write_protect_np "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_sys_icache_invalidate sys_icache_invalidate "/usr/lib/libSystem.B.dylib"

// Addresses of the assembly trampolines (set in rt_darwin_arm64.s).
var writeProtectTramp, icacheInvalidateTramp uintptr

//go:linkname syscall_syscall syscall.syscall
func syscall_syscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

// jitWriteProtect calls pthread_jit_write_protect_np(enabled) for the
// current OS thread: false makes MAP_JIT memory writable (not executable)
// on this thread, true executable (not writable).
func jitWriteProtect(enabled bool) {
	var e uintptr
	if enabled {
		e = 1
	}
	syscall_syscall(writeProtectTramp, e, 0, 0)
}

// icacheInvalidate calls sys_icache_invalidate(addr, n).
func icacheInvalidate(addr, n uintptr) {
	syscall_syscall(icacheInvalidateTramp, addr, n, 0)
}

func mapJIT(size int) ([]byte, uintptr, error) {
	mem, err := syscall.Mmap(-1, 0, size,
		syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC,
		syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_JIT)
	if err != nil {
		return nil, 0, fmt.Errorf("jit: mmap(MAP_JIT, %d bytes): %w", size, err)
	}
	return mem, uintptr(unsafe.Pointer(&mem[0])), nil
}

func unmapJIT(mem []byte) error {
	if err := syscall.Munmap(mem); err != nil {
		return fmt.Errorf("jit: munmap: %w", err)
	}
	return nil
}

// Call enters generated code at code with state in R0 and returns the R0
// the code returns with (implemented in rt_darwin_arm64.s).
//
// Contract for generated code (Go arm64 ABI, cmd/compile/abi-internal.md
// "arm64 architecture"):
//   - Entry: R0 = state, R30 = return address into Call. Exit: RET (to R30)
//     with the result in R0.
//   - May clobber: R0–R17, R19–R27, V0–V31 (F0–F31), NZCV. Go has no
//     callee-saved registers and Call is an ABI0 assembly function, so its
//     Go caller assumes every register except the ones below is clobbered.
//     (R16/R17 are linker scratch, R26 is the closure context, R27 the
//     assembler temporary: all dead across this call.)
//   - Must preserve: R18 (platform register, reserved by macOS, never
//     touched), R28 (g, the current goroutine; the signal handler and the
//     code after the return rely on it), R29 (frame pointer), R30 (link
//     register: needed to return, and a fault is reported as if Call
//     itself faulted only while R30 still points into Call), RSP (the code
//     must not use the stack: it runs on a goroutine stack that has no
//     room reserved for it), FPCR.
//   - It must be a short leaf: no calls into Go or C, no stack use. Go cannot
//     preempt it (a preemption signal that finds the PC outside Go code is
//     dropped: runtime/preempt.go isAsyncSafePoint) and stop-the-world GC
//     waits until it returns. Call itself is the preemption point: it is an
//     ordinary Go function whose stack check yields to a pending preemption
//     before the code is entered. A loop that only calls Call is therefore
//     preemptible once per call, however little Go code it runs in between.
//
// state is not dereferenced by Call. It must stay valid and must not move
// for the call: pass uintptr(unsafe.Pointer(p)) directly in the call
// expression, or point into memory the Go runtime does not manage. Call is
// //go:uintptrescapes, so in that form *p is heap-allocated (a goroutine
// stack can move at Call's preemption point, which would leave the code with
// a stale address) and kept alive until Call returns.
//
// A fault in generated code becomes a Go panic in Call's caller: a load or
// store below address 0x1000 panics with the usual nil-dereference
// runtime.Error; any other address does so only on a goroutine that set
// debug.SetPanicOnFault(true) and is otherwise a fatal, unrecoverable throw
// ("unexpected fault address"; runtime/signal_unix.go sigpanic).
//
//go:uintptrescapes
//go:noinline
func Call(code, state uintptr) (ret uintptr) { return call(code, state) }

// call is the assembly trampoline behind Call (rt_darwin_arm64.s).
//
//go:noescape
func call(code, state uintptr) (ret uintptr)

// CallFP is Call that also returns the cumulative exception flags (FPSR)
// the host's floating-point instructions raised in the generated code: FPSR
// is cleared at entry and read at the return, in assembly.
//
//go:uintptrescapes
//go:noinline
func CallFP(code, state uintptr) (ret, fpsr uintptr) { return callFP(code, state) }

//go:noescape
func callFP(code, state uintptr) (ret, fpsr uintptr)
