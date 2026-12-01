#include "textflag.h"

// libSystem trampolines: tail jumps to the dynamically imported symbols,
// called through syscall.syscall (see rt_darwin_arm64.go).
TEXT libc_pthread_jit_write_protect_np_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_pthread_jit_write_protect_np(SB)
GLOBL	·writeProtectTramp(SB), RODATA, $8
DATA	·writeProtectTramp(SB)/8, $libc_pthread_jit_write_protect_np_trampoline<>(SB)

TEXT libc_sys_icache_invalidate_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_sys_icache_invalidate(SB)
GLOBL	·icacheInvalidateTramp(SB), RODATA, $8
DATA	·icacheInvalidateTramp(SB)/8, $libc_sys_icache_invalidate_trampoline<>(SB)

// func call(code, state uintptr) (ret uintptr)
//
// The assembler gives this non-leaf function a prologue that saves R30 and
// R29 (frame pointer) on the goroutine stack; the generated code runs as a
// frameless leaf below that frame, entered with BLR so R30 points back here.
// Register contract: see Call in rt_darwin_arm64.go.
//
// NOSPLIT on purpose: no preemption point (and so no stack move) may sit
// between the caller's uintptr arguments and the generated code. The
// preemption point is the Go wrapper Call.
TEXT ·call(SB),NOSPLIT,$0-24
	MOVD	code+0(FP), R1
	MOVD	state+8(FP), R0
	CALL	(R1)
	MOVD	R0, ret+16(FP)
	RET

// func callFP(code, state uintptr) (ret, fpsr uintptr)
//
// call with the host's cumulative floating-point exception flags of the
// generated code: FPSR is cleared before the code is entered and read when
// it returns, before any Go code runs. (A signal that interrupts the code
// restores FPSR when it returns.) FPCR is not touched.
TEXT ·callFP(SB),NOSPLIT,$0-32
	MOVD	code+0(FP), R1
	MOVD	state+8(FP), R0
	MOVD	$0, R2
	MOVD	R2, FPSR
	CALL	(R1)
	MOVD	FPSR, R1
	MOVD	R0, ret+16(FP)
	MOVD	R1, fpsr+24(FP)
	RET
