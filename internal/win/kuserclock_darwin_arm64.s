#include "textflag.h"

// func cntvct() uint64
//
// Virtual counter of the generic timer; readable at EL0 on Apple Silicon
// (kuserTimebaseMode reports whether the kernel allows it).
TEXT ·cntvct(SB),NOSPLIT,$0-8
	MRS	CNTVCT_EL0, R0
	MOVD	R0, ret+0(FP)
	RET

// func cntfrq() uint64
//
// Frequency of the counter in Hz.
TEXT ·cntfrq(SB),NOSPLIT,$0-8
	MRS	CNTFRQ_EL0, R0
	MOVD	R0, ret+0(FP)
	RET

// func userTimebaseMode() uint8
//
// _COMM_PAGE_USER_TIMEBASE (comm page 0xFFFFFC000 + 0x90): non-zero when
// user mode may read the counter itself, which is what libSystem's
// mach_absolute_time tests before doing the same.
TEXT ·userTimebaseMode(SB),NOSPLIT,$0-1
	MOVD	$0xFFFFFC090, R0
	MOVBU	(R0), R0
	MOVB	R0, ret+0(FP)
	RET
