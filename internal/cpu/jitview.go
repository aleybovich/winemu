package cpu

// Read-only view of decoded blocks for the JIT translator (plan-jit.md J2):
// internal/jit walks a *Block through Len/Op and identifies each op's handler
// form by its OpKind. The kind is derived from the handler function (op.fn)
// through a table built once at init, so neither the decoder nor op change;
// a handler without a kind yields KindUnknown (the translator declines).
// Nothing here runs on the block engine's paths.

import (
	"reflect"
	"runtime"
	"strings"
)

// OpKind identifies an op's handler form: KindX is handler opX. The values
// are not stable across builds; the names are.
type OpKind uint8

// One kind per handler function, in the order of their source files.
const (
	KindUnknown OpKind = iota
	// block_ops.go
	KindFallback
	KindNop
	KindHyper
	KindAluRR
	KindAluMR
	KindAluRM
	KindAluRI
	KindAluMI
	KindTestRR
	KindTestMR
	KindTestRI
	KindTestMI
	KindNotR
	KindNotM
	KindNegR
	KindNegM
	KindIncDecR
	KindIncDecM
	KindShiftR
	KindShiftM
	KindShiftRCL
	KindShiftMCL
	KindImul2R
	KindImul2M
	KindImul3R
	KindImul3M
	// block_ops2.go
	KindMovRR
	KindMovMR
	KindMovRM
	KindMovRI
	KindMovMI
	KindLea
	KindMovsxdR
	KindMovsxdM
	KindMovxR
	KindMovxM
	KindCmovR
	KindCmovM
	KindSetccR
	KindSetccM
	KindXchgAX
	KindCwde
	KindCdq
	KindPush
	KindPop
	KindPushI
	KindPushRM
	KindLeave
	KindJcc
	KindCallCont
	KindJmp
	KindCall
	KindRet
	KindRetN
	KindCallIndR
	KindCallIndM
	KindJmpIndR
	KindJmpIndM
	// block_ops_alu.go
	KindAdd64RR
	KindAdd64RI
	KindAdd32RR
	KindAdd32RI
	KindSub64RR
	KindSub64RI
	KindSub32RR
	KindSub32RI
	KindCmp64RR
	KindCmp64RI
	KindCmp32RR
	KindCmp32RI
	KindAnd64RR
	KindAnd64RI
	KindAnd32RR
	KindAnd32RI
	KindOr64RR
	KindOr64RI
	KindOr32RR
	KindOr32RI
	KindXor64RR
	KindXor64RI
	KindXor32RR
	KindXor32RI
	KindTest64RR
	KindTest64RI
	KindTest32RR
	KindTest32RI
	// block_ops_fast.go
	KindMovRR64
	KindMovRR32
	KindMovRM64
	KindMovRM32
	KindMovRM64B
	KindMovRM32B
	KindMovMR64
	KindMovMR32
	KindMovMR64B
	KindMovMR32B
	KindMovRI64
	KindMovRI32
	KindMovMI64
	KindMovMI32
	KindLea64
	KindLea32
	KindLea64B
	KindMovzxM8
	KindMovzxM8B
	KindMovzxR8
	KindMovzxM16
	KindInc64R
	KindDec64R
	KindInc32R
	KindDec32R
	KindShl64RI
	KindShr64RI
	KindSar64RI
	KindShl32RI
	KindShr32RI
	KindSar32RI
	KindAluMR64B
	KindAluMR32B
	KindAluRM64
	KindAluRM32
	KindMovMR16
	KindMovMR8
	KindTest8RR
	// block_fuse.go
	KindCmp64RRJ
	KindCmp64RIJ
	KindCmp32RRJ
	KindCmp32RIJ
	KindTest64RRJ
	KindTest64RIJ
	KindTest32RRJ
	KindTest32RIJ
	// block_ops_int.go
	KindMulDivR
	KindMulDivM
	KindBtRR
	KindBtRI
	KindBtMR
	KindBtMI
	KindBitScanR
	KindBitScanM
	KindBswap
	KindXchgRR
	KindMovbeRM
	KindMovbeMR
	KindCrc32R
	KindCrc32M
	KindCmpxchgRR
	KindCmpxchgM
	KindXaddRR
	KindXaddM
	// KindXchgRM and the KindLock* kinds are locked read-modify-write ops:
	// their handlers test CPU.sharedSlice at execution and, in a shared-mode
	// slice, run the instruction on the reference (stepShared/execLocked: a
	// CAS on shared memory) and leave the block. They are NOT ext, so a
	// translator must never translate them (nor a LOCK-prefixed or XCHG r,m
	// form under any other kind) without the same shared-mode check.
	KindXchgRM
	KindLockAluMR
	KindLockAluMI
	KindLockNotM
	KindLockNegM
	KindLockIncDecM
	KindLockBtMR
	KindLockBtMI
	KindLockCmpxchgM
	KindLockXaddM
	// block_ops_sse.go
	KindSseMovRR
	KindSseMovLowRR
	KindSseMovqRR
	KindSseMovGX
	KindSseMovXG
	KindSseLogicRR
	KindSseLoad
	KindSseStore
	// block_ops_sse2.go
	KindSseArith
	KindSseComis
	KindSseCvtIF
	KindSseCvtFI
	KindSseCvt
	KindSseInt
	KindSsePmovmskb
	KindSseShuf
	KindSseShiftI
	KindSseLogicM

	numKinds
)

// kindFns maps each kind to its handler (KindX: opX; jitview_test.go checks
// the naming and that every opFn-shaped function is listed).
var kindFns = [numKinds]opFn{
	// block_ops.go
	KindFallback: opFallback,
	KindNop:      opNop,
	KindHyper:    opHyper,
	KindAluRR:    opAluRR,
	KindAluMR:    opAluMR,
	KindAluRM:    opAluRM,
	KindAluRI:    opAluRI,
	KindAluMI:    opAluMI,
	KindTestRR:   opTestRR,
	KindTestMR:   opTestMR,
	KindTestRI:   opTestRI,
	KindTestMI:   opTestMI,
	KindNotR:     opNotR,
	KindNotM:     opNotM,
	KindNegR:     opNegR,
	KindNegM:     opNegM,
	KindIncDecR:  opIncDecR,
	KindIncDecM:  opIncDecM,
	KindShiftR:   opShiftR,
	KindShiftM:   opShiftM,
	KindShiftRCL: opShiftRCL,
	KindShiftMCL: opShiftMCL,
	KindImul2R:   opImul2R,
	KindImul2M:   opImul2M,
	KindImul3R:   opImul3R,
	KindImul3M:   opImul3M,
	// block_ops2.go
	KindMovRR:    opMovRR,
	KindMovMR:    opMovMR,
	KindMovRM:    opMovRM,
	KindMovRI:    opMovRI,
	KindMovMI:    opMovMI,
	KindLea:      opLea,
	KindMovsxdR:  opMovsxdR,
	KindMovsxdM:  opMovsxdM,
	KindMovxR:    opMovxR,
	KindMovxM:    opMovxM,
	KindCmovR:    opCmovR,
	KindCmovM:    opCmovM,
	KindSetccR:   opSetccR,
	KindSetccM:   opSetccM,
	KindXchgAX:   opXchgAX,
	KindCwde:     opCwde,
	KindCdq:      opCdq,
	KindPush:     opPush,
	KindPop:      opPop,
	KindPushI:    opPushI,
	KindPushRM:   opPushRM,
	KindLeave:    opLeave,
	KindJcc:      opJcc,
	KindCallCont: opCallCont,
	KindJmp:      opJmp,
	KindCall:     opCall,
	KindRet:      opRet,
	KindRetN:     opRetN,
	KindCallIndR: opCallIndR,
	KindCallIndM: opCallIndM,
	KindJmpIndR:  opJmpIndR,
	KindJmpIndM:  opJmpIndM,
	// block_ops_alu.go
	KindAdd64RR:  opAdd64RR,
	KindAdd64RI:  opAdd64RI,
	KindAdd32RR:  opAdd32RR,
	KindAdd32RI:  opAdd32RI,
	KindSub64RR:  opSub64RR,
	KindSub64RI:  opSub64RI,
	KindSub32RR:  opSub32RR,
	KindSub32RI:  opSub32RI,
	KindCmp64RR:  opCmp64RR,
	KindCmp64RI:  opCmp64RI,
	KindCmp32RR:  opCmp32RR,
	KindCmp32RI:  opCmp32RI,
	KindAnd64RR:  opAnd64RR,
	KindAnd64RI:  opAnd64RI,
	KindAnd32RR:  opAnd32RR,
	KindAnd32RI:  opAnd32RI,
	KindOr64RR:   opOr64RR,
	KindOr64RI:   opOr64RI,
	KindOr32RR:   opOr32RR,
	KindOr32RI:   opOr32RI,
	KindXor64RR:  opXor64RR,
	KindXor64RI:  opXor64RI,
	KindXor32RR:  opXor32RR,
	KindXor32RI:  opXor32RI,
	KindTest64RR: opTest64RR,
	KindTest64RI: opTest64RI,
	KindTest32RR: opTest32RR,
	KindTest32RI: opTest32RI,
	// block_ops_fast.go
	KindMovRR64:  opMovRR64,
	KindMovRR32:  opMovRR32,
	KindMovRM64:  opMovRM64,
	KindMovRM32:  opMovRM32,
	KindMovRM64B: opMovRM64B,
	KindMovRM32B: opMovRM32B,
	KindMovMR64:  opMovMR64,
	KindMovMR32:  opMovMR32,
	KindMovMR64B: opMovMR64B,
	KindMovMR32B: opMovMR32B,
	KindMovRI64:  opMovRI64,
	KindMovRI32:  opMovRI32,
	KindMovMI64:  opMovMI64,
	KindMovMI32:  opMovMI32,
	KindLea64:    opLea64,
	KindLea32:    opLea32,
	KindLea64B:   opLea64B,
	KindMovzxM8:  opMovzxM8,
	KindMovzxM8B: opMovzxM8B,
	KindMovzxR8:  opMovzxR8,
	KindMovzxM16: opMovzxM16,
	KindInc64R:   opInc64R,
	KindDec64R:   opDec64R,
	KindInc32R:   opInc32R,
	KindDec32R:   opDec32R,
	KindShl64RI:  opShl64RI,
	KindShr64RI:  opShr64RI,
	KindSar64RI:  opSar64RI,
	KindShl32RI:  opShl32RI,
	KindShr32RI:  opShr32RI,
	KindSar32RI:  opSar32RI,
	KindAluMR64B: opAluMR64B,
	KindAluMR32B: opAluMR32B,
	KindAluRM64:  opAluRM64,
	KindAluRM32:  opAluRM32,
	KindMovMR16:  opMovMR16,
	KindMovMR8:   opMovMR8,
	KindTest8RR:  opTest8RR,
	// block_fuse.go
	KindCmp64RRJ:  opCmp64RRJ,
	KindCmp64RIJ:  opCmp64RIJ,
	KindCmp32RRJ:  opCmp32RRJ,
	KindCmp32RIJ:  opCmp32RIJ,
	KindTest64RRJ: opTest64RRJ,
	KindTest64RIJ: opTest64RIJ,
	KindTest32RRJ: opTest32RRJ,
	KindTest32RIJ: opTest32RIJ,
	// block_ops_int.go
	KindMulDivR:      opMulDivR,
	KindMulDivM:      opMulDivM,
	KindBtRR:         opBtRR,
	KindBtRI:         opBtRI,
	KindBtMR:         opBtMR,
	KindBtMI:         opBtMI,
	KindBitScanR:     opBitScanR,
	KindBitScanM:     opBitScanM,
	KindBswap:        opBswap,
	KindXchgRR:       opXchgRR,
	KindMovbeRM:      opMovbeRM,
	KindMovbeMR:      opMovbeMR,
	KindCrc32R:       opCrc32R,
	KindCrc32M:       opCrc32M,
	KindCmpxchgRR:    opCmpxchgRR,
	KindCmpxchgM:     opCmpxchgM,
	KindXaddRR:       opXaddRR,
	KindXaddM:        opXaddM,
	KindXchgRM:       opXchgRM,
	KindLockAluMR:    opLockAluMR,
	KindLockAluMI:    opLockAluMI,
	KindLockNotM:     opLockNotM,
	KindLockNegM:     opLockNegM,
	KindLockIncDecM:  opLockIncDecM,
	KindLockBtMR:     opLockBtMR,
	KindLockBtMI:     opLockBtMI,
	KindLockCmpxchgM: opLockCmpxchgM,
	KindLockXaddM:    opLockXaddM,
	// block_ops_sse.go
	KindSseMovRR:    opSseMovRR,
	KindSseMovLowRR: opSseMovLowRR,
	KindSseMovqRR:   opSseMovqRR,
	KindSseMovGX:    opSseMovGX,
	KindSseMovXG:    opSseMovXG,
	KindSseLogicRR:  opSseLogicRR,
	KindSseLoad:     opSseLoad,
	KindSseStore:    opSseStore,
	// block_ops_sse2.go
	KindSseArith:    opSseArith,
	KindSseComis:    opSseComis,
	KindSseCvtIF:    opSseCvtIF,
	KindSseCvtFI:    opSseCvtFI,
	KindSseCvt:      opSseCvt,
	KindSseInt:      opSseInt,
	KindSsePmovmskb: opSsePmovmskb,
	KindSseShuf:     opSseShuf,
	KindSseShiftI:   opSseShiftI,
	KindSseLogicM:   opSseLogicM,
}

var (
	kindOf    map[uintptr]OpKind // handler entry PC -> kind
	kindNames [numKinds]string
)

func init() {
	kindOf = make(map[uintptr]OpKind, numKinds)
	kindNames[KindUnknown] = "Unknown"
	for k := KindUnknown + 1; k < numKinds; k++ {
		pc := reflect.ValueOf(kindFns[k]).Pointer()
		kindOf[pc] = k
		name := runtime.FuncForPC(pc).Name()
		kindNames[k] = strings.TrimPrefix(name[strings.LastIndexByte(name, '.')+1:], "op")
	}
}

func (k OpKind) String() string {
	if k < numKinds {
		return kindNames[k]
	}
	return "OpKind(invalid)"
}

func kindOfFn(fn opFn) OpKind {
	if fn == nil {
		return KindUnknown
	}
	return kindOf[reflect.ValueOf(fn).Pointer()]
}

// NoReg is OpView.Base / OpView.Idx when the effective address has no base
// or index register.
const NoReg = noReg

// Segment overrides of an effective address (OpView.Seg).
const (
	SegNone = 0
	SegFS   = 1
	SegGS   = 2
)

// OpView is a copy of one decoded op's fields. Their meaning depends on the
// kind and is defined by the handler (block_ops*.go, block_fuse.go); in short:
//
//	ea = Disp + R[Base] + R[Idx]<<Scale + segbase(Seg)   (when Mem; Base/Idx NoReg if absent;
//	                                                      RIP-relative: Disp is absolute;
//	                                                      Lea* kinds add no segment base)
//	byte registers: R/RM are register indices, RSh/RMSh = 8 for AH, CH, DH, BH
//	fused cmp/test+jcc (Kind*J): Sub = condition, Disp = target, Next = after the jcc
//	Cnt = instructions of the block up to and including this op (= BlockExit.Retired
//	after it); Pre = folded no-op instructions before it; Extra = further
//	instructions it executes (1 for a fused jcc)
type OpView struct {
	Kind      OpKind
	IP        uint64 // address of the (first) instruction
	Next      uint64 // address of the following instruction
	Disp      uint64 // EA displacement (absolute for RIP-relative); branch target
	Imm       uint64 // immediate, extended as the reference extends it
	Size      uint8  // operand size in bytes
	R, RM     uint8  // ModRM.reg / opcode register; ModRM.rm register when not memory
	RSh, RMSh uint8  // 8 when R / RM name a high byte register
	Base, Idx uint8  // EA registers or NoReg
	Scale     uint8  // EA index shift (0..3)
	Seg       uint8  // SegNone, SegFS or SegGS
	Sub       uint8  // ALU op, condition code or shift op
	Mem       bool   // the ModRM operand is memory
	Ext       bool   // hypercall or fallback: never executed by a BlockExecutor (ExitExt)
	Cnt       uint8
	Pre       uint8
	Extra     uint8
}

// IP is the guest address of the block's first instruction.
func (b *block) IP() uint64 { return b.ip }

// Len is the number of ops of the block.
func (b *block) Len() int { return len(b.ops) }

// Instrs is the number of guest instructions of the block (= Op(Len()-1).Cnt).
func (b *block) Instrs() int { return b.n }

// Op returns a view of op i (0 <= i < Len()).
func (b *block) Op(i int) OpView {
	o := &b.ops[i]
	return OpView{
		Kind: kindOfFn(o.fn), IP: o.ip, Next: o.next, Disp: o.disp, Imm: o.imm,
		Size: o.sz, R: o.r, RM: o.rm, RSh: o.rSh, RMSh: o.rmSh,
		Base: o.base, Idx: o.idx, Scale: o.scale, Seg: o.seg, Sub: o.sub,
		Mem: o.mem, Ext: o.ext, Cnt: o.cnt, Pre: o.pre, Extra: o.extra,
	}
}
