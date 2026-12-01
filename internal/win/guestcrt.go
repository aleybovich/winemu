package win

// Guest CRT: a few tiny, very hot C-runtime and kernel32 routines as guest
// code instead of Go code behind an API thunk (docs/jit.md "Guest CRT").
//
// A call of a builtin export normally runs the export's thunk, a hypercall
// that leaves the translated code, runs the Go function and comes back; that
// round trip costs far more than these routines do. For the functions below
// a builtin module therefore also holds a body: hand-assembled x86-64 code
// that the engines run like any other guest code. The module's export (export
// directory, GetProcAddress, import resolution) is the body; the thunk stays
// where it always was and is the body's fallback: for every case a body does
// not handle itself it jumps to its thunk with RCX, RDX, R8, R9 and RSP
// untouched, so the Go function does the whole call.
//
// Rules every body keeps (TestGuestCRTStatic checks them on the bytes):
//
//   - Results are those of the Go function, bit for bit: RAX and every byte
//     of guest memory. Only volatile registers (RAX, RCX, RDX, R8-R11,
//     XMM0-XMM5) and the flags are written; no rep prefixes, calls or pushes.
//   - No access outside the bytes the C function may touch: no word reaches
//     past [p, p+n) (overlapping words inside it are fine), strncmp reads
//     byte by byte and memcmp's words stay in the chunk of the operand's first
//     byte, so an access violation reports the true address and read/write
//     flag, and the two compares fault exactly when the Go function does. Its exception address lies in the body (as in a real
//     CRT, not at a thunk), and memory may have been partly written.
//   - Only instruction forms the JIT translates (jit.Translatable).
//   - No unwind data: builtin modules have no .pdata, so both the guest
//     (RtlLookupFunctionEntry returns 0) and the emulator's dispatcher
//     (unwindFrame) treat a body as a leaf function, which it is: RSP is
//     never changed.
//
// Kill switch: with WINEMU_GUESTCRT=0, and under -trace (which logs calls at
// the thunks), no body is placed and every export is its thunk, as before.
// The module layout is the same either way: bodies live in the last page of
// a builtin image's mapping (64 KiB-aligned, so that page always exists and
// holds nothing else: a store to a data export never hits a page of decoded
// code). With bodies the image's SizeOfImage and section size in its PE
// header cover the whole mapping, as the loader data always did.
//
// The byte slices were assembled from the listings in the comments (branch
// targets are offsets into the body); a rel32 field listed in fix is the
// displacement to the function's thunk, filled in when the body is placed.
// The JIT keeps RAX, RCX, RDX, R8 and R9 in host registers while R10 and R11
// live in memory, and it reuses a chunk lookup only for [base+disp] forms of
// the general registers (docs/jit.md "Probe reuse"); the hot paths are
// written accordingly.

import (
	"os"
	"strings"
)

// guestBlob is the position-independent code of one body.
type guestBlob struct {
	code []byte
	fix  []int // offsets of the rel32 fields addressing the function's thunk
}

// guestBody is a body placed in a builtin module.
type guestBody struct {
	name       string
	addr, size uint64
	thunk      uint64 // the function's hypercall thunk (fallback)
}

// tebCrtErrno is the TEB offset of the emulator-private slot holding the
// thread's errno address (Thread.crtErrno; 0 until the first use). The
// Windows TEB ends below 0x1900 (0x1838 in Windows 10, 0x1878 in Windows 11)
// and Windows reserves two pages for it; the emulator's TEB region is 64 KiB
// and uses nothing above TEB.TlsExpansionSlots (0x1780) and SameTebFlags
// (0x17EE). No Windows code reads this offset, and guestErrno is its only
// reader.
const tebCrtErrno = 0x2000

// guestSmallMax is the largest size the memory bodies handle themselves.
const guestSmallMax = 256

// regGuest attaches body b to the function name already registered (reg)
// under each of dlls. The body must reproduce that function exactly.
func regGuest(dlls, name string, b *guestBlob) {
	for _, d := range strings.Split(dlls, ",") {
		def := table(d).funcs[name]
		if def == nil || def.fn == nil {
			panic("guest body for unregistered function " + d + "!" + name)
		}
		def.body = b
	}
}

// bodyCode returns the code of d's body (nil without one).
func (d *apiDef) bodyCode() []byte {
	if d.body == nil {
		return nil
	}
	return d.body.code
}

// guestCRTEnabled reports whether builtin modules of e get bodies.
func (e *Emu) guestCRTEnabled() bool {
	return e.tr == nil && os.Getenv("WINEMU_GUESTCRT") != "0"
}

// placeGuestBody writes b at addr with its thunk references resolved.
func (e *Emu) placeGuestBody(addr uint64, b *guestBlob, thunk uint64) {
	code := append([]byte(nil), b.code...)
	for _, o := range b.fix {
		le.PutUint32(code[o:], uint32(thunk-(addr+uint64(o)+4)))
	}
	e.Mem.Write(addr, code)
}

// guestBodyAt returns the body of m containing addr, or nil.
func (m *Module) guestBodyAt(addr uint64) *guestBody {
	for i := range m.bodies {
		if b := &m.bodies[i]; addr >= b.addr && addr < b.addr+b.size {
			return b
		}
	}
	return nil
}

// memcpy, memmove (rcx = dst, rdx = src, r8 = n). The HLE version of both is
// memMove: overlap-safe, and no access at all for n == 0 or dst == src. Sizes
// up to 32 load everything before the first store. 33..256 copy 32-byte
// blocks, each loaded before it is stored: forwards when dst-src >= n
// unsigned (dst below src, or no overlap), with the last 32 bytes loaded
// before the loop and stored after it; backwards when dst lies in
// (src, src+n), with the first 32 bytes loaded before the loop and stored
// after it. dst == src and n > 256 go to the thunk.
//
//	000: 48 89 c8                       mov rax, rcx
//	003: 48 39 d1                       cmp rcx, rdx
//	006: 0f 84 00 00 00 00              je thunk
//	00c: 49 83 f8 10                    cmp r8, 0x10
//	010: 77 55                          ja 067
//	012: 49 83 f8 08                    cmp r8, 0x8
//	016: 73 3e                          jae 056
//	018: 49 83 f8 04                    cmp r8, 0x4
//	01c: 73 27                          jae 045
//	01e: 49 83 f8 02                    cmp r8, 0x2
//	022: 73 0d                          jae 031
//	024: 4d 85 c0                       test r8, r8
//	027: 74 07                          je 030
//	029: 44 0f b6 0a                    movzx r9d, byte ptr [rdx]
//	02d: 44 88 09                       mov byte ptr [rcx], r9b
//	030: c3                             ret
//	031: 44 0f b7 0a                    movzx r9d, word ptr [rdx]
//	035: 42 0f b6 54 02 ff              movzx edx, byte ptr [rdx+r8-0x1]
//	03b: 66 44 89 09                    mov word ptr [rcx], r9w
//	03f: 42 88 54 01 ff                 mov byte ptr [rcx+r8-0x1], dl
//	044: c3                             ret
//	045: 44 8b 0a                       mov r9d, dword ptr [rdx]
//	048: 42 8b 54 02 fc                 mov edx, dword ptr [rdx+r8-0x4]
//	04d: 44 89 09                       mov dword ptr [rcx], r9d
//	050: 42 89 54 01 fc                 mov dword ptr [rcx+r8-0x4], edx
//	055: c3                             ret
//	056: 4c 8b 0a                       mov r9, qword ptr [rdx]
//	059: 4a 8b 54 02 f8                 mov rdx, qword ptr [rdx+r8-0x8]
//	05e: 4c 89 09                       mov qword ptr [rcx], r9
//	061: 4a 89 54 01 f8                 mov qword ptr [rcx+r8-0x8], rdx
//	066: c3                             ret
//	067: 49 83 f8 20                    cmp r8, 0x20
//	06b: 77 17                          ja 084
//	06d: f3 0f 6f 02                    movdqu xmm0, xmmword ptr [rdx]
//	071: f3 42 0f 6f 4c 02 f0           movdqu xmm1, xmmword ptr [rdx+r8-0x10]
//	078: f3 0f 7f 01                    movdqu xmmword ptr [rcx], xmm0
//	07c: f3 42 0f 7f 4c 01 f0           movdqu xmmword ptr [rcx+r8-0x10], xmm1
//	083: c3                             ret
//	084: 49 81 f8 00 01 00 00           cmp r8, 0x100
//	08b: 0f 87 00 00 00 00              ja thunk
//	091: 49 89 c9                       mov r9, rcx
//	094: 49 29 d1                       sub r9, rdx
//	097: 4d 39 c1                       cmp r9, r8
//	09a: 72 45                          jb 0e1
//	09c: 49 83 e8 20                    sub r8, 0x20
//	0a0: f3 42 0f 6f 24 02              movdqu xmm4, xmmword ptr [rdx+r8]
//	0a6: f3 42 0f 6f 6c 02 10           movdqu xmm5, xmmword ptr [rdx+r8+0x10]
//	0ad: 45 31 c9                       xor r9d, r9d
//	0b0: f3 42 0f 6f 04 0a              movdqu xmm0, xmmword ptr [rdx+r9]
//	0b6: f3 42 0f 6f 4c 0a 10           movdqu xmm1, xmmword ptr [rdx+r9+0x10]
//	0bd: f3 42 0f 7f 04 09              movdqu xmmword ptr [rcx+r9], xmm0
//	0c3: f3 42 0f 7f 4c 09 10           movdqu xmmword ptr [rcx+r9+0x10], xmm1
//	0ca: 49 83 c1 20                    add r9, 0x20
//	0ce: 4d 39 c1                       cmp r9, r8
//	0d1: 72 dd                          jb 0b0
//	0d3: f3 42 0f 7f 24 01              movdqu xmmword ptr [rcx+r8], xmm4
//	0d9: f3 42 0f 7f 6c 01 10           movdqu xmmword ptr [rcx+r8+0x10], xmm5
//	0e0: c3                             ret
//	0e1: f3 0f 6f 22                    movdqu xmm4, xmmword ptr [rdx]
//	0e5: f3 0f 6f 6a 10                 movdqu xmm5, xmmword ptr [rdx+0x10]
//	0ea: 4d 8d 48 e0                    lea r9, [r8-0x20]
//	0ee: f3 42 0f 6f 04 0a              movdqu xmm0, xmmword ptr [rdx+r9]
//	0f4: f3 42 0f 6f 4c 0a 10           movdqu xmm1, xmmword ptr [rdx+r9+0x10]
//	0fb: f3 42 0f 7f 04 09              movdqu xmmword ptr [rcx+r9], xmm0
//	101: f3 42 0f 7f 4c 09 10           movdqu xmmword ptr [rcx+r9+0x10], xmm1
//	108: 49 83 e9 20                    sub r9, 0x20
//	10c: 77 e0                          ja 0ee
//	10e: f3 0f 7f 21                    movdqu xmmword ptr [rcx], xmm4
//	112: f3 0f 7f 69 10                 movdqu xmmword ptr [rcx+0x10], xmm5
//	117: c3                             ret
var guestMemmove = guestBlob{
	code: []byte{
		0x48, 0x89, 0xC8, 0x48, 0x39, 0xD1, 0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x49, 0x83, 0xF8, 0x10,
		0x77, 0x55, 0x49, 0x83, 0xF8, 0x08, 0x73, 0x3E, 0x49, 0x83, 0xF8, 0x04, 0x73, 0x27, 0x49, 0x83,
		0xF8, 0x02, 0x73, 0x0D, 0x4D, 0x85, 0xC0, 0x74, 0x07, 0x44, 0x0F, 0xB6, 0x0A, 0x44, 0x88, 0x09,
		0xC3, 0x44, 0x0F, 0xB7, 0x0A, 0x42, 0x0F, 0xB6, 0x54, 0x02, 0xFF, 0x66, 0x44, 0x89, 0x09, 0x42,
		0x88, 0x54, 0x01, 0xFF, 0xC3, 0x44, 0x8B, 0x0A, 0x42, 0x8B, 0x54, 0x02, 0xFC, 0x44, 0x89, 0x09,
		0x42, 0x89, 0x54, 0x01, 0xFC, 0xC3, 0x4C, 0x8B, 0x0A, 0x4A, 0x8B, 0x54, 0x02, 0xF8, 0x4C, 0x89,
		0x09, 0x4A, 0x89, 0x54, 0x01, 0xF8, 0xC3, 0x49, 0x83, 0xF8, 0x20, 0x77, 0x17, 0xF3, 0x0F, 0x6F,
		0x02, 0xF3, 0x42, 0x0F, 0x6F, 0x4C, 0x02, 0xF0, 0xF3, 0x0F, 0x7F, 0x01, 0xF3, 0x42, 0x0F, 0x7F,
		0x4C, 0x01, 0xF0, 0xC3, 0x49, 0x81, 0xF8, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x87, 0x00, 0x00, 0x00,
		0x00, 0x49, 0x89, 0xC9, 0x49, 0x29, 0xD1, 0x4D, 0x39, 0xC1, 0x72, 0x45, 0x49, 0x83, 0xE8, 0x20,
		0xF3, 0x42, 0x0F, 0x6F, 0x24, 0x02, 0xF3, 0x42, 0x0F, 0x6F, 0x6C, 0x02, 0x10, 0x45, 0x31, 0xC9,
		0xF3, 0x42, 0x0F, 0x6F, 0x04, 0x0A, 0xF3, 0x42, 0x0F, 0x6F, 0x4C, 0x0A, 0x10, 0xF3, 0x42, 0x0F,
		0x7F, 0x04, 0x09, 0xF3, 0x42, 0x0F, 0x7F, 0x4C, 0x09, 0x10, 0x49, 0x83, 0xC1, 0x20, 0x4D, 0x39,
		0xC1, 0x72, 0xDD, 0xF3, 0x42, 0x0F, 0x7F, 0x24, 0x01, 0xF3, 0x42, 0x0F, 0x7F, 0x6C, 0x01, 0x10,
		0xC3, 0xF3, 0x0F, 0x6F, 0x22, 0xF3, 0x0F, 0x6F, 0x6A, 0x10, 0x4D, 0x8D, 0x48, 0xE0, 0xF3, 0x42,
		0x0F, 0x6F, 0x04, 0x0A, 0xF3, 0x42, 0x0F, 0x6F, 0x4C, 0x0A, 0x10, 0xF3, 0x42, 0x0F, 0x7F, 0x04,
		0x09, 0xF3, 0x42, 0x0F, 0x7F, 0x4C, 0x09, 0x10, 0x49, 0x83, 0xE9, 0x20, 0x77, 0xE0, 0xF3, 0x0F,
		0x7F, 0x21, 0xF3, 0x0F, 0x7F, 0x69, 0x10, 0xC3,
	},
	fix: []int{0x08, 0x8d},
}

// memset (rcx = dst, dl = byte, r8 = n): Mem.Fill. n > 256 goes to the thunk.
//
//	000: 48 89 c8                       mov rax, rcx
//	003: 49 81 f8 00 01 00 00           cmp r8, 0x100
//	00a: 0f 87 00 00 00 00              ja thunk
//	010: 0f b6 d2                       movzx edx, dl
//	013: 49 b9 01 01 01 01 01 01 01 01  movabs r9, 0x101010101010101
//	01d: 49 0f af d1                    imul rdx, r9
//	021: 49 83 f8 10                    cmp r8, 0x10
//	025: 77 34                          ja 05b
//	027: 49 83 f8 08                    cmp r8, 0x8
//	02b: 73 25                          jae 052
//	02d: 49 83 f8 04                    cmp r8, 0x4
//	031: 73 17                          jae 04a
//	033: 49 83 f8 02                    cmp r8, 0x2
//	037: 73 08                          jae 041
//	039: 4d 85 c0                       test r8, r8
//	03c: 74 02                          je 040
//	03e: 88 11                          mov byte ptr [rcx], dl
//	040: c3                             ret
//	041: 66 89 11                       mov word ptr [rcx], dx
//	044: 42 88 54 01 ff                 mov byte ptr [rcx+r8-0x1], dl
//	049: c3                             ret
//	04a: 89 11                          mov dword ptr [rcx], edx
//	04c: 42 89 54 01 fc                 mov dword ptr [rcx+r8-0x4], edx
//	051: c3                             ret
//	052: 48 89 11                       mov qword ptr [rcx], rdx
//	055: 4a 89 54 01 f8                 mov qword ptr [rcx+r8-0x8], rdx
//	05a: c3                             ret
//	05b: 66 48 0f 6e c2                 movq xmm0, rdx
//	060: 66 0f 70 c0 44                 pshufd xmm0, xmm0, 0x44
//	065: 49 83 f8 20                    cmp r8, 0x20
//	069: 77 0c                          ja 077
//	06b: f3 0f 7f 01                    movdqu xmmword ptr [rcx], xmm0
//	06f: f3 42 0f 7f 44 01 f0           movdqu xmmword ptr [rcx+r8-0x10], xmm0
//	076: c3                             ret
//	077: 49 83 e8 20                    sub r8, 0x20
//	07b: 45 31 c9                       xor r9d, r9d
//	07e: f3 42 0f 7f 04 09              movdqu xmmword ptr [rcx+r9], xmm0
//	084: f3 42 0f 7f 44 09 10           movdqu xmmword ptr [rcx+r9+0x10], xmm0
//	08b: 49 83 c1 20                    add r9, 0x20
//	08f: 4d 39 c1                       cmp r9, r8
//	092: 72 ea                          jb 07e
//	094: f3 42 0f 7f 04 01              movdqu xmmword ptr [rcx+r8], xmm0
//	09a: f3 42 0f 7f 44 01 10           movdqu xmmword ptr [rcx+r8+0x10], xmm0
//	0a1: c3                             ret
var guestMemset = guestBlob{
	code: []byte{
		0x48, 0x89, 0xC8, 0x49, 0x81, 0xF8, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x87, 0x00, 0x00, 0x00, 0x00,
		0x0F, 0xB6, 0xD2, 0x49, 0xB9, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x49, 0x0F, 0xAF,
		0xD1, 0x49, 0x83, 0xF8, 0x10, 0x77, 0x34, 0x49, 0x83, 0xF8, 0x08, 0x73, 0x25, 0x49, 0x83, 0xF8,
		0x04, 0x73, 0x17, 0x49, 0x83, 0xF8, 0x02, 0x73, 0x08, 0x4D, 0x85, 0xC0, 0x74, 0x02, 0x88, 0x11,
		0xC3, 0x66, 0x89, 0x11, 0x42, 0x88, 0x54, 0x01, 0xFF, 0xC3, 0x89, 0x11, 0x42, 0x89, 0x54, 0x01,
		0xFC, 0xC3, 0x48, 0x89, 0x11, 0x4A, 0x89, 0x54, 0x01, 0xF8, 0xC3, 0x66, 0x48, 0x0F, 0x6E, 0xC2,
		0x66, 0x0F, 0x70, 0xC0, 0x44, 0x49, 0x83, 0xF8, 0x20, 0x77, 0x0C, 0xF3, 0x0F, 0x7F, 0x01, 0xF3,
		0x42, 0x0F, 0x7F, 0x44, 0x01, 0xF0, 0xC3, 0x49, 0x83, 0xE8, 0x20, 0x45, 0x31, 0xC9, 0xF3, 0x42,
		0x0F, 0x7F, 0x04, 0x09, 0xF3, 0x42, 0x0F, 0x7F, 0x44, 0x09, 0x10, 0x49, 0x83, 0xC1, 0x20, 0x4D,
		0x39, 0xC1, 0x72, 0xEA, 0xF3, 0x42, 0x0F, 0x7F, 0x04, 0x01, 0xF3, 0x42, 0x0F, 0x7F, 0x44, 0x01,
		0x10, 0xC3,
	},
	fix: []int{0x0c},
}

// memcmp (rcx = a, rdx = b, r8 = n): memCmp, 0 / 1 / ^0 by the first differing
// byte compared unsigned. Words of 8 (4) bytes inside [p, p+n), the last one
// overlapping; the differing byte of a word is found with bsf (the lowest
// differing bit lies in the first differing byte: little endian). n < 4 is
// compared bytewise; n > 256 goes to the thunk, and so does an operand that
// lies in more than one 64 KiB chunk: a word across the boundary could fault
// behind a difference, where memCmp (which reads no byte behind the first
// difference that could fault) returns. Inside one chunk (the unit of mapping)
// either the first byte faults or none does; only in a chunk with uncommitted
// pages (mem commit state) can a word reach an uncommitted page behind a
// difference, for a caller whose [p, p+n) is not all accessible.
//
//	000: 49 81 f8 00 01 00 00           cmp r8, 0x100
//	007: 0f 87 00 00 00 00              ja thunk
//	00d: 4a 8d 44 01 ff                 lea rax, [rcx+r8-0x1]
//	012: 48 31 c8                       xor rax, rcx
//	015: 4e 8d 4c 02 ff                 lea r9, [rdx+r8-0x1]
//	01a: 49 31 d1                       xor r9, rdx
//	01d: 4c 09 c8                       or rax, r9
//	020: 48 3d 00 00 01 00              cmp rax, 0x10000
//	026: 0f 83 00 00 00 00              jae thunk
//	02c: 31 c0                          xor eax, eax
//	02e: 49 83 f8 08                    cmp r8, 0x8
//	032: 72 2c                          jb 060
//	034: 49 83 e8 08                    sub r8, 0x8
//	038: 74 16                          je 050
//	03a: 4c 8b 0c 01                    mov r9, qword ptr [rcx+rax]
//	03e: 4c 8b 14 02                    mov r10, qword ptr [rdx+rax]
//	042: 4d 39 d1                       cmp r9, r10
//	045: 75 7b                          jne 0c2
//	047: 48 83 c0 08                    add rax, 0x8
//	04b: 4c 39 c0                       cmp rax, r8
//	04e: 72 ea                          jb 03a
//	050: 4e 8b 0c 01                    mov r9, qword ptr [rcx+r8]
//	054: 4e 8b 14 02                    mov r10, qword ptr [rdx+r8]
//	058: 4d 39 d1                       cmp r9, r10
//	05b: 75 65                          jne 0c2
//	05d: 31 c0                          xor eax, eax
//	05f: c3                             ret
//	060: 49 83 f8 04                    cmp r8, 0x4
//	064: 72 1d                          jb 083
//	066: 44 8b 09                       mov r9d, dword ptr [rcx]
//	069: 44 8b 12                       mov r10d, dword ptr [rdx]
//	06c: 4d 39 d1                       cmp r9, r10
//	06f: 75 51                          jne 0c2
//	071: 46 8b 4c 01 fc                 mov r9d, dword ptr [rcx+r8-0x4]
//	076: 46 8b 54 02 fc                 mov r10d, dword ptr [rdx+r8-0x4]
//	07b: 4d 39 d1                       cmp r9, r10
//	07e: 75 42                          jne 0c2
//	080: 31 c0                          xor eax, eax
//	082: c3                             ret
//	083: 4d 85 c0                       test r8, r8
//	086: 74 37                          je 0bf
//	088: 44 0f b6 09                    movzx r9d, byte ptr [rcx]
//	08c: 44 0f b6 12                    movzx r10d, byte ptr [rdx]
//	090: 4d 39 d1                       cmp r9, r10
//	093: 75 4a                          jne 0df
//	095: 49 83 f8 01                    cmp r8, 0x1
//	099: 74 24                          je 0bf
//	09b: 44 0f b6 49 01                 movzx r9d, byte ptr [rcx+0x1]
//	0a0: 44 0f b6 52 01                 movzx r10d, byte ptr [rdx+0x1]
//	0a5: 4d 39 d1                       cmp r9, r10
//	0a8: 75 35                          jne 0df
//	0aa: 49 83 f8 02                    cmp r8, 0x2
//	0ae: 74 0f                          je 0bf
//	0b0: 44 0f b6 49 02                 movzx r9d, byte ptr [rcx+0x2]
//	0b5: 44 0f b6 52 02                 movzx r10d, byte ptr [rdx+0x2]
//	0ba: 4d 39 d1                       cmp r9, r10
//	0bd: 75 20                          jne 0df
//	0bf: 31 c0                          xor eax, eax
//	0c1: c3                             ret
//	0c2: 4c 89 c8                       mov rax, r9
//	0c5: 4c 31 d0                       xor rax, r10
//	0c8: 48 0f bc c0                    bsf rax, rax
//	0cc: 83 e0 38                       and eax, 0x38
//	0cf: 89 c1                          mov ecx, eax
//	0d1: 49 d3 e9                       shr r9, cl
//	0d4: 49 d3 ea                       shr r10, cl
//	0d7: 45 0f b6 c9                    movzx r9d, r9b
//	0db: 45 0f b6 d2                    movzx r10d, r10b
//	0df: 4d 29 d1                       sub r9, r10
//	0e2: 49 c1 f9 3f                    sar r9, 0x3f
//	0e6: 49 83 c9 01                    or r9, 0x1
//	0ea: 4c 89 c8                       mov rax, r9
//	0ed: c3                             ret
var guestMemcmp = guestBlob{
	code: []byte{
		0x49, 0x81, 0xF8, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x87, 0x00, 0x00, 0x00, 0x00, 0x4A, 0x8D, 0x44,
		0x01, 0xFF, 0x48, 0x31, 0xC8, 0x4E, 0x8D, 0x4C, 0x02, 0xFF, 0x49, 0x31, 0xD1, 0x4C, 0x09, 0xC8,
		0x48, 0x3D, 0x00, 0x00, 0x01, 0x00, 0x0F, 0x83, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0x49, 0x83,
		0xF8, 0x08, 0x72, 0x2C, 0x49, 0x83, 0xE8, 0x08, 0x74, 0x16, 0x4C, 0x8B, 0x0C, 0x01, 0x4C, 0x8B,
		0x14, 0x02, 0x4D, 0x39, 0xD1, 0x75, 0x7B, 0x48, 0x83, 0xC0, 0x08, 0x4C, 0x39, 0xC0, 0x72, 0xEA,
		0x4E, 0x8B, 0x0C, 0x01, 0x4E, 0x8B, 0x14, 0x02, 0x4D, 0x39, 0xD1, 0x75, 0x65, 0x31, 0xC0, 0xC3,
		0x49, 0x83, 0xF8, 0x04, 0x72, 0x1D, 0x44, 0x8B, 0x09, 0x44, 0x8B, 0x12, 0x4D, 0x39, 0xD1, 0x75,
		0x51, 0x46, 0x8B, 0x4C, 0x01, 0xFC, 0x46, 0x8B, 0x54, 0x02, 0xFC, 0x4D, 0x39, 0xD1, 0x75, 0x42,
		0x31, 0xC0, 0xC3, 0x4D, 0x85, 0xC0, 0x74, 0x37, 0x44, 0x0F, 0xB6, 0x09, 0x44, 0x0F, 0xB6, 0x12,
		0x4D, 0x39, 0xD1, 0x75, 0x4A, 0x49, 0x83, 0xF8, 0x01, 0x74, 0x24, 0x44, 0x0F, 0xB6, 0x49, 0x01,
		0x44, 0x0F, 0xB6, 0x52, 0x01, 0x4D, 0x39, 0xD1, 0x75, 0x35, 0x49, 0x83, 0xF8, 0x02, 0x74, 0x0F,
		0x44, 0x0F, 0xB6, 0x49, 0x02, 0x44, 0x0F, 0xB6, 0x52, 0x02, 0x4D, 0x39, 0xD1, 0x75, 0x20, 0x31,
		0xC0, 0xC3, 0x4C, 0x89, 0xC8, 0x4C, 0x31, 0xD0, 0x48, 0x0F, 0xBC, 0xC0, 0x83, 0xE0, 0x38, 0x89,
		0xC1, 0x49, 0xD3, 0xE9, 0x49, 0xD3, 0xEA, 0x45, 0x0F, 0xB6, 0xC9, 0x45, 0x0F, 0xB6, 0xD2, 0x4D,
		0x29, 0xD1, 0x49, 0xC1, 0xF9, 0x3F, 0x49, 0x83, 0xC9, 0x01, 0x4C, 0x89, 0xC8, 0xC3,
	},
	fix: []int{0x09, 0x28},
}

// strncmp (rcx = a, rdx = b, r8 = n): cstrCmp, with n capped at 1<<31 by the
// HLE registration; strictly bytewise in the order a[i], b[i]: it stops at the
// first difference, at a NUL and at n. n > 1<<31 goes to the thunk (which
// applies the cap). After 32 equal bytes without a NUL (and more to compare)
// the arguments are restored and the thunk does the whole call: the Go
// version is faster on long strings.
//
//	000: b8 00 00 00 80                 mov eax, 0x80000000
//	005: 49 39 c0                       cmp r8, rax
//	008: 0f 87 00 00 00 00              ja thunk
//	00e: 49 83 f8 04                    cmp r8, 0x4
//	012: 0f 82 95 00 00 00              jb 0ad
//	018: 4d 89 ca                       mov r10, r9
//	01b: 41 bb 08 00 00 00              mov r11d, 0x8
//	021: 0f b6 01                       movzx eax, byte ptr [rcx]
//	024: 44 0f b6 0a                    movzx r9d, byte ptr [rdx]
//	028: 4c 39 c8                       cmp rax, r9
//	02b: 0f 85 c0 00 00 00              jne 0f1
//	031: 85 c0                          test eax, eax
//	033: 0f 84 b5 00 00 00              je 0ee
//	039: 0f b6 41 01                    movzx eax, byte ptr [rcx+0x1]
//	03d: 44 0f b6 4a 01                 movzx r9d, byte ptr [rdx+0x1]
//	042: 4c 39 c8                       cmp rax, r9
//	045: 0f 85 a6 00 00 00              jne 0f1
//	04b: 85 c0                          test eax, eax
//	04d: 0f 84 9b 00 00 00              je 0ee
//	053: 0f b6 41 02                    movzx eax, byte ptr [rcx+0x2]
//	057: 44 0f b6 4a 02                 movzx r9d, byte ptr [rdx+0x2]
//	05c: 4c 39 c8                       cmp rax, r9
//	05f: 0f 85 8c 00 00 00              jne 0f1
//	065: 85 c0                          test eax, eax
//	067: 0f 84 81 00 00 00              je 0ee
//	06d: 0f b6 41 03                    movzx eax, byte ptr [rcx+0x3]
//	071: 44 0f b6 4a 03                 movzx r9d, byte ptr [rdx+0x3]
//	076: 4c 39 c8                       cmp rax, r9
//	079: 75 76                          jne 0f1
//	07b: 85 c0                          test eax, eax
//	07d: 74 6f                          je 0ee
//	07f: 48 83 c1 04                    add rcx, 0x4
//	083: 48 83 c2 04                    add rdx, 0x4
//	087: 49 83 e8 04                    sub r8, 0x4
//	08b: 74 61                          je 0ee
//	08d: 49 83 f8 04                    cmp r8, 0x4
//	091: 72 1a                          jb 0ad
//	093: 49 83 eb 01                    sub r11, 0x1
//	097: 75 88                          jne 021
//	099: 48 83 e9 20                    sub rcx, 0x20
//	09d: 48 83 ea 20                    sub rdx, 0x20
//	0a1: 49 83 c0 20                    add r8, 0x20
//	0a5: 4d 89 d1                       mov r9, r10
//	0a8: e9 00 00 00 00                 jmp thunk
//	0ad: 4d 85 c0                       test r8, r8
//	0b0: 74 3c                          je 0ee
//	0b2: 0f b6 01                       movzx eax, byte ptr [rcx]
//	0b5: 44 0f b6 0a                    movzx r9d, byte ptr [rdx]
//	0b9: 4c 39 c8                       cmp rax, r9
//	0bc: 75 33                          jne 0f1
//	0be: 85 c0                          test eax, eax
//	0c0: 74 2c                          je 0ee
//	0c2: 49 83 f8 01                    cmp r8, 0x1
//	0c6: 74 26                          je 0ee
//	0c8: 0f b6 41 01                    movzx eax, byte ptr [rcx+0x1]
//	0cc: 44 0f b6 4a 01                 movzx r9d, byte ptr [rdx+0x1]
//	0d1: 4c 39 c8                       cmp rax, r9
//	0d4: 75 1b                          jne 0f1
//	0d6: 85 c0                          test eax, eax
//	0d8: 74 14                          je 0ee
//	0da: 49 83 f8 02                    cmp r8, 0x2
//	0de: 74 0e                          je 0ee
//	0e0: 0f b6 41 02                    movzx eax, byte ptr [rcx+0x2]
//	0e4: 44 0f b6 4a 02                 movzx r9d, byte ptr [rdx+0x2]
//	0e9: 4c 39 c8                       cmp rax, r9
//	0ec: 75 03                          jne 0f1
//	0ee: 31 c0                          xor eax, eax
//	0f0: c3                             ret
//	0f1: 4c 29 c8                       sub rax, r9
//	0f4: 48 c1 f8 3f                    sar rax, 0x3f
//	0f8: 48 83 c8 01                    or rax, 0x1
//	0fc: c3                             ret
var guestStrncmp = guestBlob{
	code: []byte{
		0xB8, 0x00, 0x00, 0x00, 0x80, 0x49, 0x39, 0xC0, 0x0F, 0x87, 0x00, 0x00, 0x00, 0x00, 0x49, 0x83,
		0xF8, 0x04, 0x0F, 0x82, 0x95, 0x00, 0x00, 0x00, 0x4D, 0x89, 0xCA, 0x41, 0xBB, 0x08, 0x00, 0x00,
		0x00, 0x0F, 0xB6, 0x01, 0x44, 0x0F, 0xB6, 0x0A, 0x4C, 0x39, 0xC8, 0x0F, 0x85, 0xC0, 0x00, 0x00,
		0x00, 0x85, 0xC0, 0x0F, 0x84, 0xB5, 0x00, 0x00, 0x00, 0x0F, 0xB6, 0x41, 0x01, 0x44, 0x0F, 0xB6,
		0x4A, 0x01, 0x4C, 0x39, 0xC8, 0x0F, 0x85, 0xA6, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x0F, 0x84, 0x9B,
		0x00, 0x00, 0x00, 0x0F, 0xB6, 0x41, 0x02, 0x44, 0x0F, 0xB6, 0x4A, 0x02, 0x4C, 0x39, 0xC8, 0x0F,
		0x85, 0x8C, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x0F, 0x84, 0x81, 0x00, 0x00, 0x00, 0x0F, 0xB6, 0x41,
		0x03, 0x44, 0x0F, 0xB6, 0x4A, 0x03, 0x4C, 0x39, 0xC8, 0x75, 0x76, 0x85, 0xC0, 0x74, 0x6F, 0x48,
		0x83, 0xC1, 0x04, 0x48, 0x83, 0xC2, 0x04, 0x49, 0x83, 0xE8, 0x04, 0x74, 0x61, 0x49, 0x83, 0xF8,
		0x04, 0x72, 0x1A, 0x49, 0x83, 0xEB, 0x01, 0x75, 0x88, 0x48, 0x83, 0xE9, 0x20, 0x48, 0x83, 0xEA,
		0x20, 0x49, 0x83, 0xC0, 0x20, 0x4D, 0x89, 0xD1, 0xE9, 0x00, 0x00, 0x00, 0x00, 0x4D, 0x85, 0xC0,
		0x74, 0x3C, 0x0F, 0xB6, 0x01, 0x44, 0x0F, 0xB6, 0x0A, 0x4C, 0x39, 0xC8, 0x75, 0x33, 0x85, 0xC0,
		0x74, 0x2C, 0x49, 0x83, 0xF8, 0x01, 0x74, 0x26, 0x0F, 0xB6, 0x41, 0x01, 0x44, 0x0F, 0xB6, 0x4A,
		0x01, 0x4C, 0x39, 0xC8, 0x75, 0x1B, 0x85, 0xC0, 0x74, 0x14, 0x49, 0x83, 0xF8, 0x02, 0x74, 0x0E,
		0x0F, 0xB6, 0x41, 0x02, 0x44, 0x0F, 0xB6, 0x4A, 0x02, 0x4C, 0x39, 0xC8, 0x75, 0x03, 0x31, 0xC0,
		0xC3, 0x4C, 0x29, 0xC8, 0x48, 0xC1, 0xF8, 0x3F, 0x48, 0x83, 0xC8, 0x01, 0xC3,
	},
	fix: []int{0x0a, 0xa9},
}

// _errno: the thread's errno address from the emulator-private TEB slot
// tebCrtErrno (mirrored there by CRT.errnoAddr); 0 = not allocated yet: the
// thunk allocates it (heapAllocRaw(16), as before).
//
//	000: 65 48 8b 04 25 00 20 00 00     mov rax, qword ptr gs:[0x2000]
//	009: 48 85 c0                       test rax, rax
//	00c: 0f 84 00 00 00 00              je thunk
//	012: c3                             ret
var guestErrno = guestBlob{
	code: []byte{
		0x65, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, 0x48, 0x85, 0xC0, 0x0F, 0x84, 0x00, 0x00,
		0x00, 0x00, 0xC3,
	},
	fix: []int{0x0e},
}

// GetLastError: TEB.LastErrorValue (gs:[0x68]), zero-extended.
//
//	000: 65 8b 04 25 68 00 00 00        mov eax, dword ptr gs:[0x68]
//	008: c3                             ret
var guestGetLastError = guestBlob{
	code: []byte{
		0x65, 0x8B, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0xC3,
	},
}

// SetLastError (ecx = code): TEB.LastErrorValue = ecx; returns 0 as the HLE.
//
//	000: 65 89 0c 25 68 00 00 00        mov dword ptr gs:[0x68], ecx
//	008: 31 c0                          xor eax, eax
//	00a: c3                             ret
var guestSetLastError = guestBlob{
	code: []byte{
		0x65, 0x89, 0x0C, 0x25, 0x68, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3,
	},
}

// TlsGetValue (ecx = index): indices below 64 are always in range
// (len(tlsSlots) = 1088) and live in TEB.TlsSlots (tlsSlotAddr): last error =
// 0, then the slot. Any other index goes to the thunk.
//
//	000: 83 f9 40                       cmp ecx, 0x40
//	003: 0f 83 00 00 00 00              jae thunk
//	009: 65 c7 04 25 68 00 00 00 00 00 00 00 mov dword ptr gs:[0x68], 0x0
//	015: 89 c8                          mov eax, ecx
//	017: 65 48 8b 04 c5 80 14 00 00     mov rax, qword ptr gs:[8*rax+0x1480]
//	020: c3                             ret
var guestTlsGetValue = guestBlob{
	code: []byte{
		0x83, 0xF9, 0x40, 0x0F, 0x83, 0x00, 0x00, 0x00, 0x00, 0x65, 0xC7, 0x04, 0x25, 0x68, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0xC8, 0x65, 0x48, 0x8B, 0x04, 0xC5, 0x80, 0x14, 0x00, 0x00,
		0xC3,
	},
	fix: []int{0x05},
}
