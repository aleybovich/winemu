package jit

import "winemu/internal/cpu"

// Translatable returns how many ops of b, from its first, the translator
// turns into native code (b.Len() when the whole block is translated). It is
// planBlock's verdict, exported as a hook for static audits of guest code the
// emulator supplies itself (internal/win/guestcrt_test.go); it is not used on
// any execution path.
func Translatable(b *cpu.Block) int { return planBlock(b, nil).n }
