//go:build arm64 || amd64

package mem

import "unsafe"

// Little-endian loads and stores at offset o of a chunk (o+size <= ChunkSize,
// checked by the callers). These hosts are little-endian and allow unaligned
// accesses, so they are plain (possibly unaligned) loads and stores; the
// pointed-to types hold no pointers, so checkptr accepts the misalignment.

func ld16(c *chunk, o uint64) uint16 { return *(*uint16)(unsafe.Add(unsafe.Pointer(c), o)) }
func ld32(c *chunk, o uint64) uint32 { return *(*uint32)(unsafe.Add(unsafe.Pointer(c), o)) }
func ld64(c *chunk, o uint64) uint64 { return *(*uint64)(unsafe.Add(unsafe.Pointer(c), o)) }

func st16(c *chunk, o uint64, v uint16) { *(*uint16)(unsafe.Add(unsafe.Pointer(c), o)) = v }
func st32(c *chunk, o uint64, v uint32) { *(*uint32)(unsafe.Add(unsafe.Pointer(c), o)) = v }
func st64(c *chunk, o uint64, v uint64) { *(*uint64)(unsafe.Add(unsafe.Pointer(c), o)) = v }
