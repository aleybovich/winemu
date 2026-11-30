//go:build !(darwin && arm64)

package win

// kuserClock: no raw counter here, updateKUSER uses the monotonic clock.
func kuserClock() (tick func() uint64, hz uint64) { return nil, 0 }
