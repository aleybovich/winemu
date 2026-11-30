package win

func cntvct() uint64
func cntfrq() uint64
func userTimebaseMode() uint8

// kuserClock returns the raw counter as the cadence clock of updateKUSER,
// or a zero frequency when the counter is not usable from user mode or
// reports an implausible frequency.
func kuserClock() (tick func() uint64, hz uint64) {
	if userTimebaseMode() == 0 {
		return nil, 0
	}
	return cntvct, cntfrq()
}
