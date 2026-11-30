//go:build !windows

package main

import "time"

func EventClockNow() uint64 {
	return uint64(time.Now().UnixNano())
}

func EventClockFrequencyHz() uint64 {
	return 1000000000
}
