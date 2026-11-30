//go:build !windows

package main

import "time"

var benchmarkClockOrigin = time.Now()

func benchmarkClockFrequency() int64 {
	return int64(time.Second)
}

func benchmarkClockNow() int64 {
	return time.Since(benchmarkClockOrigin).Nanoseconds()
}
