//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var eventClockCounter = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
var eventClockFrequency = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")

func EventClockNow() uint64 {
	var Value int64
	Result, _, _ := eventClockCounter.Call(uintptr(unsafe.Pointer(&Value)))
	if Result == 0 {
		return 0
	}
	return uint64(Value)
}

func EventClockFrequencyHz() uint64 {
	var Value int64
	Result, _, _ := eventClockFrequency.Call(uintptr(unsafe.Pointer(&Value)))
	if Result == 0 || Value <= 0 {
		return 0
	}
	return uint64(Value)
}
