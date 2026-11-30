//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	queryCounter   = kernel32.NewProc("QueryPerformanceCounter")
	queryFrequency = kernel32.NewProc("QueryPerformanceFrequency")
	clockFrequency = readFrequency()
)

func readFrequency() int64 {
	var value int64
	if ok, _, err := queryFrequency.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		panic(err)
	}
	return value
}

func benchmarkClockFrequency() int64 { return clockFrequency }

func benchmarkClockNow() int64 {
	var value int64
	if ok, _, err := queryCounter.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		panic(err)
	}
	return value
}
