//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	benchmarkKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	benchmarkQueryPerformanceCounter   = benchmarkKernel32.NewProc("QueryPerformanceCounter")
	benchmarkQueryPerformanceFrequency = benchmarkKernel32.NewProc("QueryPerformanceFrequency")
	benchmarkClockFrequencyValue       = loadBenchmarkClockFrequency()
)

func loadBenchmarkClockFrequency() int64 {
	var frequency int64
	result, _, callErr := benchmarkQueryPerformanceFrequency.Call(
		uintptr(unsafe.Pointer(&frequency)))
	if result == 0 {
		panic(callErr)
	}
	return frequency
}

func benchmarkClockFrequency() int64 {
	return benchmarkClockFrequencyValue
}

func benchmarkClockNow() int64 {
	var counter int64
	result, _, callErr := benchmarkQueryPerformanceCounter.Call(
		uintptr(unsafe.Pointer(&counter)))
	if result == 0 {
		panic(callErr)
	}
	return counter
}
