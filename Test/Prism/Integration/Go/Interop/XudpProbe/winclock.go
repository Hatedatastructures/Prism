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

// readFrequency 读取高精度计数器频率；系统调用失败时触发 panic。
func readFrequency() int64 {
	var value int64
	if ok, _, err := queryFrequency.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		panic(err)
	}
	return value
}

// benchmarkClockFrequency 返回计时器每秒的计数频率。
func benchmarkClockFrequency() int64 { return clockFrequency }

// benchmarkClockNow 读取高精度计数器；系统调用失败时触发 panic。
func benchmarkClockNow() int64 {
	var value int64
	if ok, _, err := queryCounter.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		panic(err)
	}
	return value
}
