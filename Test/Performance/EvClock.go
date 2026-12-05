//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// eventClockCounter @brief Windows 性能计数器读取入口。
var eventClockCounter = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
// eventClockFrequency @brief Windows 性能计数器频率查询入口。
var eventClockFrequency = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")

// EventClockNow @brief 读取 Windows 性能计数器。
// @return 原始计数器刻度；系统调用失败时返回零。
// @note 刻度频率由 EventClockFrequencyHz 提供。
func EventClockNow() uint64 {
	var Value int64
	Result, _, _ := eventClockCounter.Call(uintptr(unsafe.Pointer(&Value)))
	if Result == 0 {
		return 0
	}
	return uint64(Value)
}

// EventClockFrequencyHz @brief 查询 Windows 性能计数器频率。
// @return 每秒刻度数；查询失败或频率非正时返回零。
func EventClockFrequencyHz() uint64 {
	var Value int64
	Result, _, _ := eventClockFrequency.Call(uintptr(unsafe.Pointer(&Value)))
	if Result == 0 || Value <= 0 {
		return 0
	}
	return uint64(Value)
}
