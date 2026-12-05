//go:build windows

package main

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

func windowFileTransient(err error) bool {
	return os.IsNotExist(err) || errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.Errno(33))
}

var counter = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
var frequency = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")

func clockNow() int64 {
	var value int64
	if ok, _, _ := counter.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		panic("QueryPerformanceCounter failed")
	}
	return value
}

func clockFrequency() int64 {
	var value int64
	if ok, _, _ := frequency.Call(uintptr(unsafe.Pointer(&value))); ok == 0 || value <= 0 {
		panic("QueryPerformanceFrequency failed")
	}
	return value
}
