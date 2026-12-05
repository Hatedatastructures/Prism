//go:build !windows

package main

import "time"

// origin 是当前进程中测量计时的起点。
var origin = time.Now()

// benchmarkClockFrequency 返回每秒十亿次的纳秒计数频率。
func benchmarkClockFrequency() int64 { return int64(time.Second) }

// benchmarkClockNow 返回自计时起点以来的纳秒数。
func benchmarkClockNow() int64 { return time.Since(origin).Nanoseconds() }
