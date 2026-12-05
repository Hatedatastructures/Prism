//go:build !windows

package main

import "time"

// EventClockNow @brief 读取非 Windows 平台的系统时间。
// @return Unix 纳秒值转换为 uint64 的结果。
// @note 系统时间可能调整，该值不保证单调递增。
func EventClockNow() uint64 {
	return uint64(time.Now().UnixNano())
}

// EventClockFrequencyHz @brief 返回非 Windows 时间值的刻度频率。
// @return 每秒十亿个纳秒刻度。
func EventClockFrequencyHz() uint64 {
	return 1000000000
}
