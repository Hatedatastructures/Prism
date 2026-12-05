//go:build !windows

package main

import "net"

// ReadTCPSnapshot @brief 报告非 Windows 平台不提供此 TCP 采样。
// @param Conn 与 Windows 实现保持一致的连接参数；本实现不读取它。
// @return 包含不可用说明且 TcpInfoSupported 为 false 的快照。
func ReadTCPSnapshot(Conn *net.TCPConn) TcpSnapshot {
	return TcpSnapshot{
		AvailableError:   "TCP readiness snapshot is Windows-only",
		TcpInfoError:     "TCP readiness snapshot is Windows-only",
		TcpInfoSupported: false,
	}
}
