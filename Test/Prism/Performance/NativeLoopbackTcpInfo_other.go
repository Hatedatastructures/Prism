//go:build !windows

package main

import "net"

func ReadTCPSnapshot(Conn *net.TCPConn) TcpSnapshot {
	return TcpSnapshot{
		AvailableError:   "TCP readiness snapshot is Windows-only",
		TcpInfoError:     "TCP readiness snapshot is Windows-only",
		TcpInfoSupported: false,
	}
}
