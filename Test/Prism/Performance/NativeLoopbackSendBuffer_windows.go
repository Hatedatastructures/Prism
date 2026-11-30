//go:build windows

package main

import (
	"errors"
	"net"
	"syscall"
)

func ReadTCPWriteBuffer(Conn *net.TCPConn) (int, error) {
	Raw, Error := Conn.SyscallConn()
	if Error != nil {
		return 0, Error
	}
	Actual := 0
	var SocketError error
	if Error = Raw.Control(func(FileDescriptor uintptr) {
		Actual, SocketError = syscall.GetsockoptInt(syscall.Handle(FileDescriptor),
			syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); Error != nil {
		return 0, Error
	}
	if SocketError != nil {
		return 0, SocketError
	}
	if Actual <= 0 {
		return 0, errors.New("TCP send buffer is not positive")
	}
	return Actual, nil
}
