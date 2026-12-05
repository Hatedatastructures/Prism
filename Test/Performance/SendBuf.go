//go:build windows

package main

import (
	"errors"
	"net"
	"syscall"
)

// ReadTCPWriteBuffer @brief 同步查询 TCP 套接字的发送缓冲大小。
// @param Conn 非空 TCP 连接；调用期间由调用方持有，函数不关闭它。
// @return 成功时返回正的缓冲字节数和 nil；控制、查询失败或大小非正时返回零和错误。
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
