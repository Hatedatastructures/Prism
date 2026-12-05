//go:build windows

package main

import (
	"net"
	"syscall"
	"unsafe"
)

// fionRead @brief 查询套接字可读字节数使用的控制码。
const fionRead uint32 = 0x4004667F
// sioTcpInfo @brief 查询 TCP 信息使用的控制码。
const sioTcpInfo uint32 = 0xD8000027

// ws2_32 @brief 提供 Windows 套接字入口的延迟加载模块。
var ws2_32 = syscall.NewLazyDLL("ws2_32.dll")
// ioctlsocket @brief 查询套接字可读字节数的系统入口。
var ioctlsocket = ws2_32.NewProc("ioctlsocket")
// wsaIoctl @brief 查询 TCP 信息的系统入口。
var wsaIoctl = ws2_32.NewProc("WSAIoctl")

// windowsTcpInfoV0 对应 Windows TCP_INFO_v0 的套接字信息布局。
type windowsTcpInfoV0 struct {
	// @brief TCP 状态字段。
	State             uint32
	// @brief 最大报文段大小字段。
	Mss               uint32
	// @brief 连接时间字段，单位为毫秒。
	ConnectionTimeMs  uint64
	// @brief TCP 时间戳启用标志。
	TimestampsEnabled uint8
	// @brief 往返时间字段，单位为微秒。
	RttUs             uint32
	// @brief 最小往返时间字段，单位为微秒。
	MinRttUs          uint32
	// @brief 在途字节数字段。
	BytesInFlight     uint32
	// @brief 拥塞窗口字段。
	Cwnd              uint32
	// @brief 发送窗口字段。
	SndWnd            uint32
	// @brief 接收窗口字段。
	RcvWnd            uint32
	// @brief 接收缓冲字段。
	RcvBuf            uint32
	// @brief 累计发送字节数字段。
	BytesOut          uint64
	// @brief 累计接收字节数字段。
	BytesIn           uint64
	// @brief 乱序字节数字段。
	BytesReordered    uint32
	// @brief 重传字节数字段。
	BytesRetrans      uint32
	// @brief 快速重传计数字段。
	FastRetrans       uint32
	// @brief 收到的重复确认计数字段。
	DupAcksIn         uint32
	// @brief 超时过程计数字段。
	TimeoutEpisodes   uint32
	// @brief SYN 重传计数字段。
	SynRetrans        uint8
}

// ReadTCPSnapshot @brief 读取 Windows TCP 可读字节数和连接信息。
// @param Conn 非空 TCP 连接；同步查询期间由调用方持有，函数不关闭它。
// @return 分别记录可读字节与 TCP 信息的快照；各查询失败时在对应错误字段保留原因。
// @note 两项系统查询独立成功或失败；快照不保证是原子的。
func ReadTCPSnapshot(Conn *net.TCPConn) TcpSnapshot {
	Output := TcpSnapshot{}
	Raw, Error := Conn.SyscallConn()
	if Error != nil {
		Output.AvailableError = Error.Error()
		Output.TcpInfoError = Error.Error()
		return Output
	}
	var AvailableError error
	var TcpInfoError error
	if Error = Raw.Control(func(FileDescriptor uintptr) {
		var Available uint32
		Result, _, SocketError := syscall.Syscall(ioctlsocket.Addr(), 3,
			FileDescriptor, uintptr(fionRead), uintptr(unsafe.Pointer(&Available)))
		if int32(Result) == -1 {
			AvailableError = SocketError
		} else {
			Output.Captured = true
			Output.AvailableBytes = Available
		}

		Version := uint32(0)
		var BytesReturned uint32
		var Info windowsTcpInfoV0
		Result, _, SocketError = syscall.Syscall9(wsaIoctl.Addr(), 9,
			FileDescriptor, uintptr(sioTcpInfo),
			uintptr(unsafe.Pointer(&Version)), unsafe.Sizeof(Version),
			uintptr(unsafe.Pointer(&Info)), unsafe.Sizeof(Info),
			uintptr(unsafe.Pointer(&BytesReturned)), 0, 0)
		if int32(Result) == -1 {
			TcpInfoError = SocketError
		} else {
			Output.TcpInfoSupported = true
			Output.State = Info.State
			Output.Mss = Info.Mss
			Output.ConnectionTimeMs = Info.ConnectionTimeMs
			Output.TimestampsEnabled = Info.TimestampsEnabled != 0
			Output.RttUs = Info.RttUs
			Output.MinRttUs = Info.MinRttUs
			Output.BytesInFlight = Info.BytesInFlight
			Output.Cwnd = Info.Cwnd
			Output.SndWnd = Info.SndWnd
			Output.RcvWnd = Info.RcvWnd
			Output.RcvBuf = Info.RcvBuf
			Output.BytesOut = Info.BytesOut
			Output.BytesIn = Info.BytesIn
			Output.BytesReordered = Info.BytesReordered
			Output.BytesRetrans = Info.BytesRetrans
			Output.FastRetrans = Info.FastRetrans
			Output.DupAcksIn = Info.DupAcksIn
			Output.TimeoutEpisodes = Info.TimeoutEpisodes
			Output.SynRetrans = Info.SynRetrans
		}
	}); Error != nil {
		Output.AvailableError = Error.Error()
		Output.TcpInfoError = Error.Error()
		return Output
	}
	if AvailableError != nil {
		Output.AvailableError = AvailableError.Error()
	}
	if TcpInfoError != nil {
		Output.TcpInfoError = TcpInfoError.Error()
	}
	return Output
}
