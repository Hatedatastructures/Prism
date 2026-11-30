//go:build windows

package main

import (
	"net"
	"syscall"
	"unsafe"
)

const fionRead uint32 = 0x4004667F
const sioTcpInfo uint32 = 0xD8000027

var ws2_32 = syscall.NewLazyDLL("ws2_32.dll")
var ioctlsocket = ws2_32.NewProc("ioctlsocket")
var wsaIoctl = ws2_32.NewProc("WSAIoctl")

type windowsTcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled uint8
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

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
