package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

const DatagramPayloadBytes = 1024
const DatagramGoalBytes = uint64(4) << 30
const DatagramGoalRecords = DatagramGoalBytes / DatagramPayloadBytes

// 限制最长测试的记录内存；达到上限时明确失败，不能当作完成负载。
const DatagramMaxRecords = uint64(1) << 27
const DatagramMagic = "PRG7UDP1"

const (
	DatagramData byte = iota
	DatagramProbe
	DatagramFinish
)

type DatagramIdentity struct {
	Run         uint64
	Association int
}

// Payload 是 echo 负载，不是 Hysteria2 或 TUIC 的 wire 格式。
func (Identity DatagramIdentity) Payload(Kind byte, Sequence uint64) []byte {
	Payload := make([]byte, DatagramPayloadBytes)
	for Index := 26; Index < len(Payload); Index++ {
		Payload[Index] = byte((Index*31 + Identity.Association*17) % 251)
	}
	copy(Payload, DatagramMagic)
	binary.BigEndian.PutUint64(Payload[8:16], Identity.Run)
	binary.BigEndian.PutUint64(Payload[16:24], Sequence)
	Payload[24], Payload[25] = byte(Identity.Association), Kind
	return Payload
}

// 每个接收协程独占自己的 Template；验证包括完整负载和运行标识。
func (Identity DatagramIdentity) Verify(Payload, Template []byte) (byte, uint64, bool) {
	if len(Payload) != DatagramPayloadBytes || Identity.Association < 1 || Identity.Association > StreamCount ||
		string(Payload[:8]) != DatagramMagic || binary.BigEndian.Uint64(Payload[8:16]) != Identity.Run ||
		int(Payload[24]) != Identity.Association || Payload[25] > DatagramFinish {
		return 0, 0, false
	}
	Sequence, Kind := binary.BigEndian.Uint64(Payload[16:24]), Payload[25]
	binary.BigEndian.PutUint64(Template[16:24], Sequence)
	Template[25] = Kind
	return Kind, Sequence, bytes.Equal(Payload, Template)
}

func SameDatagramAddress(Address net.Addr, Target netip.AddrPort) bool {
	if Address == nil {
		return false
	}
	if UDP, Ok := Address.(*net.UDPAddr); Ok {
		Actual := UDP.AddrPort()
		return Actual.Port() == Target.Port() && Actual.Addr().Unmap() == Target.Addr().Unmap()
	}
	Actual, Err := netip.ParseAddrPort(Address.String())
	return Err == nil && Actual.Port() == Target.Port() && Actual.Addr().Unmap() == Target.Addr().Unmap()
}
