// Package main 用固定字节向量检查 Hysteria2 测试帧。
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	tcpKind = 0x01
	udpKind = 0x02
	domain  = "example.com"
)

// appendAddress 将域名长度、域名和大端端口追加到 out。
// 调用方须保证 host 的字节长度不超过 255。
func appendAddress(out []byte, host string, port uint16) []byte {
	out = append(out, 0x02, byte(len(host)))
	out = append(out, host...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	return append(out, portBytes[:]...)
}

// buildTCP 为固定目标构造 TCP 测试帧。
func buildTCP(payload []byte) []byte {
	out := append([]byte{tcpKind}, appendAddress(nil, domain, 443)...)
	return append(out, payload...)
}

// buildUDP 为固定目标构造带固定头的数据报测试帧。
func buildUDP(payload []byte) []byte {
	out := []byte{udpKind, 0x78, 0x56, 0x34, 0x12, 0x02, 0x00, 0x00, 0x00}
	out = append(out, appendAddress(nil, domain, 443)...)
	return append(out, payload...)
}

// parseAddress 检查固定域名和端口，并返回地址字段长度及匹配结果。
func parseAddress(wire []byte) (int, bool) {
	if len(wire) < 2 || wire[0] != 0x02 || int(wire[1])+4 > len(wire) {
		return 0, false
	}
	length := int(wire[1])
	if !bytes.Equal(wire[2:2+length], []byte(domain)) {
		return 0, false
	}
	port := binary.BigEndian.Uint16(wire[2+length : 4+length])
	return 4 + length, port == 443
}

// validTCP 检查 TCP 测试帧的目标和载荷。
func validTCP(wire, payload []byte) bool {
	if len(wire) <= 1 || wire[0] != tcpKind {
		return false
	}
	addressLength, ok := parseAddress(wire[1:])
	return ok && bytes.Equal(wire[1+addressLength:], payload)
}

// validUDP 检查数据报测试帧的固定头、目标和载荷。
func validUDP(wire, payload []byte) bool {
	if len(wire) <= 9 || wire[0] != udpKind || binary.LittleEndian.Uint32(wire[1:5]) != 0x12345678 ||
		binary.LittleEndian.Uint32(wire[5:9]) != 2 {
		return false
	}
	addressLength, ok := parseAddress(wire[9:])
	return ok && bytes.Equal(wire[9+addressLength:], payload)
}

// main 生成固定向量并检查编码结果。
func main() {
	payload := []byte("hysteria2-vector")
	if validTCP(buildTCP(payload), payload) && validUDP(buildUDP(payload), payload) {
		fmt.Println("PASS: Hysteria2 TCP/UDP reference vectors ok")
		return
	}
	fmt.Println("FAIL: Hysteria2 reference vector mismatch")
}
