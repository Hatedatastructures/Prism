// Package main 提供基于 sing-shadowsocks 的 SS2022 回显服务端。
// 它用于验证 C++ 客户端与 mihomo 同栈实现的互操作。
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

const psk = "5n5ESu953i/pjIp02oZvHA=="

// echoHandler 回写流连接收到的数据。
type echoHandler struct{}

// NewConnection 回写数据直至复制结束，然后关闭连接。
func (echoHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	_, _ = io.Copy(conn, conn)
	_ = conn.Close()
	return nil
}

// NewPacketConnection 不处理或关闭数据报连接，直接返回成功。
func (echoHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	return nil
}

// NewError 忽略连接错误。
func (echoHandler) NewError(ctx context.Context, err error) {}

// main 启动 SS2022 回显服务并为每条连接启动处理任务。
func main() {
	service, err := shadowaead_2022.NewServiceWithPassword(
		"2022-blake3-aes-128-gcm", psk, 60, echoHandler{}, time.Now)
	if err != nil {
		panic(err)
	}

	addr := "127.0.0.1:19080"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	fmt.Printf("server listening on %s\n", addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		go func(c net.Conn) {
			if err := service.NewConnection(context.Background(), c, M.Metadata{}); err != nil {
				fmt.Printf("server conn error: %v\n", err)
			}
		}(conn)
	}
}
