// Package main 提供 Gun 轻量握手与单连接回显参考工具。
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

const payload = "prism-gun-lite-external-interop-payload"

// writeAll 持续写入全部字节，并报告写入错误或无效的短写。
func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := conn.Write(data)
		if err != nil {
			return err
		}
		if written == 0 || written > len(data) {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

// readHandshake 读取并校验请求行和受支持的头字段，遇到空行后返回。
func readHandshake(reader *bufio.Reader) error {
	header, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(header, "CONNECT ") || !strings.Contains(header, " HTTP/2\r\n") {
		return fmt.Errorf("invalid gun-lite handshake")
	}
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			return readErr
		}
		if line == "\r\n" {
			return nil
		}
		// Prism 的 Gun 契约通过 HTTP/2 风格伪头传递配置的路径和服务名；
		// 参考客户端可以省略这些字段。
		if strings.HasPrefix(line, ":path: ") || strings.HasPrefix(line, ":service: ") {
			continue
		}
		return fmt.Errorf("invalid gun-lite header line")
	}
}

// runServer 接受一个连接，校验握手与载荷后回写数据。
func runServer(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	fmt.Printf("READY: Go gun-lite reference server on %s\n", addr)
	if err := os.Stdout.Sync(); err != nil {
		return fmt.Errorf("flush ready: %w", err)
	}
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	if err := readHandshake(reader); err != nil {
		return fmt.Errorf("read handshake: %w", err)
	}
	data := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, data); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	if !bytes.Equal(data, []byte(payload)) {
		return fmt.Errorf("unexpected payload")
	}
	if err := writeAll(conn, data); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	fmt.Printf("PASS: Go gun-lite reference server echo (%d bytes)\n", len(data))
	return nil
}

// runClient 发送握手和测试载荷，并核对回显。
func runClient(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	header := "CONNECT example.com HTTP/2\r\n\r\n"
	if err := writeAll(conn, []byte(header)); err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}
	if err := writeAll(conn, []byte(payload)); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	data := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, data); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	if !bytes.Equal(data, []byte(payload)) {
		return fmt.Errorf("unexpected payload")
	}
	fmt.Printf("PASS: Go gun-lite reference client echo (%d bytes)\n", len(data))
	return nil
}

// main 按指定模式运行参考客户端或服务端。
func main() {
	mode := flag.String("mode", "client", "client or server")
	addr := flag.String("addr", "127.0.0.1:19095", "TCP address")
	flag.Parse()

	var err error
	switch *mode {
	case "server":
		err = runServer(*addr)
	case "client":
		err = runClient(*addr)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: gun-lite reference interop: %v\n", err)
		os.Exit(1)
	}
}
