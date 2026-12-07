package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// HttpConnectCase 描述 HTTP CONNECT 响应与预期测试结果。
type HttpConnectCase struct {
	// @brief 子测试名称。
	Name      string
	// @brief 模拟的 HTTP 响应头。
	Response  string
	// @brief 响应头后附加的隧道字节。
	Payload   string
	// @brief 握手是否预期返回错误。
	WantError bool
}

// ServeHttpConnectProbe @brief 接受一次连接并检查 CONNECT 请求后发送指定响应。
// @param Listener 调用方持有的监听器；函数不关闭监听器。
// @param Response 按值接收的响应及其后续字节。
// @param Done 接收操作错误或写入结果的通道；调用方须允许一次发送。
// @note 被接受的连接在函数返回时关闭。
func ServeHttpConnectProbe(Listener net.Listener, Response string, Done chan<- error) {
	Conn, Error := Listener.Accept()
	if Error != nil {
		Done <- Error
		return
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		Done <- Error
		return
	}
	Request, Error := http.ReadRequest(bufio.NewReader(Conn))
	if Error != nil {
		Done <- Error
		return
	}
	ExpectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("native-user:native-password"))
	if Request.Method != http.MethodConnect || Request.Host != "127.0.0.1:24680" ||
		Request.Header.Get("Proxy-Authorization") != ExpectedAuth {
		Done <- errors.New("CONNECT request or authorization mismatch")
		return
	}
	Done <- WriteFull(Conn, []byte(Response))
}

// RunHttpConnectCase @brief 执行一个 CONNECT 响应和隧道数据检查。
// @param t 报告断言失败的测试控制器。
// @param Case 按值接收的响应、载荷和预期结果。
// @note 正常路径等待服务端结果；测试提前终止时不等待服务协程。
func RunHttpConnectCase(t *testing.T, Case HttpConnectCase) {
	Listener, Error := net.Listen("tcp4", "127.0.0.1:0")
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Done := make(chan error, 1)
	go ServeHttpConnectProbe(Listener, Case.Response+Case.Payload, Done)
	Conn, Error := net.DialTimeout("tcp4", Listener.Addr().String(), 5*time.Second)
	if Error != nil {
		t.Fatal(Error)
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		t.Fatal(Error)
	}
	Error = HttpConnectHandshake(Conn, 24680)
	if (Error != nil) != Case.WantError {
		t.Fatalf("unexpected CONNECT result: %v", Error)
	}
	if !Case.WantError {
		Payload := make([]byte, len(Case.Payload))
		if _, Error = io.ReadFull(Conn, Payload); Error != nil {
			t.Fatal(Error)
		}
		if string(Payload) != Case.Payload {
			t.Fatal("tunnel payload changed or consumed during handshake")
		}
	}
	if Error = <-Done; Error != nil {
		t.Fatal(fmt.Errorf("probe server: %w", Error))
	}
}

// TestHttpConnectHandshake @brief 检查 CONNECT 接受、拒绝和头部超长场景。
// @param t 创建子测试并报告失败的控制器。
func TestHttpConnectHandshake(t *testing.T) {
	t.Setenv("PRISM_M0_USER", "native-user")
	t.Setenv("PRISM_M0_PASSWORD", "native-password")
	Cases := []HttpConnectCase{
		{Name: "success-preserves-tunnel-bytes", Response: "HTTP/1.1 200 Connection Established\r\nX-Test: 1\r\n\r\n", Payload: "first-tunnel-bytes"},
		{Name: "rejects-authentication-failure", Response: "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", WantError: true},
		{Name: "rejects-oversized-header", Response: "HTTP/1.1 200 OK\r\nX-Test: " + strings.Repeat("a", MaxConnectHeaderBytes), WantError: true},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) { RunHttpConnectCase(t, Case) })
	}
}
