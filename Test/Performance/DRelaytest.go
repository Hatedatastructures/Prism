package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// relayTestPair @brief 在本机创建一对已连接的 TCP 端点。
// @param t 测试控制器；监听、连接、接受失败或超时时终止当前测试。
// @return 客户端和服务端连接；调用方负责关闭两端。
func relayTestPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Accepted := make(chan *net.TCPConn, 1)
	AcceptError := make(chan error, 1)
	go func() {
		Conn, Error := Listener.AcceptTCP()
		if Error != nil {
			AcceptError <- Error
			return
		}
		Accepted <- Conn
	}()
	Dialed, Error := net.DialTCP("tcp4", nil, Listener.Addr().(*net.TCPAddr))
	if Error != nil {
		t.Fatal(Error)
	}
	select {
	case Error := <-AcceptError:
		Dialed.Close()
		t.Fatal(Error)
	case Server := <-Accepted:
		return Dialed, Server
	case <-time.After(5 * time.Second):
		Dialed.Close()
		t.Fatal("timed out accepting relay test connection")
	}
	return nil, nil
}

// TestRelayTCPPreservesBothDirectionsAndHalfClose @brief 检查双向中继数据与写半关闭。
// @param t 接收测试失败和断言结果的控制器。
func TestRelayTCPPreservesBothDirectionsAndHalfClose(t *testing.T) {
	Client, RelayClient := relayTestPair(t)
	TargetPeer, RelayTarget := relayTestPair(t)
	defer Client.Close()
	defer TargetPeer.Close()
	Download := bytes.Repeat([]byte{0x5a}, 3*BufferBytes+17)
	Done := make(chan struct {
		Upload   int64
		Download int64
		Error    error
	}, 1)
	go func() {
		Upload, Download, Error := RelayTCP(RelayClient, RelayTarget)
		Done <- struct {
			Upload   int64
			Download int64
			Error    error
		}{Upload: Upload, Download: Download, Error: Error}
	}()
	if Error := WriteFull(Client, []byte{0xa5}); Error != nil {
		t.Fatal(Error)
	}
	Marker := make([]byte, 1)
	if Error := ReadFull(TargetPeer, Marker); Error != nil {
		t.Fatal(Error)
	}
	if !bytes.Equal(Marker, []byte{0xa5}) {
		t.Fatalf("marker = %x, want a5", Marker)
	}
	if Error := WriteFull(TargetPeer, Download); Error != nil {
		t.Fatal(Error)
	}
	if Error := TargetPeer.CloseWrite(); Error != nil {
		t.Fatal(Error)
	}
	Received, Error := io.ReadAll(Client)
	if Error != nil {
		t.Fatal(Error)
	}
	if !bytes.Equal(Received, Download) {
		t.Fatalf("download mismatch: got %d bytes, want %d", len(Received), len(Download))
	}
	if Error := Client.CloseWrite(); Error != nil {
		t.Fatal(Error)
	}
	Result := <-Done
	if Result.Error != nil {
		t.Fatal(Result.Error)
	}
	if Result.Upload != 1 || Result.Download != int64(len(Download)) {
		t.Fatalf("relay bytes upload/download = %d/%d, want 1/%d",
			Result.Upload, Result.Download, len(Download))
	}
}
