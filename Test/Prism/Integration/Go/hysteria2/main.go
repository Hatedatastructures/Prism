// Package main 使用真实 sing-quic hysteria2 客户端（与 mihomo 同栈）验证
// Prism 的 Hysteria2 HTTP/3 认证、TCP 半关闭和 UDP 转发。
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
)

// tcpEcho 拥有 TCP 监听、活动连接和回显任务。
type tcpEcho struct {
	// listener 接收测试连接。
	listener net.Listener
	// done 在接纳循环退出时关闭。
	done chan struct{}
	// closeOnce 保证关闭流程只执行一次。
	closeOnce sync.Once
	// mu 保护关闭状态、连接集合和摘要。
	mu sync.Mutex
	// closed 表示不再登记新连接。
	closed bool
	// conns 保存已登记但尚未退出的连接。
	conns map[net.Conn]struct{}
	// workers 等待连接处理任务退出。
	workers sync.WaitGroup
	// bytes 累计接收的字节数。
	bytes atomic.Uint64
	// digest 按持锁更新顺序累计输入摘要。
	digest hash.Hash
	// finishAfter 指定回显多少字节后关闭目标写方向；零表示不主动关闭。
	finishAfter uint64
}

// startTCPEcho 创建监听并启动接纳循环，按需在回显指定字节后半关闭。
func startTCPEcho(finishAfter uint64) (*tcpEcho, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	echo := &tcpEcho{
		listener:    listener,
		done:        make(chan struct{}),
		conns:       make(map[net.Conn]struct{}),
		digest:      sha256.New(),
		finishAfter: finishAfter,
	}
	go echo.accept()
	return echo, nil
}

// accept 接纳连接并启动处理任务；监听结束后通知 done。
func (echo *tcpEcho) accept() {
	defer close(echo.done)
	for {
		conn, err := echo.listener.Accept()
		if err != nil {
			return
		}
		echo.mu.Lock()
		if echo.closed {
			echo.mu.Unlock()
			_ = conn.Close()
			continue
		}
		echo.conns[conn] = struct{}{}
		echo.workers.Add(1)
		echo.mu.Unlock()
		go echo.handle(conn)
	}
}

// handle 逐块累计摘要并回写收到的数据，退出时关闭连接。
func (echo *tcpEcho) handle(conn net.Conn) {
	defer echo.workers.Done()
	defer func() {
		_ = conn.Close()
		echo.mu.Lock()
		delete(echo.conns, conn)
		echo.mu.Unlock()
	}()
	buffer := make([]byte, 4096)
	var echoed uint64
	writeClosed := false
	for {
		count, readErr := conn.Read(buffer)
		if count > 0 {
			echo.mu.Lock()
			echo.bytes.Add(uint64(count))
			_, _ = echo.digest.Write(buffer[:count])
			echo.mu.Unlock()
			if err := writeFull(conn, buffer[:count]); err != nil {
				return
			}
			echoed += uint64(count)
			if !writeClosed && echo.finishAfter > 0 && echoed >= echo.finishAfter {
				tcp, ok := conn.(*net.TCPConn)
				if !ok || tcp.CloseWrite() != nil {
					return
				}
				writeClosed = true
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return
		}
	}
}

// close 关闭监听和活动连接，等待接纳循环及处理任务退出。
func (echo *tcpEcho) close() {
	echo.closeOnce.Do(func() {
		echo.mu.Lock()
		echo.closed = true
		conns := make([]net.Conn, 0, len(echo.conns))
		for conn := range echo.conns {
			conns = append(conns, conn)
		}
		echo.mu.Unlock()
		_ = echo.listener.Close()
		for _, conn := range conns {
			_ = conn.Close()
		}
		<-echo.done
		echo.workers.Wait()
	})
}

// port 返回监听器实际使用的 TCP 端口。
func (echo *tcpEcho) port() uint16 {
	return uint16(echo.listener.Addr().(*net.TCPAddr).Port)
}

// summary 返回已接收字节数及当前摘要。
func (echo *tcpEcho) summary() (uint64, string) {
	echo.mu.Lock()
	defer echo.mu.Unlock()
	return echo.bytes.Load(), fmt.Sprintf("%x", echo.digest.Sum(nil))
}

// udpEcho 拥有 UDP 监听和数据报回显任务。
type udpEcho struct {
	// conn 接收并回写数据报。
	conn *net.UDPConn
	// done 在回显任务退出时关闭。
	done chan struct{}
	// closeOnce 保证关闭流程只执行一次。
	closeOnce sync.Once
	// mu 保护计数和摘要的一致快照。
	mu sync.Mutex
	// packets 累计接收的数据报数量。
	packets atomic.Uint64
	// bytes 累计接收的数据报字节数。
	bytes atomic.Uint64
	// digest 按接收顺序累计输入摘要。
	digest hash.Hash
}

// startUDPEcho 创建 UDP 监听并启动回显任务。
func startUDPEcho() (*udpEcho, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	echo := &udpEcho{conn: conn, done: make(chan struct{}), digest: sha256.New()}
	go echo.serve()
	return echo, nil
}

// serve 用固定缓冲读取数据报，并将读到的字节发回来源。
func (echo *udpEcho) serve() {
	defer close(echo.done)
	buffer := make([]byte, 64*1024)
	for {
		count, peer, err := echo.conn.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		echo.mu.Lock()
		echo.packets.Add(1)
		echo.bytes.Add(uint64(count))
		_, _ = echo.digest.Write(buffer[:count])
		echo.mu.Unlock()
		written, err := echo.conn.WriteToUDP(buffer[:count], peer)
		if err != nil || written != count {
			return
		}
	}
}

// close 关闭 UDP 连接并等待回显任务退出。
func (echo *udpEcho) close() {
	echo.closeOnce.Do(func() {
		_ = echo.conn.Close()
		<-echo.done
	})
}

// port 返回监听器实际使用的 UDP 端口。
func (echo *udpEcho) port() uint16 {
	return uint16(echo.conn.LocalAddr().(*net.UDPAddr).Port)
}

// summary 返回接收的数据报数、字节数和当前摘要。
func (echo *udpEcho) summary() (uint64, uint64, string) {
	echo.mu.Lock()
	defer echo.mu.Unlock()
	return echo.packets.Load(), echo.bytes.Load(), fmt.Sprintf("%x", echo.digest.Sum(nil))
}

// writeFull 反复写入剩余载荷；无进展时返回短写错误。
func writeFull(writer io.Writer, payload []byte) error {
	for len(payload) > 0 {
		written, err := writer.Write(payload)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}

// readUntilEOF 读取至 EOF 或其他错误；出错时保留已读数据。
// EOF 时第二个返回值为 true，其他错误时为 false。
func readUntilEOF(conn net.Conn) ([]byte, bool, error) {
	data := make([]byte, 0, 256)
	buffer := make([]byte, 4096)
	for {
		count, err := conn.Read(buffer)
		if count > 0 {
			data = append(data, buffer[:count]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return data, true, nil
			}
			return data, false, err
		}
	}
}

// payloadHash 返回输入载荷的 SHA-256 摘要字符串。
func payloadHash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("%x", sum[:])
}

// newClient 使用默认服务端名称创建互操作客户端。
func newClient(server, password string) (*hysteria2.Client, error) {
	return newClientWithServerName(server, password, "hysteria")
}

// newClientWithServerName 使用指定名称创建客户端，跳过证书验证。
// QUIC 拨号失败时关闭本次创建的 UDP 套接字。
func newClientWithServerName(server, password, serverName string) (*hysteria2.Client, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		ServerName:         serverName,
	}
	quicDialer := qtls.QuicDialerFunc(func(ctx context.Context, addr string, pDialer qtls.PacketDialer, tlsCfg *tls.Config, cfg *quic.Config, early bool) (net.PacketConn, *quic.Conn, error) {
		addrPort, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, nil, err
		}
		packetConn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, nil, err
		}
		transport := quic.Transport{Conn: packetConn}
		transport.SetCreatedConn(true)
		transport.SetSingleUse(true)
		var quicConn *quic.Conn
		if early {
			quicConn, err = transport.DialEarly(ctx, net.UDPAddrFromAddrPort(addrPort), tlsCfg, cfg)
		} else {
			quicConn, err = transport.Dial(ctx, net.UDPAddrFromAddrPort(addrPort), tlsCfg, cfg)
		}
		if err != nil {
			_ = packetConn.Close()
			return nil, nil, err
		}
		return packetConn, quicConn, nil
	})
	packetListener := qtls.PacketDialerFunc(func(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
		return net.ListenUDP(network, nil)
	})
	return hysteria2.NewClient(hysteria2.ClientOptions{
		Context:        context.Background(),
		ServerAddress:  M.ParseSocksaddr(server),
		Password:       password,
		TLSConfig:      tlsConfig,
		PacketListener: packetListener,
		QuicDialer:     quicDialer,
		UdpMTU:         1200,
	})
}

// runTCP 验证 TCP 回显、目标端统计及目标写半关闭后的 EOF。
func runTCP(server, password string) error {
	payload := []byte("hello hysteria2 from go")
	echo, err := startTCPEcho(uint64(len(payload)))
	if err != nil {
		return fmt.Errorf("start TCP echo: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := newClient(server, password)
	if err != nil {
		return fmt.Errorf("new Hysteria2 client: %w", err)
	}
	conn, err := client.DialConn(ctx, M.ParseSocksaddr(fmt.Sprintf("127.0.0.1:%d", echo.port())))
	if err != nil {
		return fmt.Errorf("DialConn: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.Close()
		}
	}()
	if err := writeFull(conn, payload[:len(payload)/2]); err != nil {
		return fmt.Errorf("write first TCP payload segment: %w", err)
	}
	if err := writeFull(conn, payload[len(payload)/2:]); err != nil {
		return fmt.Errorf("write second TCP payload segment: %w", err)
	}
	halfClose, hasHalfClose := conn.(N.WriteCloser)
	if hasHalfClose {
		if err := halfClose.CloseWrite(); err != nil {
			return fmt.Errorf("send TCP FIN: %w", err)
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("set TCP read deadline: %w", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read TCP echo: %w", err)
	}
	if string(got) != string(payload) {
		return fmt.Errorf("TCP echo mismatch bytes=%d", len(got))
	}
	probe := []byte{0}
	count, readErr := conn.Read(probe)
	if count != 0 || !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("peer EOF not observed: bytes=%d error=%v", count, readErr)
	}
	peerEOF := true
	targetBytes, targetHash := echo.summary()
	if targetBytes != uint64(len(payload)) || targetHash != payloadHash(payload) {
		return fmt.Errorf("TCP target observed bytes=%d hash=%s", targetBytes, targetHash)
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close TCP connection: %w", err)
	}
	closed = true
	fmt.Printf("PAYLOAD TCP bytes=%d SHA256=%s HALF_CLOSE_INTERFACE=%t FIN_SENT=%t PEER_EOF=%t TARGET_BYTES=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT\n",
		len(got), payloadHash(got), hasHalfClose, hasHalfClose, peerEOF, targetBytes, targetHash)
	fmt.Printf("PASS: Hysteria2 authenticated TCP echo bytes=%d half_close_exercised=%t\n",
		len(got), hasHalfClose)
	return nil
}

// runUDP 验证单个数据报的回显及目标端统计。
func runUDP(server, password string) error {
	echo, err := startUDPEcho()
	if err != nil {
		return fmt.Errorf("start UDP echo: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := newClient(server, password)
	if err != nil {
		return fmt.Errorf("new Hysteria2 client: %w", err)
	}
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		return fmt.Errorf("ListenPacket: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = packetConn.Close()
		}
	}()
	payload := []byte("hello hysteria2 udp from go")
	target, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", echo.port()))
	if err != nil {
		return fmt.Errorf("resolve UDP target: %w", err)
	}
	if _, err := packetConn.WriteTo(payload, target); err != nil {
		return fmt.Errorf("write UDP payload: %w", err)
	}
	if err := packetConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("set UDP read deadline: %w", err)
	}
	buffer := make([]byte, 128)
	count, _, err := packetConn.ReadFrom(buffer)
	if err != nil {
		return fmt.Errorf("read UDP echo: %w", err)
	}
	got := buffer[:count]
	if string(got) != string(payload) {
		return fmt.Errorf("UDP echo mismatch: got %q want %q", got, payload)
	}
	targetPackets, targetBytes, targetHash := echo.summary()
	if targetPackets != 1 || targetBytes != uint64(len(payload)) || targetHash != payloadHash(payload) {
		return fmt.Errorf("UDP target observed packets=%d bytes=%d hash=%s", targetPackets, targetBytes, targetHash)
	}
	if err := packetConn.Close(); err != nil {
		return fmt.Errorf("close UDP packet connection: %w", err)
	}
	closed = true
	fmt.Printf("PAYLOAD UDP bytes=%d SHA256=%s TARGET_PACKETS=%d TARGET_BYTES=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT\n",
		len(got), payloadHash(got), targetPackets, targetBytes, targetHash)
	fmt.Printf("PASS: Hysteria2 authenticated UDP echo bytes=%d\n", len(got))
	return nil
}

// runBadAuthentication 以调用方凭据尝试拨号，要求失败且目标未收到数据。
// 调用方须提供预期无效的凭据。
func runBadAuthentication(server, password string) error {
	echo, err := startTCPEcho(0)
	if err != nil {
		return fmt.Errorf("start bad-auth TCP echo: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := newClient(server, password)
	if err != nil {
		return fmt.Errorf("new bad-auth Hysteria2 client: %w", err)
	}
	conn, dialErr := client.DialConn(ctx, M.ParseSocksaddr(fmt.Sprintf("127.0.0.1:%d", echo.port())))
	if dialErr == nil {
		_ = conn.Close()
		echo.close()
		return fmt.Errorf("bad authentication unexpectedly opened a TCP egress connection")
	}
	echo.close()
	targetBytes, targetHash := echo.summary()
	emptyHash := payloadHash(nil)
	if targetBytes != 0 || targetHash != emptyHash {
		return fmt.Errorf("bad authentication forwarded TCP bytes=%d hash=%s", targetBytes, targetHash)
	}
	fmt.Printf("BAD_AUTH_CLOSE=dial_rejected egress=none target_bytes=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT\n",
		targetBytes, targetHash)
	fmt.Printf("PASS: Hysteria2 bad authentication no egress target_bytes=0\n")
	return nil
}

// main 解析参数并运行选定的 Hysteria2 互操作场景。
func main() {
	server := flag.String("server", "127.0.0.1:8081", "Hysteria2 server address")
	password := flag.String("password", "hysteria2_password", "Hysteria2 password")
	mode := flag.String("mode", "tcp", "tcp, udp, bad-auth, or reload")
	flag.Parse()
	var err error
	switch *mode {
	case "tcp":
		err = runTCP(*server, *password)
	case "udp":
		err = runUDP(*server, *password)
	case "bad-auth":
		err = runBadAuthentication(*server, *password)
	case "reload":
		err = runReload(*server, os.Getenv("PRISM_QUIC_RELOAD_PASSWORD"))
	default:
		err = fmt.Errorf("unknown Hysteria2 mode %q", *mode)
	}
	if err != nil {
		fmt.Printf("FAIL: %v\n", err)
		os.Exit(1)
	}
}
