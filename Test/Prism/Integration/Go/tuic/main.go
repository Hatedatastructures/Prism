// Package main 使用真实 metacubex/quic-go + metacubex/tls 复刻 mihomo
// tuic v5 客户端行为（uni 认证流 + bidi Connect 流），验证 Prism 的 TUIC 服务端。
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

const (
	serverAddr            = "127.0.0.1:8081"
	password              = "tuic_password"
	uuidHex               = "123e4567-e89b-12d3-a456-426614174000"
	serverName            = "tuic"
	bulkDirectionEcho     = "echo"
	bulkDirectionUpload   = "upload"
	bulkDirectionDownload = "download"
)

// clientOptions 保存互操作模式、认证、负载和传输选项。
type clientOptions struct {
	// Server 是 TUIC 服务端的拨号地址。
	Server string
	// Password 是认证使用的凭据。
	Password string
	// Uuid 是认证标识的文本形式。
	Uuid string
	// ServerName 是 TLS 握手中的服务端名称。
	ServerName string
	// Mode 选择要运行的互操作场景。
	Mode string
	// Target 是所选场景使用的目标或监听地址。
	Target string
	// Streams 是多流模式的流数量。
	Streams int
	// LocalPort 指定本地端口，零表示自动分配。
	LocalPort int
	// Retry 是调用方传入的重试标记，当前必须为零。
	Retry int
	// BulkBytes 是每次批量测量的目标字节数。
	BulkBytes int64
	// BulkWarmupBytes 是预热阶段的载荷字节数。
	BulkWarmupBytes int64
	// BulkConnections 是批量目标需要接纳的连接数。
	BulkConnections int
	// BulkSeed 是生成测试载荷使用的种子。
	BulkSeed uint64
	// BulkBlock 是批量读写的块大小，单位为字节。
	BulkBlock int
	// BulkDirection 选择上传、下载或回显。
	BulkDirection string
	// UdpPackets 是测量阶段的数据报数量。
	UdpPackets int
	// UdpWarmup 是预热阶段的数据报数量。
	UdpWarmup int
	// UdpPayload 是每个数据报的载荷字节数。
	UdpPayload int
	// UdpWindow 是每批发送后、等待回显前的数据报数量上限。
	UdpWindow int
	// Transport 是拨号时可复用的可选 QUIC 传输。
	Transport *quic.Transport
}

// parseUUID 忽略连字符，按十六进制字符逐对填入 16 字节数组。
// 非十六进制字符或超过 16 对字符会触发 panic；未填充部分保持零值。
func parseUUID(hex string) [16]byte {
	var out [16]byte
	idx := 0
	hi := true
	var nibble byte
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if c == '-' {
			continue
		}
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			panic("bad uuid")
		}
		if hi {
			nibble = d << 4
			hi = false
		} else {
			out[idx] = nibble | d
			idx++
			hi = true
		}
	}
	return out
}

// tcpEcho 拥有 TCP 监听、活动连接和回显任务。
type tcpEcho struct {
	// listener 接收测试连接。
	listener net.Listener
	// done 在接纳循环退出时关闭。
	done chan struct{}
	// mu 保护关闭状态、连接集合和摘要。
	mu sync.Mutex
	// closed 表示不再登记新连接。
	closed bool
	// conns 保存已登记但尚未退出的连接。
	conns map[net.Conn]struct{}
	// workers 等待连接处理任务退出。
	workers sync.WaitGroup
	// closeOnce 保证关闭流程只执行一次。
	closeOnce sync.Once
	// bytes 累计接收的字节数。
	bytes atomic.Uint64
	// digest 按持锁更新顺序累计输入摘要。
	digest hash.Hash
}

// startTCPEcho 创建监听并启动接纳循环。
func startTCPEcho() (*tcpEcho, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	echo := &tcpEcho{
		listener: listener,
		done:     make(chan struct{}),
		conns:    make(map[net.Conn]struct{}),
		digest:   sha256.New(),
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
			conn.Close()
			continue
		}
		echo.conns[conn] = struct{}{}
		echo.workers.Add(1)
		echo.mu.Unlock()
		go echo.handle(conn)
	}
}

// handle 缓存输入并累计摘要；收到 EOF 后尝试回写非空载荷。
func (echo *tcpEcho) handle(conn net.Conn) {
	defer echo.workers.Done()
	defer func() {
		conn.Close()
		echo.mu.Lock()
		delete(echo.conns, conn)
		echo.mu.Unlock()
	}()
	data := make([]byte, 0, 256)
	buffer := make([]byte, 4096)
	for {
		count, readErr := conn.Read(buffer)
		if count > 0 {
			data = append(data, buffer[:count]...)
			echo.mu.Lock()
			echo.bytes.Add(uint64(count))
			_, _ = echo.digest.Write(buffer[:count])
			echo.mu.Unlock()
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && len(data) > 0 {
				_ = writeFull(conn, data)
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
		echo.listener.Close()
		for _, conn := range conns {
			conn.Close()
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
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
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
	buffer := make([]byte, 2048)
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
		echo.conn.Close()
		<-echo.done
	})
}

// summary 返回接收的数据报数、字节数和当前摘要。
func (echo *udpEcho) summary() (uint64, uint64, string) {
	echo.mu.Lock()
	defer echo.mu.Unlock()
	return echo.packets.Load(), echo.bytes.Load(), fmt.Sprintf("%x", echo.digest.Sum(nil))
}

// port 返回监听器实际使用的 UDP 端口。
func (echo *udpEcho) port() uint16 {
	return uint16(echo.conn.LocalAddr().(*net.UDPAddr).Port)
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

// connectFrame 构造指向本机 IPv4 地址及指定端口的连接帧。
func connectFrame(port uint16) []byte {
	return []byte{0x05, 0x01, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
}

// dialQUIC 跳过证书验证并建立支持数据报的 QUIC 连接。
// 返回的连接由调用方关闭。
func dialQUIC(ctx context.Context, options clientOptions) (*quic.Conn, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		ServerName:         options.ServerName,
	}
	quicConfig := &quic.Config{EnableDatagrams: true}
	var conn *quic.Conn
	var err error
	if options.Transport != nil {
		remote, resolveErr := net.ResolveUDPAddr("udp4", options.Server)
		if resolveErr != nil {
			return nil, fmt.Errorf("resolve QUIC remote %s: %w", options.Server, resolveErr)
		}
		conn, err = options.Transport.Dial(ctx, remote, tlsConfig, quicConfig)
		if err != nil {
			return nil, fmt.Errorf("quic dial local=%s remote=%s: %w",
				options.Transport.Conn.LocalAddr(), remote, err)
		}
	} else {
		conn, err = quic.DialAddr(ctx, options.Server, tlsConfig, quicConfig)
		if err != nil {
			return nil, fmt.Errorf("quic dial remote=%s: %w", options.Server, err)
		}
	}
	local := conn.LocalAddr()
	if local == nil {
		conn.CloseWithError(1, "missing local address")
		return nil, fmt.Errorf("quic dial mode=%s returned no local address", options.Mode)
	}
	fmt.Printf("DIAL_ATTEMPT=1 RETRY=%d mode=%s\n", options.Retry, options.Mode)
	fmt.Printf("QUIC_LOCAL_ADDR mode=%s local=%s\n", options.Mode, local.String())
	return conn, nil
}

// openAuthenticated 建立 QUIC 连接并写入认证帧；写入失败时关闭连接。
// 成功表示本地认证流已写入并关闭，不代表对端已接受。
func openAuthenticated(ctx context.Context, options clientOptions, credential string) (*quic.Conn, error) {
	conn, err := dialQUIC(ctx, options)
	if err != nil {
		return nil, err
	}
	if err := writeAuthentication(conn, options.Uuid, credential); err != nil {
		conn.CloseWithError(1, "authentication stream failure")
		return nil, err
	}
	return conn, nil
}

// writeAuthentication 用 TLS exporter 生成认证材料，并写入单向流。
// 成功表示认证帧已写入并关闭该流的写入端。
func writeAuthentication(conn *quic.Conn, uuidText, credential string) error {
	uuid := parseUUID(uuidText)
	connectionState := conn.ConnectionState()
	token, err := (&connectionState.TLS).ExportKeyingMaterial(
		string(uuid[:]), []byte(credential), 32)
	if err != nil {
		return fmt.Errorf("export keying material: %w", err)
	}
	stream, err := conn.OpenUniStream()
	if err != nil {
		return fmt.Errorf("open auth stream: %w", err)
	}
	frame := append([]byte{0x05, 0x00}, uuid[:]...)
	frame = append(frame, token...)
	if err := writeFull(stream, frame); err != nil {
		return fmt.Errorf("write auth: %w", err)
	}
	return stream.Close()
}

// tcpExchangeResult 保存一次 TCP 载荷交换的状态。
type tcpExchangeResult struct {
	// Bytes 是计划发送的载荷长度，单位为字节。
	Bytes int
	// SHA256 是输入载荷的摘要。
	SHA256 string
	// FinSent 表示流写入端的 Close 已成功返回。
	FinSent bool
	// PeerEOF 表示已观察到对端 EOF。
	PeerEOF bool
}

// exchangeTCP 发送连接帧和载荷，关闭写入端并核对回显与 EOF。
func exchangeTCP(conn *quic.Conn, port uint16, payload []byte) (tcpExchangeResult, error) {
	result := tcpExchangeResult{Bytes: len(payload), SHA256: fmt.Sprintf("%x", sha256.Sum256(payload))}
	stream, err := conn.OpenStream()
	if err != nil {
		return result, fmt.Errorf("open bidi stream: %w", err)
	}
	defer func() { _ = stream.Close() }()
	request := append(connectFrame(port), payload...)
	if err := writeFull(stream, request); err != nil {
		return result, fmt.Errorf("write connect payload: %w", err)
	}
	if err := stream.Close(); err != nil {
		return result, fmt.Errorf("send TCP FIN: %w", err)
	}
	result.FinSent = true
	if err := stream.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return result, fmt.Errorf("set stream read deadline: %w", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		return result, fmt.Errorf("read TCP echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return result, fmt.Errorf("TCP echo mismatch: got %q want %q", got, payload)
	}
	probe := []byte{0}
	count, err := stream.Read(probe)
	if count != 0 || !errors.Is(err, io.EOF) {
		return result, fmt.Errorf("peer EOF not observed: bytes=%d error=%v", count, err)
	}
	result.PeerEOF = true
	return result, nil
}

// fillBulkPattern 根据种子和偏移填充可复现的测试字节。
func fillBulkPattern(destination []byte, seed uint64, offset int64) {
	state := seed ^ uint64(offset) ^ 0x9e3779b97f4a7c15
	for index := 0; index < len(destination); index += 8 {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		value := state * 0x2545f4914f6cdd1d
		for lane := 0; lane < 8 && index+lane < len(destination); lane++ {
			destination[index+lane] = byte(value >> (lane * 8))
		}
	}
}

// bulkTargetPort 从目标地址读取非零端口并检查范围。
func bulkTargetPort(target string) (uint16, error) {
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		return 0, fmt.Errorf("parse target %q: %w", target, err)
	}
	var port uint64
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil || port == 0 || port > 65535 {
		return 0, fmt.Errorf("parse target port %q", portText)
	}
	return uint16(port), nil
}

// bulkWriteResult 保存批量写入任务的结果。
type bulkWriteResult struct {
	// Bytes 是完整写入的块的总字节数。
	Bytes int64
	// SHA256 是所有块写入完成时的载荷摘要。
	SHA256 string
	// Latencies 是每个成功写入块的耗时。
	Latencies []time.Duration
	// Err 是写入或关闭写入端时遇到的错误。
	Err error
}

// bulkStreamResult 保存批量流交换的字节、摘要和时延统计。
type bulkStreamResult struct {
	// Bytes 是请求交换的目标字节数，失败时也保留该值。
	Bytes int64
	// SHA256 是成功交换后的载荷摘要。
	SHA256 string
	// Elapsed 是成功交换后的总耗时。
	Elapsed time.Duration
	// P50Latency 是 I/O 耗时的第 50 百分位。
	P50Latency time.Duration
	// P95Latency 是 I/O 耗时的第 95 百分位。
	P95Latency time.Duration
	// P99Latency 是 I/O 耗时的第 99 百分位。
	P99Latency time.Duration
	// MaxLatency 是采样到的最大 I/O 耗时。
	MaxLatency time.Duration
	// ReadSamples 是参与统计的 I/O 耗时样本数。
	ReadSamples int
}

// bulkUDPSample 保存批量 UDP 测量的结果。
type bulkUDPSample struct {
	// Bytes 是发送载荷的总字节数。
	Bytes int64
	// SHA256 是按发送顺序计算的载荷摘要。
	SHA256 string
	// Elapsed 是本批收发的总耗时。
	Elapsed time.Duration
	// P50Latency 是采样时延的第 50 百分位。
	P50Latency time.Duration
	// P95Latency 是采样时延的第 95 百分位。
	P95Latency time.Duration
	// P99Latency 是采样时延的第 99 百分位。
	P99Latency time.Duration
	// LatencySamples 是参与统计的接收样本数。
	LatencySamples int
}

// durationPercentile 按向上取整的排名，从已排序样本中取得时长。
// 空样本返回零；非空时要求正分母及不超过分母的非负分子。
func durationPercentile(values []time.Duration, numerator, denominator int) time.Duration {
	if len(values) == 0 {
		return 0
	}
	rank := (len(values)*numerator + denominator - 1) / denominator
	if rank < 1 {
		rank = 1
	}
	return values[rank-1]
}

// normalizeBulkDirection 将空值设为回显，并检查其他方向是否受支持。
func normalizeBulkDirection(value string) (string, error) {
	if value == "" {
		return bulkDirectionEcho, nil
	}
	switch value {
	case bulkDirectionEcho, bulkDirectionUpload, bulkDirectionDownload:
		return value, nil
	default:
		return "", fmt.Errorf("unknown bulk direction %q", value)
	}
}

// startBulkWriter 启动写入任务，通过缓冲通道交付一次结果。
// BulkBlock 须为正；调用方须等待结果，写入失败时任务不会关闭流。
func startBulkWriter(stream *quic.Stream, expected int64,
	options clientOptions, label string) <-chan bulkWriteResult {
	written := make(chan bulkWriteResult, 1)
	go func() {
		digest := sha256.New()
		buffer := make([]byte, options.BulkBlock)
		latencies := make([]time.Duration, 0, int(expected/int64(options.BulkBlock))+1)
		var total int64
		for total < expected {
			length := int64(len(buffer))
			if remaining := expected - total; remaining < length {
				length = remaining
			}
			block := buffer[:int(length)]
			fillBulkPattern(block, options.BulkSeed, total)
			started := time.Now()
			if err := writeFull(stream, block); err != nil {
				written <- bulkWriteResult{
					Bytes:     total,
					Latencies: latencies,
					Err:       fmt.Errorf("%s write bulk payload: %w", label, err),
				}
				return
			}
			latencies = append(latencies, time.Since(started))
			_, _ = digest.Write(block)
			total += length
		}
		if err := stream.Close(); err != nil {
			written <- bulkWriteResult{
				Bytes: total, SHA256: fmt.Sprintf("%x", digest.Sum(nil)), Latencies: latencies,
				Err: fmt.Errorf("%s send bulk FIN: %w", label, err),
			}
			return
		}
		written <- bulkWriteResult{
			Bytes: total, SHA256: fmt.Sprintf("%x", digest.Sum(nil)), Latencies: latencies,
		}
	}()
	return written
}

// readBulkBlocks 按块读取指定字节，必要时核对可复现载荷。
// BulkBlock 须为正；读取截止时间为五分钟。
// 成功返回摘要和读取耗时，失败返回已采样耗时与错误。
func readBulkBlocks(stream *quic.Stream, expected int64, options clientOptions,
	label string, verifyPattern bool) (string, []time.Duration, error) {
	if err := stream.SetReadDeadline(time.Now().Add(5 * time.Minute)); err != nil {
		return "", nil, fmt.Errorf("%s set bulk stream read deadline: %w", label, err)
	}
	digest := sha256.New()
	buffer := make([]byte, options.BulkBlock)
	expectedBuffer := make([]byte, options.BulkBlock)
	latencies := make([]time.Duration, 0, int(expected/int64(options.BulkBlock))+1)
	var received int64
	for received < expected {
		length := int64(len(buffer))
		if remaining := expected - received; remaining < length {
			length = remaining
		}
		block := buffer[:int(length)]
		readStarted := time.Now()
		if _, err := io.ReadFull(stream, block); err != nil {
			return "", latencies, fmt.Errorf("%s read bulk payload at %d/%d bytes: %w",
				label, received, expected, err)
		}
		latencies = append(latencies, time.Since(readStarted))
		if verifyPattern {
			expectedBlock := expectedBuffer[:int(length)]
			fillBulkPattern(expectedBlock, options.BulkSeed, received)
			if !bytes.Equal(block, expectedBlock) {
				return "", latencies, fmt.Errorf("%s bulk pattern mismatch at %d bytes", label, received)
			}
		}
		_, _ = digest.Write(block)
		received += length
	}
	return fmt.Sprintf("%x", digest.Sum(nil)), latencies, nil
}

// waitBulkEOF 确认流已结束且没有额外数据。
func waitBulkEOF(stream *quic.Stream, label string) error {
	probe := []byte{0}
	count, readErr := stream.Read(probe)
	if count != 0 || !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("%s peer EOF not observed: bytes=%d error=%v", label, count, readErr)
	}
	return nil
}

// finishBulkResult 原地排序时延样本并写入分位数和最大值。
// 无样本时保留结果原值。
func finishBulkResult(result *bulkStreamResult, latencies []time.Duration) {
	sort.Slice(latencies, func(left, right int) bool { return latencies[left] < latencies[right] })
	if len(latencies) == 0 {
		return
	}
	result.P50Latency = durationPercentile(latencies, 50, 100)
	result.P95Latency = durationPercentile(latencies, 95, 100)
	result.P99Latency = durationPercentile(latencies, 99, 100)
	result.MaxLatency = latencies[len(latencies)-1]
	result.ReadSamples = len(latencies)
}

// exchangeBulkStream 按方向执行批量流交换并核对必要的摘要。
// 读取或 EOF 失败时，可能在写入任务结束前返回。
func exchangeBulkStream(conn *quic.Conn, port uint16, expected int64,
	options clientOptions, label string) (bulkStreamResult, error) {
	result := bulkStreamResult{Bytes: expected}
	direction, err := normalizeBulkDirection(options.BulkDirection)
	if err != nil {
		return result, err
	}
	stream, err := conn.OpenStream()
	if err != nil {
		return result, fmt.Errorf("%s open bulk bidi stream: %w", label, err)
	}
	defer stream.Close()
	if err := writeFull(stream, connectFrame(port)); err != nil {
		return result, fmt.Errorf("%s write bulk CONNECT frame: %w", label, err)
	}
	started := time.Now()
	switch direction {
	case bulkDirectionUpload:
		written := startBulkWriter(stream, expected, options, label)
		if err := waitBulkEOF(stream, label); err != nil {
			return result, err
		}
		writeResult := <-written
		if writeResult.Err != nil {
			return result, writeResult.Err
		}
		if writeResult.Bytes != expected {
			return result, fmt.Errorf("%s upload byte mismatch written=%d expected=%d",
				label, writeResult.Bytes, expected)
		}
		result.SHA256 = writeResult.SHA256
		finishBulkResult(&result, writeResult.Latencies)
	case bulkDirectionDownload:
		if err := stream.Close(); err != nil {
			return result, fmt.Errorf("%s send download request FIN: %w", label, err)
		}
		hash, latencies, readErr := readBulkBlocks(stream, expected, options, label, true)
		if readErr != nil {
			return result, readErr
		}
		if err := waitBulkEOF(stream, label); err != nil {
			return result, err
		}
		result.SHA256 = hash
		finishBulkResult(&result, latencies)
	case bulkDirectionEcho:
		written := startBulkWriter(stream, expected, options, label)
		hash, latencies, readErr := readBulkBlocks(stream, expected, options, label, false)
		if readErr != nil {
			return result, readErr
		}
		if err := waitBulkEOF(stream, label); err != nil {
			return result, err
		}
		writeResult := <-written
		if writeResult.Err != nil {
			return result, writeResult.Err
		}
		if writeResult.Bytes != expected {
			return result, fmt.Errorf("%s bulk byte mismatch upload=%d expected=%d",
				label, writeResult.Bytes, expected)
		}
		if writeResult.SHA256 != hash {
			return result, fmt.Errorf("%s bulk echo hash mismatch upload=%s download=%s",
				label, writeResult.SHA256, hash)
		}
		result.SHA256 = hash
		finishBulkResult(&result, latencies)
	}
	result.Elapsed = time.Since(started)
	return result, nil
}

// runBulkTCP 执行可选预热和一次批量流测量，并请求关闭连接。
func runBulkTCP(options clientOptions) error {
	if options.Target == "" {
		return errors.New("bulk-tcp requires -target host:port")
	}
	if options.BulkBytes <= 0 {
		return errors.New("bulk-tcp requires -bulk-bytes greater than zero")
	}
	if options.BulkBlock < 1024 || options.BulkBlock > 1024*1024 {
		return errors.New("bulk-tcp requires -bulk-block between 1024 and 1048576")
	}
	if options.BulkWarmupBytes < 0 {
		return errors.New("bulk-tcp requires non-negative -bulk-warmup-bytes")
	}
	direction, err := normalizeBulkDirection(options.BulkDirection)
	if err != nil {
		return err
	}
	options.BulkDirection = direction
	port, err := bulkTargetPort(options.Target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "bulk TCP test aborted")
		}
	}()
	if options.BulkWarmupBytes > 0 {
		warmup, err := exchangeBulkStream(conn, port, options.BulkWarmupBytes, options, "warmup")
		if err != nil {
			return err
		}
		fmt.Printf("BULK_WARMUP bytes=%d SHA256=%s FIN_SENT=true PEER_EOF=true DIRECTION=%s\n",
			warmup.Bytes, warmup.SHA256, direction)
		fmt.Printf(
			"BULK_WARMUP_TIMING elapsed_seconds=%.6f throughput_mib_s=%.6f EXACT_MATCH=true DIRECTION=%s\n",
			warmup.Elapsed.Seconds(), float64(warmup.Bytes)/(1024*1024)/warmup.Elapsed.Seconds(), direction)
		fmt.Printf("BULK_WARMUP_LATENCY count=%d p50_ms=%.6f p95_ms=%.6f p99_ms=%.6f max_ms=%.6f\n",
			warmup.ReadSamples, warmup.P50Latency.Seconds()*1000,
			warmup.P95Latency.Seconds()*1000, warmup.P99Latency.Seconds()*1000,
			warmup.MaxLatency.Seconds()*1000)
	}
	measured, err := exchangeBulkStream(conn, port, options.BulkBytes, options, "measured")
	if err != nil {
		return err
	}
	if err := conn.CloseWithError(0, "bulk TCP test complete"); err != nil {
		return fmt.Errorf("close bulk QUIC connection: %w", err)
	}
	closed = true
	throughput := float64(measured.Bytes) / (1024 * 1024) / measured.Elapsed.Seconds()
	fmt.Printf(
		"BULK_CLIENT bytes=%d SHA256=%s FIN_SENT=true PEER_EOF=true FIN_OWNER=GO_CLIENT_STREAM DIRECTION=%s\n",
		measured.Bytes, measured.SHA256, direction)
	fmt.Printf("BULK_CLIENT_TIMING elapsed_seconds=%.6f throughput_mib_s=%.6f EXACT_MATCH=true DIRECTION=%s\n",
		measured.Elapsed.Seconds(), throughput, direction)
	fmt.Printf("BULK_CLIENT_LATENCY count=%d p50_ms=%.6f p95_ms=%.6f p99_ms=%.6f max_ms=%.6f DIRECTION=%s\n",
		measured.ReadSamples, measured.P50Latency.Seconds()*1000,
		measured.P95Latency.Seconds()*1000, measured.P99Latency.Seconds()*1000,
		measured.MaxLatency.Seconds()*1000, direction)
	fmt.Printf("PASS: TUIC bulk TCP bytes=%d SHA256=%s DIRECTION=%s CLOSE_OWNER=GO_CLIENT_QUIC\n",
		measured.Bytes, measured.SHA256, direction)
	return nil
}

// runBulkTarget 监听目标并依次处理指定数量的批量连接。
// 设置预热字节数时，第一条连接使用预热长度。
func runBulkTarget(options clientOptions) error {
	if options.Target == "" {
		return errors.New("bulk-target requires -target host:port")
	}
	if options.BulkBytes <= 0 {
		return errors.New("bulk-target requires -bulk-bytes greater than zero")
	}
	if options.BulkBlock < 1024 || options.BulkBlock > 1024*1024 {
		return errors.New("bulk-target requires -bulk-block between 1024 and 1048576")
	}
	if options.BulkConnections < 1 || options.BulkConnections > 8 {
		return errors.New("bulk-target requires -bulk-connections between 1 and 8")
	}
	direction, err := normalizeBulkDirection(options.BulkDirection)
	if err != nil {
		return err
	}
	options.BulkDirection = direction
	listener, err := net.Listen("tcp4", options.Target)
	if err != nil {
		return fmt.Errorf("listen bulk TCP target %s: %w", options.Target, err)
	}
	defer listener.Close()
	fmt.Printf("TARGET_READY addr=%s connections=%d warmup_bytes=%d sample_bytes=%d direction=%s\n",
		listener.Addr(), options.BulkConnections, options.BulkWarmupBytes, options.BulkBytes, direction)
	for index := 0; index < options.BulkConnections; index++ {
		expected := options.BulkBytes
		if index == 0 && options.BulkWarmupBytes > 0 {
			expected = options.BulkWarmupBytes
		}
		if err := acceptBulkTargetConnection(listener, index, expected, options); err != nil {
			return err
		}
	}
	return nil
}

// acceptBulkTargetConnection 接受一条连接，按方向收发指定字节并记录摘要。
// 方向和块大小须由调用方事先校验。
func acceptBulkTargetConnection(listener net.Listener, index int, expected int64,
	options clientOptions) error {
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept bulk TCP target: %w", err)
	}
	defer conn.Close()
	started := time.Now()
	digest := sha256.New()
	buffer := make([]byte, options.BulkBlock)
	var total int64
	for total < expected {
		length := int64(len(buffer))
		if remaining := expected - total; remaining < length {
			length = remaining
		}
		block := buffer[:int(length)]
		switch options.BulkDirection {
		case bulkDirectionUpload:
			if _, err := io.ReadFull(conn, block); err != nil {
				return fmt.Errorf("read bulk upload target connection %d at %d/%d bytes: %w",
					index, total, expected, err)
			}
			_, _ = digest.Write(block)
		case bulkDirectionDownload:
			fillBulkPattern(block, options.BulkSeed, total)
			_, _ = digest.Write(block)
			if err := writeFull(conn, block); err != nil {
				return fmt.Errorf("write bulk download target connection %d at %d bytes: %w",
					index, total, err)
			}
		case bulkDirectionEcho:
			if _, err := io.ReadFull(conn, block); err != nil {
				return fmt.Errorf("read bulk echo target connection %d at %d/%d bytes: %w",
					index, total, expected, err)
			}
			_, _ = digest.Write(block)
			if err := writeFull(conn, block); err != nil {
				return fmt.Errorf("write bulk echo target connection %d at %d bytes: %w",
					index, total, err)
			}
		}
		total += length
	}
	elapsed := time.Since(started)
	hash := fmt.Sprintf("%x", digest.Sum(nil))
	fmt.Printf("BULK_TARGET connection=%d bytes=%d SHA256=%s DIRECTION=%s\n",
		index, total, hash, options.BulkDirection)
	fmt.Printf(
		"BULK_TARGET_TIMING connection=%d elapsed_seconds=%.6f throughput_mib_s=%.6f DIRECTION=%s\n",
		index, elapsed.Seconds(), float64(total)/(1024*1024)/elapsed.Seconds(), options.BulkDirection)
	fmt.Printf("PASS: TUIC bulk target connection=%d bytes=%d SHA256=%s DIRECTION=%s\n",
		index, total, hash, options.BulkDirection)
	return nil
}

// runTCP 并发执行指定数量的流交换，等待结果并核对目标字节数。
func runTCP(options clientOptions, streamCount int) error {
	echo, err := startTCPEcho()
	if err != nil {
		return fmt.Errorf("start TCP echo: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "test complete")
		}
	}()

	type result struct {
		Index    int
		Exchange tcpExchangeResult
		Err      error
	}
	results := make(chan result, streamCount)
	var expectedBytes atomic.Uint64
	var firstErr error
	for index := 0; index < streamCount; index++ {
		go func(streamIndex int) {
			payload := []byte(fmt.Sprintf("prism-tuic-app-tcp-%d", streamIndex))
			if streamCount == 1 {
				payload = []byte("hello tuic v5 from go")
			}
			expectedBytes.Add(uint64(len(payload)))
			exchange, exchangeErr := exchangeTCP(conn, echo.port(), payload)
			results <- result{
				Index:    streamIndex,
				Exchange: exchange,
				Err:      exchangeErr,
			}
		}(index)
	}
	for index := 0; index < streamCount; index++ {
		streamResult := <-results
		if streamResult.Err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("bidi stream %d: %w", streamResult.Index, streamResult.Err)
			}
			continue
		}
		fmt.Printf("PAYLOAD tcp_stream=%d bytes=%d SHA256=%s FIN_SENT=%t PEER_EOF=%t FIN_OWNER=GO_CLIENT_STREAM\n",
			streamResult.Index, streamResult.Exchange.Bytes, streamResult.Exchange.SHA256,
			streamResult.Exchange.FinSent, streamResult.Exchange.PeerEOF)
	}
	echo.close()
	if firstErr != nil {
		return firstErr
	}
	targetBytes, targetHash := echo.summary()
	if got, want := targetBytes, expectedBytes.Load(); got != want {
		return fmt.Errorf("TCP target received %d bytes, want %d", got, want)
	}
	if err := conn.CloseWithError(0, "test complete"); err != nil {
		return fmt.Errorf("close authenticated TCP QUIC connection: %w", err)
	}
	closed = true
	fmt.Printf("TCP_TARGET_SUMMARY bytes=%d SHA256=%s CLOSE_OWNER=GO_CLIENT_QUIC\n", targetBytes, targetHash)
	if streamCount == 1 {
		fmt.Printf("PASS: tuic v5 echo ok (%d bytes) FIN/EOF observed\n", targetBytes)
	} else {
		fmt.Printf("PASS: tcp bidi streams=%d target_bytes=%d FIN/EOF observed\n", streamCount, targetBytes)
	}
	return nil
}

// runBadAuthentication 使用错误认证，确认没有回显和目标转发。
// 超时或特定远端流关闭被视为预期结果。
func runBadAuthentication(options clientOptions) error {
	echo, err := startTCPEcho()
	if err != nil {
		return fmt.Errorf("start TCP echo: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := dialQUIC(ctx, options)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "bad credential probe complete")
		}
	}()

	stream, err := conn.OpenStream()
	if err != nil {
		return fmt.Errorf("open bidi stream before bad authentication: %w", err)
	}
	defer stream.Close()
	payload := []byte("must-not-reach-tcp-target")
	request := append(connectFrame(echo.port()), payload...)
	if err := writeFull(stream, request); err != nil {
		return fmt.Errorf("write bidi request before bad authentication: %w", err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return fmt.Errorf("set bad-auth stream read deadline: %w", err)
	}
	if err := writeAuthentication(conn, options.Uuid, options.Password+"-invalid"); err != nil {
		return fmt.Errorf("write bad authentication uni frame: %w", err)
	}
	fmt.Printf("BAD_AUTH_QUIC_ESTABLISHED=true AUTH_UNI_FRAME_WRITE_COMPLETE=true\n")

	got := make([]byte, len(payload))
	readBytes, readErr := io.ReadFull(stream, got)
	if readErr == nil {
		return fmt.Errorf("invalid credential was accepted; received %q", got)
	}
	rejection := ""
	var timeoutError net.Error
	var streamError *quic.StreamError
	switch {
	case errors.As(readErr, &timeoutError) && timeoutError.Timeout():
		rejection = "silent_timeout"
	case errors.As(readErr, &streamError) && streamError.Remote && streamError.ErrorCode == 0:
		rejection = "remote_cancel_0"
	default:
		return fmt.Errorf("invalid credential did not fail closed (read=%d): %w", readBytes, readErr)
	}
	if readBytes != 0 {
		return fmt.Errorf("invalid credential returned %d payload bytes", readBytes)
	}
	fmt.Printf("BAD_AUTH_CLOSE=%s payload_read=%d egress=none\n", rejection, readBytes)

	if err := conn.CloseWithError(0, "bad credential rejected"); err != nil {
		return fmt.Errorf("close bad-auth QUIC connection: %w", err)
	}
	closed = true
	echo.close()
	forwarded, targetHash := echo.summary()
	if forwarded != 0 {
		return fmt.Errorf("invalid credential forwarded %d TCP payload bytes hash=%s", forwarded, targetHash)
	}
	fmt.Printf("PASS: bad credential rejected / no egress; rejection=%s target_payload_bytes=0 TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT_QUIC\n",
		rejection, targetHash)
	return nil
}

// makeDatagramFrame 为 IPv4 目标编码 TUIC 数据报帧。
// target 须非空，载荷最多 65535 字节；端口按低 16 位写入。
func makeDatagramFrame(target *net.UDPAddr, payload []byte) ([]byte, error) {
	ip := target.IP.To4()
	if ip == nil || len(payload) > 65535 {
		return nil, fmt.Errorf("TUIC test datagram requires an IPv4 target and payload <= 65535 bytes")
	}
	frame := []byte{0x05, 0x02, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00}
	frame = append(frame, 0x01)
	frame = append(frame, ip...)
	frame = append(frame, byte(target.Port>>8), byte(target.Port))
	binary.BigEndian.PutUint16(frame[8:10], uint16(len(payload)))
	return append(frame, payload...), nil
}

// readDatagramPayload 读取帧载荷并与预期比较，返回值借用 frame。
func readDatagramPayload(frame, expected []byte) ([]byte, error) {
	got, err := datagramPayload(frame)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, expected) {
		return nil, fmt.Errorf("UDP echo mismatch: got %q want %q", got, expected)
	}
	return got, nil
}

// datagramPayload 检查版本、类型和载荷是否完整，返回借用原帧的切片。
// 它不检查地址、分片或尾随字节。
func datagramPayload(frame []byte) ([]byte, error) {
	if len(frame) < 17 || frame[0] != 0x05 || frame[1] != 0x02 {
		return nil, fmt.Errorf("malformed TUIC UDP echo frame (%d bytes)", len(frame))
	}
	size := int(binary.BigEndian.Uint16(frame[8:10]))
	if len(frame) < 17+size {
		return nil, fmt.Errorf("truncated TUIC UDP echo frame (%d bytes)", len(frame))
	}
	return frame[17 : 17+size], nil
}

// runUDPOnly 发送单个数据报，核对回显及目标端统计。
func runUDPOnly(options clientOptions) error {
	echo, err := startUDPEcho()
	if err != nil {
		return fmt.Errorf("start UDP echo: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "UDP-only test complete")
		}
	}()

	payload := []byte("prism-tuic-app-udp-only")
	frame, err := makeDatagramFrame(echo.conn.LocalAddr().(*net.UDPAddr), payload)
	if err != nil {
		return err
	}
	if err := conn.SendDatagram(frame); err != nil {
		return fmt.Errorf("send UDP-only datagram: %w", err)
	}
	response, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return fmt.Errorf("receive UDP-only echo: %w", err)
	}
	got, err := readDatagramPayload(response, payload)
	if err != nil {
		return err
	}
	targetPackets, targetBytes, targetHash := echo.summary()
	if targetPackets != 1 || targetBytes != uint64(len(payload)) || targetHash != fmt.Sprintf("%x", sha256.Sum256(payload)) {
		return fmt.Errorf("UDP echo observed packets=%d bytes=%d hash=%s", targetPackets, targetBytes, targetHash)
	}
	if err := conn.CloseWithError(0, "UDP-only test complete"); err != nil {
		return fmt.Errorf("close UDP-only QUIC connection: %w", err)
	}
	closed = true
	fmt.Printf("PAYLOAD udp_only packets=1 bytes=%d SHA256=%x TARGET_PACKETS=%d TARGET_BYTES=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT_QUIC\n",
		len(got), sha256.Sum256(got), targetPackets, targetBytes, targetHash)
	fmt.Printf("PASS: uni-auth UDP-only echo target_packets=%d target_bytes=%d\n",
		targetPackets, targetBytes)
	return nil
}

// makeBulkUDPPayload 构造带序号的可复现载荷；size 须至少为八字节。
func makeBulkUDPPayload(sequence int, size int, seed uint64) []byte {
	payload := make([]byte, size)
	binary.BigEndian.PutUint64(payload[:8], uint64(sequence))
	fillBulkPattern(payload[8:], seed, int64(sequence)*int64(size))
	return payload
}

// runBulkUDPBatch 按窗口发送并核对数据报，按接收次序计算时延样本。
// UdpWindow 须为正、UdpPayload 至少八字节，count 不得为负。
// 数据报重排时，时延样本可能不对应实际发送包。
func runBulkUDPBatch(ctx context.Context, conn *quic.Conn, target *net.UDPAddr, options clientOptions,
	start int, count int) (bulkUDPSample, error) {
	if count == 0 {
		return bulkUDPSample{SHA256: fmt.Sprintf("%x", sha256.Sum256(nil))}, nil
	}
	digest := sha256.New()
	seen := make([]bool, count)
	sentAt := make([]time.Time, count)
	latencies := make([]time.Duration, 0, count)
	started := time.Now()
	for base := 0; base < count; base += options.UdpWindow {
		end := base + options.UdpWindow
		if end > count {
			end = count
		}
		for index := base; index < end; index++ {
			sequence := start + index
			payload := makeBulkUDPPayload(sequence, options.UdpPayload, options.BulkSeed)
			_, _ = digest.Write(payload)
			frame, err := makeDatagramFrame(target, payload)
			if err != nil {
				return bulkUDPSample{}, err
			}
			if err := conn.SendDatagram(frame); err != nil {
				return bulkUDPSample{}, fmt.Errorf("send bulk UDP datagram %d: %w", sequence, err)
			}
			sentAt[index] = time.Now()
		}
		for index := base; index < end; index++ {
			frame, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				return bulkUDPSample{}, fmt.Errorf(
					"receive bulk UDP datagram %d: %w", start+index, err)
			}
			completedAt := time.Now()
			payload, err := datagramPayload(frame)
			if err != nil {
				return bulkUDPSample{}, err
			}
			if len(payload) < 8 {
				return bulkUDPSample{}, fmt.Errorf("bulk UDP response is %d bytes", len(payload))
			}
			sequence := int(binary.BigEndian.Uint64(payload[:8]))
			localIndex := sequence - start
			if localIndex < 0 || localIndex >= count || seen[localIndex] {
				return bulkUDPSample{}, fmt.Errorf("unexpected bulk UDP sequence %d", sequence)
			}
			expected := makeBulkUDPPayload(sequence, options.UdpPayload, options.BulkSeed)
			if !bytes.Equal(payload, expected) {
				return bulkUDPSample{}, fmt.Errorf("bulk UDP payload mismatch at sequence %d", sequence)
			}
			seen[localIndex] = true
			latencies = append(latencies, completedAt.Sub(sentAt[index]))
		}
	}
	elapsed := time.Since(started)
	sort.Slice(latencies, func(left, right int) bool { return latencies[left] < latencies[right] })
	return bulkUDPSample{
		Bytes:          int64(count) * int64(options.UdpPayload),
		SHA256:         fmt.Sprintf("%x", digest.Sum(nil)),
		Elapsed:        elapsed,
		P50Latency:     durationPercentile(latencies, 50, 100),
		P95Latency:     durationPercentile(latencies, 95, 100),
		P99Latency:     durationPercentile(latencies, 99, 100),
		LatencySamples: len(latencies),
	}, nil
}

// runBulkUDP 启动本地回显端，执行预热和测量并核对目标统计。
func runBulkUDP(options clientOptions) error {
	if options.Target == "" {
		return errors.New("bulk-udp requires -target host:port")
	}
	if options.UdpPackets <= 0 {
		return errors.New("bulk-udp requires -udp-packets greater than zero")
	}
	if options.UdpWarmup < 0 {
		return errors.New("bulk-udp requires non-negative -udp-warmup-packets")
	}
	if options.UdpPayload < 8 || options.UdpPayload > 1183 {
		return errors.New("bulk-udp requires -udp-payload between 8 and 1183")
	}
	if options.UdpWindow < 1 || options.UdpWindow > 128 {
		return errors.New("bulk-udp requires -udp-window between 1 and 128")
	}
	target, err := net.ResolveUDPAddr("udp4", options.Target)
	if err != nil {
		return fmt.Errorf("resolve bulk UDP target: %w", err)
	}
	echo, err := startUDPEcho()
	if err != nil {
		return fmt.Errorf("start bulk UDP echo: %w", err)
	}
	defer echo.close()
	target.Port = int(echo.port())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "bulk UDP test aborted")
		}
	}()
	if options.UdpWarmup > 0 {
		sample, err := runBulkUDPBatch(
			ctx, conn, target, options, 0, options.UdpWarmup)
		if err != nil {
			return fmt.Errorf("bulk UDP warmup: %w", err)
		}
		fmt.Printf("BULK_UDP_WARMUP packets=%d bytes=%d elapsed_seconds=%.6f pps=%.3f SHA256=%s "+
			"LATENCY_P50_NS=%d LATENCY_P95_NS=%d LATENCY_P99_NS=%d LATENCY_SAMPLES=%d\n",
			options.UdpWarmup, sample.Bytes, sample.Elapsed.Seconds(),
			float64(options.UdpWarmup)/sample.Elapsed.Seconds(), sample.SHA256,
			sample.P50Latency.Nanoseconds(), sample.P95Latency.Nanoseconds(),
			sample.P99Latency.Nanoseconds(), sample.LatencySamples)
	}
	sample, err := runBulkUDPBatch(
		ctx, conn, target, options, options.UdpWarmup, options.UdpPackets)
	if err != nil {
		return err
	}
	if err := conn.CloseWithError(0, "bulk UDP test complete"); err != nil {
		return fmt.Errorf("close bulk UDP QUIC connection: %w", err)
	}
	closed = true
	echo.close()
	targetPackets, targetBytes, targetHash := echo.summary()
	expectedPackets := uint64(options.UdpPackets + options.UdpWarmup)
	expectedBytes := expectedPackets * uint64(options.UdpPayload)
	if targetPackets != expectedPackets || targetBytes != expectedBytes {
		return fmt.Errorf("bulk UDP target packets=%d bytes=%d want packets=%d bytes=%d",
			targetPackets, targetBytes, expectedPackets, expectedBytes)
	}
	fmt.Printf(
		"BULK_UDP_CLIENT packets=%d bytes=%d elapsed_seconds=%.6f pps=%.3f SHA256=%s "+
			"LATENCY_P50_NS=%d LATENCY_P95_NS=%d LATENCY_P99_NS=%d LATENCY_SAMPLES=%d "+
			"TARGET_PACKETS=%d TARGET_BYTES=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT_QUIC\n",
		options.UdpPackets, sample.Bytes, sample.Elapsed.Seconds(),
		float64(options.UdpPackets)/sample.Elapsed.Seconds(), sample.SHA256,
		sample.P50Latency.Nanoseconds(), sample.P95Latency.Nanoseconds(),
		sample.P99Latency.Nanoseconds(), sample.LatencySamples,
		targetPackets, targetBytes, targetHash)
	fmt.Printf("PASS: TUIC bulk UDP packets=%d bytes=%d\n", options.UdpPackets, sample.Bytes)
	return nil
}

// runLegacyUDP preserves the old runner's fixed DNS echo target; Prism interop uses udp-only.
// runLegacyUDP 向固定测试目标发送数据报并核对回显。
func runLegacyUDP(options clientOptions) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "legacy UDP test complete")

	payload := []byte("hello tuic v5 udp from go")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
	frame, err := makeDatagramFrame(target, payload)
	if err != nil {
		return err
	}
	if err := conn.SendDatagram(frame); err != nil {
		return fmt.Errorf("send legacy UDP packet: %w", err)
	}
	response, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return fmt.Errorf("receive legacy UDP echo: %w", err)
	}
	got, err := readDatagramPayload(response, payload)
	if err != nil {
		return err
	}
	fmt.Printf("PASS: tuic v5 UDP echo ok (%d bytes)\n", len(got))
	return nil
}

// runPendingUDP 发送数据报，等待标准输入的释放命令后关闭连接。
func runPendingUDP(options clientOptions) error {
	target, err := net.ResolveUDPAddr("udp4", options.Target)
	if err != nil {
		return fmt.Errorf("resolve pending UDP sink: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = conn.CloseWithError(0, "pending UDP test complete")
		}
	}()
	payload := []byte("prism-tuic-pending-egress")
	frame, err := makeDatagramFrame(target, payload)
	if err != nil {
		return err
	}
	if err := conn.SendDatagram(frame); err != nil {
		return fmt.Errorf("send pending UDP datagram: %w", err)
	}
	fmt.Printf("PENDING_UDP_SENT target=%s bytes=%d SHA256=%x\n", target.String(), len(payload), sha256.Sum256(payload))

	command, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return fmt.Errorf("wait for runner close gate: %w", err)
	}
	if command != "close\n" && command != "close\r\n" {
		return fmt.Errorf("unexpected runner close command %q", command)
	}
	if err := conn.CloseWithError(0, "cancel pending datagram egress"); err != nil {
		return fmt.Errorf("close pending UDP QUIC connection: %w", err)
	}
	closed = true
	fmt.Printf("PASS: pending UDP connection closed after sink receipt CLOSE_OWNER=GO_CLIENT_QUIC\n")
	return nil
}

// runAuthClose 发送认证帧后立即关闭连接，并确认目标未收到数据。
func runAuthClose(options clientOptions) error {
	echo, err := startTCPEcho()
	if err != nil {
		return fmt.Errorf("start auth-close TCP egress probe: %w", err)
	}
	defer echo.close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	if err := conn.CloseWithError(0, "authenticated connection close probe"); err != nil {
		return fmt.Errorf("close auth-close QUIC connection: %w", err)
	}
	echo.close()
	targetBytes, targetHash := echo.summary()
	if targetBytes != 0 {
		return fmt.Errorf("auth-close produced TCP egress bytes=%d hash=%s", targetBytes, targetHash)
	}
	fmt.Printf("AUTH_CLOSE_EGRESS=0 TARGET_BYTES=%d TARGET_SHA256=%s CLOSE_OWNER=GO_CLIENT_QUIC\n", targetBytes, targetHash)
	fmt.Printf("PASS: authenticated uni-only connection closed without egress\n")
	return nil
}

// run 校验重试标记并按模式分发互操作场景。
func run(options clientOptions) error {
	if options.Retry != 0 {
		return fmt.Errorf("retry must be 0 for the Application runner contract, got %d", options.Retry)
	}
	if options.ServerName == "" {
		options.ServerName = serverName
	}
	switch options.Mode {
	case "bulk-target":
		return runBulkTarget(options)
	case "bulk-udp":
		return runBulkUDP(options)
	case "bulk-tcp":
		return runBulkTCP(options)
	case "tcp":
		return runTCP(options, 1)
	case "concurrent-bidi":
		if options.Streams < 2 || options.Streams > 16 {
			return fmt.Errorf("concurrent-bidi requires -streams between 2 and 16")
		}
		return runTCP(options, options.Streams)
	case "bad-auth":
		return runBadAuthentication(options)
	case "udp-only":
		return runUDPOnly(options)
	case "reload":
		options.Password = os.Getenv("PRISM_QUIC_RELOAD_PASSWORD")
		options.Uuid = os.Getenv("PRISM_TUIC_RELOAD_UUID")
		return runReload(options)
	case "legacy-udp":
		return runLegacyUDP(options)
	case "udp-pending":
		if options.Target == "" {
			return fmt.Errorf("udp-pending requires -target host:port")
		}
		return runPendingUDP(options)
	case "auth-close":
		return runAuthClose(options)
	default:
		return fmt.Errorf("unknown TUIC mode %q", options.Mode)
	}
}

// runWithLocalPort 在指定本地端口时创建 UDP 传输并运行场景。
// 结束时关闭传输和套接字，并合并关闭错误。
func runWithLocalPort(options clientOptions) (runErr error) {
	if options.LocalPort < 0 || options.LocalPort > 65535 {
		return fmt.Errorf("invalid QUIC local UDP port %d", options.LocalPort)
	}
	if options.LocalPort == 0 {
		return run(options)
	}
	localAddress := fmt.Sprintf("127.0.0.1:%d", options.LocalPort)
	packetConn, err := net.ListenPacket("udp4", localAddress)
	if err != nil {
		return fmt.Errorf("bind QUIC local UDP %s: %w", localAddress, err)
	}
	transport := &quic.Transport{Conn: packetConn}
	options.Transport = transport
	defer func() {
		if err := transport.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close QUIC transport: %w", err))
		}
		if err := packetConn.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close QUIC local UDP socket: %w", err))
		}
	}()
	return run(options)
}

// main 解析测试参数并运行对应场景。
func main() {
	server := flag.String("server", serverAddr, "TUIC server address")
	pass := flag.String("password", password, "TUIC password")
	uuidValue := flag.String("uuid", uuidHex, "TUIC UUID")
	name := flag.String("servername", serverName, "TLS server name")
	mode := flag.String("mode", "", "bulk-target, bulk-tcp, bulk-udp, tcp, concurrent-bidi, bad-auth, udp-only, udp-pending, or auth-close")
	target := flag.String("target", "", "target host:port for bulk or pending modes")
	streams := flag.Int("streams", 4, "concurrent bidi stream count")
	localPort := flag.Int("local-port", 0, "optional loopback UDP source port")
	retry := flag.Int("retry", 0, "dial retry count; Application runner requires zero")
	bulkBytes := flag.Int64("bulk-bytes", 0, "bulk payload bytes")
	bulkWarmupBytes := flag.Int64("bulk-warmup-bytes", 0, "bulk target warmup bytes before the sample")
	bulkConnections := flag.Int("bulk-connections", 1, "bulk target connection count")
	bulkSeed := flag.Uint64("bulk-seed", 0x5eed, "bulk payload pattern seed")
	bulkBlock := flag.Int("bulk-block", 64*1024, "bulk transfer block bytes")
	udpPackets := flag.Int("udp-packets", 0, "measured TUIC UDP datagram count")
	udpWarmup := flag.Int("udp-warmup-packets", 0, "TUIC UDP datagram warmup count")
	udpPayload := flag.Int("udp-payload", 1024, "TUIC UDP payload bytes")
	udpWindow := flag.Int("udp-window", 32, "maximum in-flight TUIC UDP datagrams")
	bulkDirectionDefault := os.Getenv("PRISM_TUIC_BULK_DIRECTION")
	if bulkDirectionDefault == "" {
		bulkDirectionDefault = bulkDirectionEcho
	}
	bulkDirection := flag.String("bulk-direction",
		bulkDirectionDefault, "bulk direction: echo, upload, or download")
	legacyUDP := flag.Bool("udp", false, "legacy alias for the original UDP DNS echo probe")
	flag.Parse()
	selectedMode := *mode
	if selectedMode == "" {
		if *legacyUDP {
			selectedMode = "legacy-udp"
		} else {
			selectedMode = "tcp"
		}
	}
	options := clientOptions{
		Server:          *server,
		Password:        *pass,
		Uuid:            *uuidValue,
		ServerName:      *name,
		Mode:            selectedMode,
		Target:          *target,
		Streams:         *streams,
		BulkBytes:       *bulkBytes,
		BulkWarmupBytes: *bulkWarmupBytes,
		BulkConnections: *bulkConnections,
		BulkSeed:        *bulkSeed,
		BulkBlock:       *bulkBlock,
		BulkDirection:   *bulkDirection,
		UdpPackets:      *udpPackets,
		UdpWarmup:       *udpWarmup,
		UdpPayload:      *udpPayload,
		UdpWindow:       *udpWindow,
		LocalPort:       *localPort,
		Retry:           *retry,
	}
	if err := runWithLocalPort(options); err != nil {
		fmt.Printf("FAIL: %v\n", err)
		os.Exit(1)
	}
}
