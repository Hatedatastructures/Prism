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

type clientOptions struct {
	Server          string
	Password        string
	Uuid            string
	ServerName      string
	Mode            string
	Target          string
	Streams         int
	LocalPort       int
	Retry           int
	BulkBytes       int64
	BulkWarmupBytes int64
	BulkConnections int
	BulkSeed        uint64
	BulkBlock       int
	BulkDirection   string
	UdpPackets      int
	UdpWarmup       int
	UdpPayload      int
	UdpWindow       int
	Transport       *quic.Transport
}

// parseUUID 解析 36 字符 UUID 为 16 字节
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

type tcpEcho struct {
	listener  net.Listener
	done      chan struct{}
	mu        sync.Mutex
	closed    bool
	conns     map[net.Conn]struct{}
	workers   sync.WaitGroup
	closeOnce sync.Once
	bytes     atomic.Uint64
	digest    hash.Hash
}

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

func (echo *tcpEcho) port() uint16 {
	return uint16(echo.listener.Addr().(*net.TCPAddr).Port)
}

func (echo *tcpEcho) summary() (uint64, string) {
	echo.mu.Lock()
	defer echo.mu.Unlock()
	return echo.bytes.Load(), fmt.Sprintf("%x", echo.digest.Sum(nil))
}

type udpEcho struct {
	conn      *net.UDPConn
	done      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	packets   atomic.Uint64
	bytes     atomic.Uint64
	digest    hash.Hash
}

func startUDPEcho() (*udpEcho, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return nil, err
	}
	echo := &udpEcho{conn: conn, done: make(chan struct{}), digest: sha256.New()}
	go echo.serve()
	return echo, nil
}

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

func (echo *udpEcho) close() {
	echo.closeOnce.Do(func() {
		echo.conn.Close()
		<-echo.done
	})
}

func (echo *udpEcho) summary() (uint64, uint64, string) {
	echo.mu.Lock()
	defer echo.mu.Unlock()
	return echo.packets.Load(), echo.bytes.Load(), fmt.Sprintf("%x", echo.digest.Sum(nil))
}

func (echo *udpEcho) port() uint16 {
	return uint16(echo.conn.LocalAddr().(*net.UDPAddr).Port)
}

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

func connectFrame(port uint16) []byte {
	return []byte{0x05, 0x01, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
}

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

type tcpExchangeResult struct {
	Bytes   int
	SHA256  string
	FinSent bool
	PeerEOF bool
}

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

type bulkWriteResult struct {
	Bytes     int64
	SHA256    string
	Latencies []time.Duration
	Err       error
}

type bulkStreamResult struct {
	Bytes       int64
	SHA256      string
	Elapsed     time.Duration
	P50Latency  time.Duration
	P95Latency  time.Duration
	P99Latency  time.Duration
	MaxLatency  time.Duration
	ReadSamples int
}

type bulkUDPSample struct {
	Bytes          int64
	SHA256         string
	Elapsed        time.Duration
	P50Latency     time.Duration
	P95Latency     time.Duration
	P99Latency     time.Duration
	LatencySamples int
}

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

func waitBulkEOF(stream *quic.Stream, label string) error {
	probe := []byte{0}
	count, readErr := stream.Read(probe)
	if count != 0 || !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("%s peer EOF not observed: bytes=%d error=%v", label, count, readErr)
	}
	return nil
}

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

func makeBulkUDPPayload(sequence int, size int, seed uint64) []byte {
	payload := make([]byte, size)
	binary.BigEndian.PutUint64(payload[:8], uint64(sequence))
	fillBulkPattern(payload[8:], seed, int64(sequence)*int64(size))
	return payload
}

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
