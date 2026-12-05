package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

const halfClosePayloadBytes = 1024*1024 + 17

// halfCloseCase 保存生产 XHTTP 半关闭验证的连接参数。
type halfCloseCase struct {
	// address 是 Prism 监听地址。
	address string
	// tls 保存用于验证服务端证书和协商 HTTP/2 的配置。
	tls *tls.Config
	// target 是本地 TCP 测试目标地址。
	target *net.TCPAddr
	// uuid 是已解码的 VLESS 标识字节。
	uuid []byte
}

// halfCloseReceipt 保存一路测试的序号和处理错误。
type halfCloseReceipt struct {
	// index 是流序号；读取序号失败时可能为 -1。
	index int
	// err 是该路处理结果。
	err error
}

// runProductionHalfClose 通过真实 XHTTP 路径验证并发流的 FIN/ACK 顺序。
// count 只接受 1、8 或 64；启动后返回前等待客户端和目标处理任务。
func runProductionHalfClose(address, caPath, uuid string, count int) error {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || ip.To4() == nil || !ip.IsLoopback() || port == "" {
		return errors.New("production XHTTP fixture requires a numeric IPv4 loopback listener")
	}
	if count != 1 && count != 8 && count != 64 {
		return errors.New("production XHTTP fixture supports 1, 8, or 64 connections")
	}
	identifier, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(identifier) != 16 {
		return errors.New("production XHTTP fixture requires a VLESS account")
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("production XHTTP fixture certificate is invalid")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	stopTarget := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopTarget()

	run := halfCloseCase{
		address: address,
		tls: &tls.Config{
			RootCAs: roots, ServerName: "example.org", NextProtos: []string{"h2"},
		},
		target: listener.Addr().(*net.TCPAddr),
		uuid:   identifier,
	}
	targetDone := make(chan error, 1)
	go func() { targetDone <- serveHalfCloseTarget(ctx, listener, count) }()
	clients := make(chan halfCloseReceipt, count)
	for index := range count {
		go func() { clients <- halfCloseReceipt{index, run.exchange(ctx, index)} }()
	}
	var failure error
	passed := 0
	for range count {
		client := <-clients
		if client.err != nil {
			failure = errors.Join(failure, fmt.Errorf("stream %d: %w", client.index, client.err))
		} else {
			passed++
		}
	}
	if failure != nil {
		cancel()
	}
	if err := errors.Join(failure, <-targetDone); err != nil {
		return fmt.Errorf("%d/%d streams completed the FIN/ACK exchange: %w", passed, count, err)
	}
	fmt.Printf("PASS: XHTTP production FIN-before-ACK, %d streams, %d verified bytes, all target EOFs and response ACKs\n",
		count, count*halfClosePayloadBytes)
	return nil
}

// serveHalfCloseTarget 接收最多 count 个连接并等待已启动的处理任务。
// 它不关闭监听器；重复序号和任务错误会合并返回。
func serveHalfCloseTarget(ctx context.Context, listener *net.TCPListener, count int) error {
	receipts := make(chan halfCloseReceipt, count)
	var failure error
	started := 0
	for started < count {
		conn, err := listener.AcceptTCP()
		if err != nil {
			failure = err
			break
		}
		started++
		go func() {
			index, err := acceptHalfClosePayload(ctx, conn, count)
			receipts <- halfCloseReceipt{index, err}
		}()
	}
	seen := make([]bool, count)
	for range started {
		receipt := <-receipts
		if receipt.err != nil {
			failure = errors.Join(failure, fmt.Errorf("target stream %d: %w", receipt.index, receipt.err))
			continue
		}
		if seen[receipt.index] {
			failure = errors.Join(failure, fmt.Errorf("duplicate target stream %d", receipt.index))
		}
		seen[receipt.index] = true
	}
	return failure
}

// acceptHalfClosePayload 校验目标载荷，确认 EOF 后发送摘要回执。
// 结束时关闭连接；ctx 取消会使等待中的 I/O 尽快超时。
func acceptHalfClosePayload(ctx context.Context, conn *net.TCPConn, count int) (int, error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	var identifier [4]byte
	if _, err := io.ReadFull(conn, identifier[:]); err != nil {
		return -1, err
	}
	index := int(binary.BigEndian.Uint32(identifier[:]))
	if index < 0 || index >= count {
		return index, errors.New("unexpected stream identifier")
	}
	received := sha256.New()
	if n, err := io.CopyN(received, conn, halfClosePayloadBytes); err != nil {
		return index, fmt.Errorf("received %d of %d payload bytes: %w", n, halfClosePayloadBytes, err)
	}
	var tail [1]byte
	if n, err := conn.Read(tail[:]); n != 0 || !errors.Is(err, io.EOF) {
		return index, fmt.Errorf("expected target EOF before ACK, read %d bytes: %v", n, err)
	}
	expected := sha256.New()
	if _, err := io.Copy(expected, halfClosePayload(index)); err != nil {
		return index, err
	}
	ack := received.Sum(nil)
	if !bytes.Equal(ack, expected.Sum(nil)) {
		return index, errors.New("target payload digest mismatch")
	}
	if _, err := io.Copy(conn, bytes.NewReader(ack)); err != nil {
		return index, err
	}
	return index, conn.CloseWrite()
}

// halfClosePayload 返回按序号生成且长度受限的可复现载荷。
func halfClosePayload(index int) io.Reader {
	return io.LimitReader(rand.New(rand.NewSource(int64(index)+1)), halfClosePayloadBytes)
}

// request 创建带指定上下文和请求体的 XHTTP POST 请求；body 可为 nil。
func (run halfCloseCase) request(ctx context.Context, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.org/xhttp/", body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Referer", "https://example.org/xhttp/?x_padding=X")
	return req, nil
}

// exchange 验证一条 TLS/HTTP2 流的上传、半关闭、回执和 EOF。
// 启动上传后，返回前会取消并等待该任务退出。
func (run halfCloseCase) exchange(ctx context.Context, index int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wire, err := (&tls.Dialer{Config: run.tls}).DialContext(ctx, "tcp4", run.address)
	if err != nil {
		return err
	}
	defer wire.Close()
	if wire.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2" {
		return errors.New("expected verified TLS with ALPN h2")
	}
	client, err := (&http2.Transport{}).NewClientConn(wire)
	if err != nil {
		return err
	}

	reader, writer := io.Pipe()
	defer reader.Close()
	req, err := run.request(ctx, reader)
	if err != nil {
		_ = writer.Close()
		return err
	}
	startPayload := make(chan struct{})
	uploadDone := make(chan struct{})
	digest := sha256.New()
	var writeErr error
	go func() {
		writeErr = run.upload(ctx, writer, startPayload, index, digest)
		_ = writer.CloseWithError(writeErr)
		close(uploadDone)
	}()
	defer func() {
		cancel()
		_ = reader.Close()
		<-uploadDone
	}()

	response, err := client.RoundTrip(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ProtoMajor != 2 {
		return fmt.Errorf("unexpected XHTTP response %s %s", response.Proto, response.Status)
	}
	var vlessReply [2]byte
	if _, err := io.ReadFull(response.Body, vlessReply[:]); err != nil {
		return fmt.Errorf("VLESS response: %w", err)
	}
	if vlessReply != [2]byte{} {
		return fmt.Errorf("unexpected VLESS response %x", vlessReply)
	}
	if index == 0 {
		if err := run.expectRefusedStream(ctx, client); err != nil {
			return err
		}
	}
	close(startPayload)
	<-uploadDone
	if writeErr != nil {
		var probe [1]byte
		if _, responseErr := response.Body.Read(probe[:]); responseErr != nil {
			return errors.Join(fmt.Errorf("upload: %w", writeErr), fmt.Errorf("response: %w", responseErr))
		}
		return fmt.Errorf("upload: %w", writeErr)
	}

	var ack [sha256.Size]byte
	if _, err := io.ReadFull(response.Body, ack[:]); err != nil {
		return fmt.Errorf("read ACK after FIN: %w", err)
	}
	if !bytes.Equal(ack[:], digest.Sum(nil)) {
		return errors.New("ACK does not match the upload digest")
	}
	var tail [1]byte
	if n, err := response.Body.Read(tail[:]); n != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("expected HTTP/2 response EOF after ACK, read %d bytes: %v", n, err)
	}
	return nil
}

// upload 先写 VLESS 请求头，等待放行后写入载荷并计算摘要。
// writer 由调用方关闭；ctx 取消可中止等待放行。
func (run halfCloseCase) upload(ctx context.Context, writer *io.PipeWriter,
	startPayload <-chan struct{}, index int, digest io.Writer) error {
	header := []byte{0}
	header = append(header, run.uuid...)
	header = append(header, 0, 1) // 不携带 VLESS 附加字段，命令为 TCP。
	header = binary.BigEndian.AppendUint16(header, uint16(run.target.Port))
	header = append(header, 1) // IPv4 地址类型。
	header = append(header, run.target.IP.To4()...)
	header = binary.BigEndian.AppendUint32(header, uint32(index))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-startPayload:
	}
	_, err := io.Copy(writer, io.TeeReader(halfClosePayload(index), digest))
	return err
}

// expectRefusedStream 确认同一 HTTP/2 连接上的第二个 StreamOne 请求被拒绝。
func (run halfCloseCase) expectRefusedStream(ctx context.Context, client *http2.ClientConn) error {
	request, err := run.request(ctx, nil)
	if err != nil {
		return err
	}
	response, err := client.RoundTrip(request)
	if response != nil {
		defer response.Body.Close()
	}
	var streamError http2.StreamError
	if !errors.As(err, &streamError) || streamError.Code != http2.ErrCodeRefusedStream {
		return fmt.Errorf("expected StreamOne to reject a second stream with REFUSED_STREAM: %v", err)
	}
	return nil
}
