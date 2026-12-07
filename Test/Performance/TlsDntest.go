package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
)

// DownloadTLSConfigs @brief 为内存 TLS 替身创建独立信任根和 TLS 1.3 配置。
// @param t 报告证书或密钥创建失败的测试控制器。
// @return 客户端和服务端 TLS 配置；服务端是测试替身而非 Prism。
func DownloadTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	Key, Error := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if Error != nil {
		t.Fatal(Error)
	}
	Now := time.Now()
	Template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: Now.Add(-time.Minute),
		NotAfter: Now.Add(time.Hour), DNSNames: []string{"download.m0.invalid"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	Der, Error := x509.CreateCertificate(rand.Reader, Template, Template, &Key.PublicKey, Key)
	if Error != nil {
		t.Fatal(Error)
	}
	Certificate, Error := x509.ParseCertificate(Der)
	if Error != nil {
		t.Fatal(Error)
	}
	Roots := x509.NewCertPool()
	Roots.AddCert(Certificate)
	Client := &tls.Config{ServerName: "download.m0.invalid", RootCAs: Roots,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	Server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{Der}, PrivateKey: Key}},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	return Client, Server
}

// DownloadCase 描述下载响应及期望的字节、阶段和错误。
type DownloadCase struct {
	// @brief 子测试名称。
	Name          string
	// @brief 替身发送的响应字节，运行期间保持有效。
	Response      []byte
	// @brief 替身是否尝试优雅关闭 TLS。
	GracefulClose bool
	// @brief 预期传输错误；成功场景为空。
	WantError     error
	// @brief 预期收到的载荷字节数。
	WantBytes     int64
	// @brief 预期验证成功的字节数。
	WantVerified  int64
	// @brief 预期结果阶段。
	WantPhase     string
	// @brief 是否预期观察到远端结束。
	WantRemoteEnd bool
}

// DownloadPeerResult 记录下载测试对端的请求校验与发送结果。
type DownloadPeerResult struct {
	// @brief 收到的请求是否匹配预期。
	RequestVerified bool
	// @brief 从客户端读取的工作负载标记。
	Marker          byte
	// @brief 对端实际写入的响应字节数。
	BytesSent       int
	// @brief 请求检查、发送或优雅关闭的错误。
	Error           error
}

// DownloadPeer 持有下载测试对端的连接、请求和用例配置。
type DownloadPeer struct {
	// @brief 替身使用的 TLS 连接。
	TLS             *tls.Conn
	// @brief 替身底层管道连接。
	Socket          net.Conn
	// @brief 借用至 Run 返回的预期请求字节。
	ExpectedRequest []byte
	// @brief 本次响应和关闭选项。
	Case            DownloadCase
}

// Run @brief 检查请求与标记并发送用例响应。
// @return 请求校验、写入进度及错误；短写报告 io.ErrShortWrite。
// @note 返回前关闭 TLS；非优雅关闭或已有错误时先关闭底层管道。
func (Peer DownloadPeer) Run() (Output DownloadPeerResult) {
	defer func() {
		if !Peer.Case.GracefulClose || Output.Error != nil {
			_ = Peer.Socket.Close()
		}
		CloseError := Peer.TLS.Close()
		if Peer.Case.GracefulClose && Output.Error == nil {
			Output.Error = CloseError
		}
	}()
	RequestData := make([]byte, len(Peer.ExpectedRequest))
	if _, Error := io.ReadFull(Peer.TLS, RequestData); Error != nil {
		Output.Error = Error
		return
	}
	if !bytes.Equal(RequestData, Peer.ExpectedRequest) {
		Output.Error = errors.New("unexpected Trojan request")
		return
	}
	Output.RequestVerified = true
	var Marker [1]byte
	if _, Error := io.ReadFull(Peer.TLS, Marker[:]); Error != nil {
		Output.Error = Error
		return
	}
	Output.Marker = Marker[0]
	if Output.Marker != 0xa5 {
		Output.Error = errors.New("unexpected single marker")
		return
	}
	Count, Error := Peer.TLS.Write(Peer.Case.Response)
	Output.BytesSent = Count
	if Error != nil {
		Output.Error = Error
	} else if Count != len(Peer.Case.Response) {
		Output.Error = io.ErrShortWrite
	}
	return
}

// DownloadErrorMatches @brief 按预期错误比较下载结果。
// @param Error 实际错误。
// @param Expected 预期错误；为空时要求实际错误也为空。
// @return 预期为空且实际为空，或 errors.Is 匹配时返回 true，否则返回 false。
func DownloadErrorMatches(Error, Expected error) bool {
	if Expected == nil {
		return Error == nil
	}
	return errors.Is(Error, Expected)
}

// CheckTrojanSingleDownload @brief 用内存 TLS 替身检查一次下载与终态。
// @param t 报告断言失败的测试控制器。
// @param Case 要检查的响应及预期结果。
// @param Configs 客户端与服务端 TLS 配置。
// @note 清理时关闭管道并等待替身协程退出。
func CheckTrojanSingleDownload(t *testing.T, Case DownloadCase, Configs [2]*tls.Config) {
	t.Helper()
	ClientSocket, ServerSocket := net.Pipe()
	Client := tls.Client(ClientSocket, Configs[0])
	Server := tls.Server(ServerSocket, Configs[1])
	var Tasks sync.WaitGroup
	defer func() {
		_ = ClientSocket.Close()
		_ = ServerSocket.Close()
		Tasks.Wait()
		_ = Client.Close()
		_ = Server.Close()
	}()
	Deadline := time.Now().Add(10 * time.Second)
	if Error := ClientSocket.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	if Error := ServerSocket.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	Value := Options{Protocol: "trojan", TargetPort: 24680, SingleBytes: 2 * BufferBytes}
	// 旧版只有 single；新版显式选择 single，以便同一行为用例可用于两个源码版本。
	Workload := reflect.ValueOf(&Value).Elem().FieldByName("Workload")
	if Workload.IsValid() {
		if Workload.Kind() != reflect.String {
			t.Fatal("unexpected workload field type")
		}
		Workload.SetString("single")
	}
	Hash := sha256.Sum224([]byte("download-test-password"))
	ExpectedRequest := append([]byte(hex.EncodeToString(Hash[:])), '\r', '\n', 1, 1, 127, 0, 0, 1,
		byte(Value.TargetPort>>8), byte(Value.TargetPort), '\r', '\n')
	Peer := DownloadPeer{TLS: Server, Socket: ServerSocket, ExpectedRequest: ExpectedRequest, Case: Case}
	Done := make(chan DownloadPeerResult, 1)
	Tasks.Add(1)
	go func() {
		defer Tasks.Done()
		Done <- Peer.Run()
	}()
	Wire, Error := Request(Value)
	if Error != nil {
		t.Fatal(Error)
	}
	if Error = WriteAll(Client, Wire); Error != nil {
		t.Fatalf("Trojan request write failed: %v", Error)
	}
	Output := Result{Workload: "single", BytesPerStream: Value.SingleBytes}
	Error = Transfer(Client, Value, &Output)
	if !DownloadErrorMatches(Error, Case.WantError) {
		_ = ClientSocket.Close()
	}
	PeerResult := <-Done
	Tasks.Wait()
	if !DownloadErrorMatches(Error, Case.WantError) {
		t.Fatalf("single transfer error = %v, want %v", Error, Case.WantError)
	}
	if PeerResult.Error != nil || !PeerResult.RequestVerified || PeerResult.Marker != 0xa5 ||
		PeerResult.BytesSent != len(Case.Response) {
		t.Fatalf("TLS peer did not receive the request and marker or send the response: %+v", PeerResult)
	}
	State := Client.ConnectionState()
	if !State.HandshakeComplete || len(State.VerifiedChains) == 0 || State.Version != tls.VersionTLS13 {
		t.Fatal("TLS peer certificate or protocol version was not verified")
	}
	if Output.ControlBytesSent != 1 || Output.DownloadBytes != Case.WantBytes ||
		Output.VerifiedBytes != Case.WantVerified || Output.Phase != Case.WantPhase ||
		Output.RemoteEndObserved != Case.WantRemoteEnd || Output.UploadBytes != 0 {
		t.Fatalf("unexpected single transfer result: %+v", Output)
	}
	Upload := reflect.ValueOf(Output).FieldByName("Upload")
	if Upload.IsValid() && !Upload.IsZero() {
		t.Fatal("single transfer produced upload details")
	}
}

// TestTrojanSingleDownloadOverTLS @brief 检查 TLS 下载完整、截断、错误内容和尾随数据。
// @param t 创建子测试并接收断言结果的控制器。
func TestTrojanSingleDownloadOverTLS(t *testing.T) {
	t.Setenv("PRISM_M0_PASSWORD", "download-test-password")
	ClientConfig, ServerConfig := DownloadTLSConfigs(t)
	Size := 2 * BufferBytes
	Full := make([]byte, Size)
	Truncated := make([]byte, BufferBytes+BufferBytes/2+3)
	Nonzero := make([]byte, Size)
	Nonzero[len(Nonzero)-1] = 1
	Trailing := append(make([]byte, Size), 0x23)
	Cases := []DownloadCase{
		{Name: "complete", Response: Full, GracefulClose: true, WantBytes: int64(Size),
			WantVerified: int64(Size), WantPhase: "terminal", WantRemoteEnd: true},
		{Name: "truncated", Response: Truncated, GracefulClose: true, WantError: io.ErrUnexpectedEOF,
			WantBytes: int64(len(Truncated)), WantVerified: int64(len(Truncated)), WantPhase: "payload"},
		{Name: "nonzero", Response: Nonzero, WantError: ClientFailure("target payload mismatch"),
			WantBytes: int64(Size), WantVerified: int64(Size - 1), WantPhase: "payload"},
		{Name: "trailing", Response: Trailing, WantError: ClientFailure("unexpected trailing target payload"),
			WantBytes: int64(Size), WantVerified: int64(Size), WantPhase: "terminal"},
	}
	Configs := [2]*tls.Config{ClientConfig, ServerConfig}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) { CheckTrojanSingleDownload(t, Case, Configs) })
	}
}
