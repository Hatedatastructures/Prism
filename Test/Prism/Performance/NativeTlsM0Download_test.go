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

// DownloadTLSConfigs 为内存 TLS 替身创建独立信任根；它不是 Prism 服务端。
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

type DownloadCase struct {
	Name          string
	Response      []byte
	GracefulClose bool
	WantError     error
	WantBytes     int64
	WantVerified  int64
	WantPhase     string
	WantRemoteEnd bool
}

type DownloadPeerResult struct {
	RequestVerified bool
	Marker          byte
	BytesSent       int
	Error           error
}

type DownloadPeer struct {
	TLS             *tls.Conn
	Socket          net.Conn
	ExpectedRequest []byte
	Case            DownloadCase
}

// Run 在返回前关闭替身连接；错误用例在写完响应后关闭底层管道，避免等待客户端继续读取。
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

func DownloadErrorMatches(Error, Expected error) bool {
	if Expected == nil {
		return Error == nil
	}
	return errors.Is(Error, Expected)
}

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
