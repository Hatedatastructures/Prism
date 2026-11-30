package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

type UploadReadStep struct {
	Data  []byte
	Error error
}

type UploadTestConn struct {
	Steps        []UploadReadStep
	Next         int
	ReadCalls    int
	ReadsAtWrite int
	Written      bytes.Buffer
	WriteCalls   int
	Closed       bool
}

func (Conn *UploadTestConn) Read(Buffer []byte) (int, error) {
	Conn.ReadCalls++
	if Conn.Next >= len(Conn.Steps) {
		return 0, io.EOF
	}
	Step := &Conn.Steps[Conn.Next]
	Count := copy(Buffer, Step.Data)
	Step.Data = Step.Data[Count:]
	if len(Step.Data) > 0 {
		return Count, nil
	}
	Conn.Next++
	return Count, Step.Error
}

func (Conn *UploadTestConn) Write(Buffer []byte) (int, error) {
	Conn.ReadsAtWrite = Conn.ReadCalls
	Conn.WriteCalls++
	return Conn.Written.Write(Buffer)
}

func (Conn *UploadTestConn) Close() error {
	Conn.Closed = true
	return nil
}

func (Conn *UploadTestConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (Conn *UploadTestConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (Conn *UploadTestConn) SetDeadline(time.Time) error      { return nil }
func (Conn *UploadTestConn) SetReadDeadline(time.Time) error  { return nil }
func (Conn *UploadTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestUploadTargetReadContract(t *testing.T) {
	ReadFailure := errors.New("scripted read failure")
	Zeros := make([]byte, BufferBytes)
	Corrupt := make([]byte, BufferBytes)
	Corrupt[BufferBytes-1] = 1
	Marker := []byte{0xa5}
	Cases := []struct {
		Name         string
		Steps        []UploadReadStep
		WantError    error
		WantText     string
		WantDownload int64
		WantReads    int
		WantAck      bool
	}{
		{
			Name: "fragmented success",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros[:17]}, {Data: Zeros[17:]}, {Data: Zeros},
			},
			WantDownload: 2 * BufferBytes, WantReads: 4, WantAck: true,
		},
		{
			Name:         "complete payload without EOF",
			Steps:        []UploadReadStep{{Data: Marker}, {Data: Zeros}, {Data: Zeros}, {}},
			WantDownload: 2 * BufferBytes, WantReads: 3, WantAck: true,
		},
		{
			Name: "truncated last block",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros}, {Data: Zeros[:17]}, {Error: io.EOF},
			},
			WantError: io.EOF, WantDownload: BufferBytes, WantReads: 4,
		},
		{
			Name: "full last block with error",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros}, {Data: Zeros, Error: ReadFailure},
			},
			WantError: ReadFailure, WantDownload: BufferBytes, WantReads: 3,
		},
		{
			Name: "full last block with EOF",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros}, {Data: Zeros, Error: io.EOF},
			},
			WantDownload: 2 * BufferBytes, WantReads: 3, WantAck: true,
		},
		{
			Name: "last fragment completes block with EOF",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros}, {Data: Zeros[:17]}, {Data: Zeros[17:], Error: io.EOF},
			},
			WantDownload: 2 * BufferBytes, WantReads: 4, WantAck: true,
		},
		{
			Name:      "full early block with EOF",
			Steps:     []UploadReadStep{{Data: Marker}, {Data: Zeros, Error: io.EOF}},
			WantError: io.EOF, WantReads: 2,
		},
		{
			Name:      "partial last block with EOF",
			Steps:     []UploadReadStep{{Data: Marker}, {Data: Zeros}, {Data: Zeros[:17], Error: io.EOF}},
			WantError: io.EOF, WantDownload: BufferBytes, WantReads: 3,
		},
		{
			Name:      "full early block with error",
			Steps:     []UploadReadStep{{Data: Marker}, {Data: Zeros, Error: ReadFailure}, {Data: Zeros}},
			WantError: ReadFailure, WantReads: 2,
		},
		{
			Name: "last fragment completes block with error",
			Steps: []UploadReadStep{
				{Data: Marker}, {Data: Zeros}, {Data: Zeros[:17]}, {Data: Zeros[17:], Error: ReadFailure},
			},
			WantError: ReadFailure, WantDownload: BufferBytes, WantReads: 4,
		},
		{
			Name:      "partial block with error",
			Steps:     []UploadReadStep{{Data: Marker}, {Data: Zeros[:17], Error: ReadFailure}},
			WantError: ReadFailure, WantReads: 2,
		},
		{
			Name:      "payload makes no progress",
			Steps:     []UploadReadStep{{Data: Marker}, {}, {Data: Zeros}},
			WantError: io.ErrNoProgress, WantReads: 2,
		},
		{
			Name:     "invalid content",
			Steps:    []UploadReadStep{{Data: Marker}, {Data: Zeros}, {Data: Corrupt}},
			WantText: "upload content mismatch", WantDownload: BufferBytes, WantReads: 3,
		},
		{
			Name:     "invalid last block with EOF",
			Steps:    []UploadReadStep{{Data: Marker}, {Data: Zeros}, {Data: Corrupt, Error: io.EOF}},
			WantText: "upload content mismatch", WantDownload: BufferBytes, WantReads: 3,
		},
		{
			Name:      "marker with error",
			Steps:     []UploadReadStep{{Data: Marker, Error: ReadFailure}, {Data: Zeros}, {Data: Zeros}},
			WantError: ReadFailure, WantReads: 1,
		},
		{
			Name:      "marker with EOF",
			Steps:     []UploadReadStep{{Data: Marker, Error: io.EOF}},
			WantError: io.EOF, WantReads: 1,
		},
		{
			Name:      "marker makes no progress",
			Steps:     []UploadReadStep{{}, {Data: Marker}, {Data: Zeros}, {Data: Zeros}},
			WantError: io.ErrNoProgress, WantReads: 1,
		},
		{
			Name:     "invalid marker",
			Steps:    []UploadReadStep{{Data: []byte{0x00}}, {Data: Zeros}, {Data: Zeros}},
			WantText: "target marker mismatch", WantReads: 1,
		},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) {
			Conn := &UploadTestConn{Steps: append([]UploadReadStep(nil), Case.Steps...)}
			Done := make(chan StreamResult, 1)
			ServeStream(Conn, Options{Workload: "upload", SingleBytes: 2 * BufferBytes}, Done)
			Result := <-Done
			if Case.WantError != nil && !errors.Is(Result.Error, Case.WantError) {
				t.Fatalf("error = %v, want %v", Result.Error, Case.WantError)
			}
			if Case.WantText != "" && (Result.Error == nil || Result.Error.Error() != Case.WantText) {
				t.Fatalf("error = %v, want %q", Result.Error, Case.WantText)
			}
			if Case.WantError == nil && Case.WantText == "" && Result.Error != nil {
				t.Fatalf("unexpected error: %v", Result.Error)
			}
			if Result.Download != Case.WantDownload || Result.Upload != 0 {
				t.Fatalf("upload/download = %d/%d, want 0/%d", Result.Upload, Result.Download, Case.WantDownload)
			}
			if Conn.ReadCalls != Case.WantReads {
				t.Fatalf("read calls = %d, want %d", Conn.ReadCalls, Case.WantReads)
			}
			WantBytes := []byte(nil)
			if Case.WantAck {
				WantBytes = []byte{0x5a}
				if Conn.ReadsAtWrite != Case.WantReads {
					t.Fatalf("ACK after %d reads, want %d", Conn.ReadsAtWrite, Case.WantReads)
				}
			}
			if !bytes.Equal(Conn.Written.Bytes(), WantBytes) {
				t.Fatalf("written bytes = %x, want %x", Conn.Written.Bytes(), WantBytes)
			}
			if !Conn.Closed {
				t.Fatal("connection was not closed")
			}
		})
	}
}

func TestApplyTargetSendBufferContract(t *testing.T) {
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Client, Error := net.DialTCP("tcp4", nil, Listener.Addr().(*net.TCPAddr))
	if Error != nil {
		t.Fatal(Error)
	}
	defer Client.Close()
	Server, Error := Listener.AcceptTCP()
	if Error != nil {
		t.Fatal(Error)
	}
	defer Server.Close()

	DefaultBytes, Error := ApplyTargetSendBuffer(Server, 0)
	if Error != nil || DefaultBytes <= 0 {
		t.Fatalf("default send buffer = %d, error = %v", DefaultBytes, Error)
	}
	RequestedBytes := 4 << 20
	ActualBytes, Error := ApplyTargetSendBuffer(Server, RequestedBytes)
	if Error != nil || ActualBytes <= 0 {
		t.Fatalf("configured send buffer = %d, error = %v", ActualBytes, Error)
	}

	PipeClient, PipeServer := net.Pipe()
	defer PipeClient.Close()
	defer PipeServer.Close()
	if _, Error = ApplyTargetSendBuffer(PipeServer, RequestedBytes); Error == nil {
		t.Fatal("non-TCP connection unexpectedly accepted a send-buffer setting")
	}
}

func TestTcpSnapshotContract(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("SIO_TCP_INFO snapshot is Windows-only")
	}
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Client, Error := net.DialTCP("tcp4", nil, Listener.Addr().(*net.TCPAddr))
	if Error != nil {
		t.Fatal(Error)
	}
	defer Client.Close()
	Server, Error := Listener.AcceptTCP()
	if Error != nil {
		t.Fatal(Error)
	}
	defer Server.Close()
	if Error = Client.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		t.Fatal(Error)
	}
	if Error = Server.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		t.Fatal(Error)
	}

	Initial := ReadTCPSnapshot(Client)
	if !Initial.Captured || !Initial.TcpInfoSupported {
		t.Fatalf("initial TCP snapshot is incomplete: %+v", Initial)
	}
	if Initial.Mss == 0 || Initial.Cwnd == 0 || Initial.SndWnd == 0 {
		t.Fatalf("initial TCP metadata is invalid: %+v", Initial)
	}

	Payload := make([]byte, 16<<10)
	ReadDone := make(chan error, 1)
	go func() {
		Buffer := make([]byte, len(Payload))
		_, ReadError := io.ReadFull(Server, Buffer)
		ReadDone <- ReadError
	}()
	if Error = WriteFull(Client, Payload); Error != nil {
		t.Fatal(Error)
	}
	if Error = <-ReadDone; Error != nil {
		t.Fatal(Error)
	}

	ClientAfter := ReadTCPSnapshot(Client)
	ServerAfter := ReadTCPSnapshot(Server)
	if !ClientAfter.Captured || !ClientAfter.TcpInfoSupported {
		t.Fatalf("client TCP snapshot is incomplete: %+v", ClientAfter)
	}
	if !ServerAfter.Captured || !ServerAfter.TcpInfoSupported {
		t.Fatalf("server TCP snapshot is incomplete: %+v", ServerAfter)
	}
	if ClientAfter.BytesOut < uint64(len(Payload)) {
		t.Fatalf("client bytesOut = %d, want at least %d", ClientAfter.BytesOut, len(Payload))
	}
	if ServerAfter.BytesIn < uint64(len(Payload)) {
		t.Fatalf("server bytesIn = %d, want at least %d", ServerAfter.BytesIn, len(Payload))
	}
}

func TestSingleTargetWriteChunkContract(t *testing.T) {
	const PayloadBytes = 512 << 10
	Cases := []struct {
		Name       string
		ChunkBytes int
		WantWrites int
	}{
		{Name: "default", ChunkBytes: 0, WantWrites: 8},
		{Name: "64 KiB", ChunkBytes: 64 << 10, WantWrites: 8},
		{Name: "512 KiB", ChunkBytes: 512 << 10, WantWrites: 1},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) {
			Conn := &UploadTestConn{Steps: []UploadReadStep{{Data: []byte{0xa5}}}}
			Done := make(chan StreamResult, 1)
			ServeStream(Conn, Options{
				Workload: "single", SingleBytes: PayloadBytes, TargetWriteBytes: Case.ChunkBytes,
			}, Done)
			Result := <-Done
			if Result.Error != nil {
				t.Fatalf("unexpected error: %v", Result.Error)
			}
			if Result.Upload != PayloadBytes {
				t.Fatalf("uploaded = %d, want %d", Result.Upload, PayloadBytes)
			}
			if Conn.WriteCalls != Case.WantWrites {
				t.Fatalf("write calls = %d, want %d", Conn.WriteCalls, Case.WantWrites)
			}
			if Conn.Written.Len() != PayloadBytes || !Conn.Closed {
				t.Fatalf("written/closed = %d/%t", Conn.Written.Len(), Conn.Closed)
			}
		})
	}
}

func TestNonUploadMarkerReadContract(t *testing.T) {
	ReadFailure := errors.New("scripted marker read failure")
	Cases := []struct {
		Workload     string
		PayloadBytes int64
	}{
		{Workload: "single", PayloadBytes: BufferBytes},
		{Workload: "echo", PayloadBytes: EchoBytes},
	}
	for _, Case := range Cases {
		t.Run(Case.Workload, func(t *testing.T) {
			Steps := []UploadReadStep{{Data: []byte{0xa5}, Error: ReadFailure}}
			if Case.Workload == "echo" {
				Steps = append(Steps, UploadReadStep{Data: make([]byte, EchoBytes)})
			}
			Conn := &UploadTestConn{Steps: Steps}
			Done := make(chan StreamResult, 1)
			ServeStream(Conn, Options{Workload: Case.Workload, SingleBytes: BufferBytes}, Done)
			Result := <-Done
			if Result.Error != nil || Result.Upload != Case.PayloadBytes {
				t.Fatalf("error = %v, uploaded = %d, want nil and %d", Result.Error, Result.Upload, Case.PayloadBytes)
			}
			WantDownload := int64(0)
			if Case.Workload == "echo" {
				WantDownload = EchoBytes
			}
			if Result.Download != WantDownload {
				t.Fatalf("downloaded = %d, want %d", Result.Download, WantDownload)
			}
			if !bytes.Equal(Conn.Written.Bytes(), make([]byte, Case.PayloadBytes)) || !Conn.Closed {
				t.Fatal("payload or connection close differs from the existing behavior")
			}
		})
	}
}

func TestUploadTargetAcceptsTCPHalfClose(t *testing.T) {
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Client, Error := net.DialTCP("tcp4", nil, Listener.Addr().(*net.TCPAddr))
	if Error != nil {
		t.Fatal(Error)
	}
	Server, Error := Listener.AcceptTCP()
	if Error != nil {
		Client.Close()
		t.Fatal(Error)
	}
	Done := make(chan StreamResult, 1)
	Returned := make(chan struct{})
	defer func() {
		Client.Close()
		select {
		case <-Returned:
		case <-time.After(5 * time.Second):
			t.Error("target did not return after client close")
		}
	}()
	go func() {
		defer close(Returned)
		ServeStream(Server, Options{Workload: "upload", SingleBytes: BufferBytes}, Done)
	}()
	if Error = Client.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		t.Fatal(Error)
	}
	if Error = WriteFull(Client, append([]byte{0xa5}, make([]byte, BufferBytes)...)); Error != nil {
		t.Fatal(Error)
	}
	if Error = Client.CloseWrite(); Error != nil {
		t.Fatal(Error)
	}
	var Ack [1]byte
	if _, Error = io.ReadFull(Client, Ack[:]); Error != nil || Ack[0] != 0x5a {
		t.Fatalf("ack = %x, error = %v", Ack, Error)
	}
	var Extra [1]byte
	if Count, ReadError := Client.Read(Extra[:]); Count != 0 || !errors.Is(ReadError, io.EOF) {
		t.Fatalf("terminal read = %d, %v", Count, ReadError)
	}
	select {
	case Result := <-Done:
		if Result.Error != nil || Result.Download != BufferBytes || Result.Upload != 0 {
			t.Fatalf("target result = %+v", Result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target did not report completion")
	}
}
