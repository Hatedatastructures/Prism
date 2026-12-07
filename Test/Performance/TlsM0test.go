package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// NewUploadTestClock 只属于一次上传；功能断言不依赖系统时钟粒度。
func NewUploadTestClock(Step time.Duration) func() time.Time {
	Current := time.Unix(0, 0)
	return func() time.Time {
		Current = Current.Add(Step)
		return Current
	}
}

func RunTestUpload(Conn io.ReadWriter, Size int64, Output *Result) error {
	return (UploadOperation{Now: NewUploadTestClock(time.Millisecond)}).Run(Conn, Size, Output)
}

type UploadReadFunc func([]byte) (int, error)

func (Read UploadReadFunc) Read(Data []byte) (int, error) { return Read(Data) }

// UploadTestReader 模拟上传确认读取结果及错误。
type UploadTestReader struct {
	Value byte
	Count int
	Error error
}

func (Reader UploadTestReader) Read(Data []byte) (int, error) {
	if Reader.Count == 1 {
		Data[0] = Reader.Value
	}
	return Reader.Count, Reader.Error
}

// UploadTestStream 记录上传写入并模拟短写、无进展和失败。
type UploadTestStream struct {
	Reader          io.Reader
	Written         bytes.Buffer
	MaxWrite        int
	NoProgressAfter int
	FailureAfter    int
	WriteError      error
}

func (Stream *UploadTestStream) Read(Data []byte) (int, error) {
	return Stream.Reader.Read(Data)
}

func (Stream *UploadTestStream) Write(Data []byte) (int, error) {
	Size := len(Data)
	if Stream.MaxWrite > 0 && Size > Stream.MaxWrite {
		Size = Stream.MaxWrite
	}
	if Stream.NoProgressAfter > 0 {
		Remaining := Stream.NoProgressAfter - Stream.Written.Len()
		if Remaining <= 0 {
			return 0, nil
		}
		if Size > Remaining {
			Size = Remaining
		}
	}
	if Stream.WriteError != nil {
		Remaining := Stream.FailureAfter - Stream.Written.Len()
		if Remaining <= 0 {
			return 0, Stream.WriteError
		}
		if Size >= Remaining {
			Count, _ := Stream.Written.Write(Data[:Remaining])
			return Count, Stream.WriteError
		}
	}
	return Stream.Written.Write(Data[:Size])
}

func TestUploadHandlesShortWrites(t *testing.T) {
	Size := int64(2 * BufferBytes)
	Stream := &UploadTestStream{
		Reader:   bytes.NewReader([]byte{0x5a}),
		MaxWrite: 4093,
	}
	Output := Result{}
	if Error := RunTestUpload(Stream, Size, &Output); Error != nil {
		t.Fatalf("upload failed: %v; elapsed=%g upload=%+v", Error, Output.ElapsedSeconds, Output.Upload)
	}
	t.Logf("upload timing: elapsed=%g ack=%g payload=%g", Output.ElapsedSeconds,
		Output.Upload.AckReceivedSeconds, Output.Upload.PayloadWriteSeconds)
	Written := Stream.Written.Bytes()
	if len(Written) != int(Size)+1 || Written[0] != 0xa5 ||
		!bytes.Equal(Written[1:], make([]byte, int(Size))) {
		t.Fatal("upload did not write exactly the marker followed by the requested zero bytes")
	}
	if Output.Workload != "upload" || Output.BytesPerStream != Size ||
		Output.ControlBytesSent != 1 || Output.UploadBytes != Size ||
		Output.DownloadBytes != 0 || Output.VerifiedBytes != 0 {
		t.Fatalf("unexpected upload byte accounting: %+v", Output)
	}
	if Output.Upload == nil || Output.Upload.AckBytesReceived != 1 ||
		!Output.Upload.AckVerified || Output.Upload.TargetAcknowledgedBytes != Size {
		t.Fatalf("target acknowledgement was not recorded: %+v", Output.Upload)
	}
	if !Output.RemoteEndObserved || Output.TerminalWaitSeconds <= 0 ||
		Output.ElapsedSeconds != Output.Upload.AckReceivedSeconds ||
		Output.ElapsedSeconds <= 0 || Output.AggregateMiBPerSecond <= 0 ||
		Output.Upload.PayloadWriteSeconds <= 0 || Output.Upload.PayloadWriteCompleteSeconds <= 0 ||
		Output.Upload.AckReceivedSeconds < Output.Upload.PayloadWriteCompleteSeconds ||
		Output.Upload.AckWaitSeconds < 0 {
		t.Fatalf("upload timing is incomplete or out of order: %+v", Output.Upload)
	}
}

// UploadAckCase 描述上传确认读取失败用例及预期结果。
type UploadAckCase struct {
	Name     string
	Reader   UploadTestReader
	Expected error
	AckBytes int
}

func CheckUploadAckFailure(t *testing.T, Case UploadAckCase) {
	t.Helper()
	Stream := &UploadTestStream{Reader: Case.Reader}
	Output := Result{}
	Error := RunTestUpload(Stream, BufferBytes, &Output)
	if !errors.Is(Error, Case.Expected) {
		t.Fatalf("error = %v, want %v", Error, Case.Expected)
	}
	if Output.UploadBytes != BufferBytes || Output.Upload == nil ||
		Output.Upload.AckBytesReceived != Case.AckBytes || Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != 0 || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("failed acknowledgement produced a success result: %+v", Output)
	}
	if Case.AckBytes == 1 && Output.Upload.AckReceivedSeconds < Output.Upload.PayloadWriteCompleteSeconds {
		t.Fatalf("acknowledgement time preceded payload completion: %+v", Output.Upload)
	}
}

func TestUploadRejectsInvalidAcknowledgements(t *testing.T) {
	Cases := []UploadAckCase{
		{Name: "wrong ack", Reader: UploadTestReader{Value: 0x59, Count: 1},
			Expected: ClientFailure("upload target acknowledgement mismatch"), AckBytes: 1},
		{Name: "EOF before ack", Reader: UploadTestReader{Error: io.EOF}, Expected: io.EOF},
		{Name: "truncated ack", Reader: UploadTestReader{Error: io.ErrUnexpectedEOF}, Expected: io.ErrUnexpectedEOF},
		{Name: "zero progress", Reader: UploadTestReader{}, Expected: io.ErrNoProgress},
		{Name: "timeout", Reader: UploadTestReader{Error: context.DeadlineExceeded}, Expected: context.DeadlineExceeded},
		{Name: "canceled", Reader: UploadTestReader{Error: context.Canceled}, Expected: context.Canceled},
		{Name: "ack and timeout", Reader: UploadTestReader{Value: 0x5a, Count: 1, Error: context.DeadlineExceeded},
			Expected: context.DeadlineExceeded, AckBytes: 1},
		{Name: "ack and cancellation", Reader: UploadTestReader{Value: 0x5a, Count: 1, Error: context.Canceled},
			Expected: context.Canceled, AckBytes: 1},
		{Name: "ack and truncated TLS", Reader: UploadTestReader{Value: 0x5a, Count: 1, Error: io.ErrUnexpectedEOF},
			Expected: io.ErrUnexpectedEOF, AckBytes: 1},
		{Name: "wrong ack and EOF", Reader: UploadTestReader{Value: 0x59, Count: 1, Error: io.EOF},
			Expected: ClientFailure("upload target acknowledgement mismatch"), AckBytes: 1},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) { CheckUploadAckFailure(t, Case) })
	}
}

func TestUploadAcceptsAckWithEOF(t *testing.T) {
	Stream := &UploadTestStream{Reader: UploadTestReader{Value: 0x5a, Count: 1, Error: io.EOF}}
	Output := Result{}
	if Error := RunTestUpload(Stream, BufferBytes, &Output); Error != nil {
		t.Fatalf("valid ack with EOF failed: %v", Error)
	}
	if !Output.RemoteEndObserved || Output.Upload == nil || !Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != BufferBytes {
		t.Fatalf("valid acknowledgement or EOF was lost: %+v", Output)
	}
}

func TestUploadRejectsNonPositiveElapsed(t *testing.T) {
	Cases := []struct {
		Name string
		Step time.Duration
	}{
		{Name: "zero", Step: 0},
		{Name: "backward", Step: -time.Millisecond},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) {
			Stream := &UploadTestStream{Reader: bytes.NewReader([]byte{0x5a})}
			Output := Result{}
			Operation := UploadOperation{Now: NewUploadTestClock(Case.Step)}
			Error := Operation.Run(Stream, BufferBytes, &Output)
			if !errors.Is(Error, ClientFailure("invalid upload elapsed time")) {
				t.Fatalf("non-positive elapsed time error = %v", Error)
			}
			if Output.Phase != "upload acknowledgement" || Output.Upload == nil ||
				Output.Upload.AckBytesReceived != 1 || Output.Upload.AckVerified ||
				Output.Upload.TargetAcknowledgedBytes != 0 || Output.RemoteEndObserved ||
				Output.ElapsedSeconds > 0 || Output.ElapsedSeconds != Output.Upload.AckReceivedSeconds ||
				Output.AggregateMiBPerSecond != 0 {
				t.Fatalf("invalid elapsed time produced a success result: %+v", Output)
			}
			if (Case.Step == 0 && Output.ElapsedSeconds != 0) ||
				(Case.Step < 0 && Output.ElapsedSeconds >= 0) {
				t.Fatalf("unexpected elapsed time for clock step %v: %g", Case.Step, Output.ElapsedSeconds)
			}
		})
	}
}

func TestUploadPreservesZeroAckElapsed(t *testing.T) {
	Base := time.Unix(0, 0)
	Current := Base
	Output := Result{}
	Operation := UploadOperation{Now: func() time.Time {
		Value := Current
		if Output.Upload != nil && Output.Upload.AckBytesReceived == 1 {
			Current = Current.Add(time.Millisecond)
		}
		return Value
	}}
	Stream := &UploadTestStream{Reader: UploadTestReader{Value: 0x5a, Count: 1, Error: io.EOF}}
	Error := Operation.Run(Stream, BufferBytes, &Output)
	if !errors.Is(Error, ClientFailure("invalid upload elapsed time")) {
		t.Fatalf("zero ACK elapsed time error = %v", Error)
	}
	if !Current.After(Base) || Output.Upload == nil || Output.Upload.AckReceivedSeconds != 0 ||
		Output.ElapsedSeconds != 0 || Output.Upload.AckVerified || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("a later clock value replaced the zero ACK elapsed time: %+v", Output)
	}
}

func TestUploadAcceptsZeroPayloadDuration(t *testing.T) {
	Current := time.Unix(0, 0)
	Operation := UploadOperation{Now: func() time.Time { return Current }}
	Reader := UploadReadFunc(func(Data []byte) (int, error) {
		Current = Current.Add(time.Millisecond)
		Data[0] = 0x5a
		return 1, io.EOF
	})
	Stream := &UploadTestStream{Reader: Reader}
	Output := Result{}
	if Error := Operation.Run(Stream, BufferBytes, &Output); Error != nil {
		t.Fatalf("upload with a zero payload duration failed: %v", Error)
	}
	if Output.Upload == nil || Output.Upload.PayloadWriteSeconds != 0 ||
		Output.Upload.PayloadWriteCompleteSeconds != 0 ||
		Output.ElapsedSeconds != time.Millisecond.Seconds() ||
		Output.Upload.AckReceivedSeconds != Output.ElapsedSeconds || !Output.RemoteEndObserved ||
		!Output.Upload.AckVerified || Output.Upload.TargetAcknowledgedBytes != BufferBytes ||
		Output.AggregateMiBPerSecond <= 0 {
		t.Fatalf("zero payload duration was incorrectly accounted: %+v", Output)
	}
}

func TestUploadRejectsTrailingResponse(t *testing.T) {
	Stream := &UploadTestStream{Reader: bytes.NewReader([]byte{0x5a, 0x23})}
	Output := Result{}
	Error := RunTestUpload(Stream, BufferBytes, &Output)
	if !errors.Is(Error, ClientFailure("unexpected trailing target payload")) {
		t.Fatalf("trailing target data error = %v", Error)
	}
	if Output.Phase != "upload terminal" || Output.TerminalWaitSeconds <= 0 || Output.Upload == nil ||
		Output.Upload.AckReceivedSeconds <= 0 || Output.RemoteEndObserved || Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != 0 || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("trailing response produced a success result: %+v", Output)
	}
}

func TestUploadRejectsTerminalErrors(t *testing.T) {
	Cases := []struct {
		Name  string
		Error error
	}{
		{Name: "timeout", Error: context.DeadlineExceeded},
		{Name: "canceled", Error: context.Canceled},
		{Name: "truncated TLS", Error: io.ErrUnexpectedEOF},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) {
			Reader := io.MultiReader(bytes.NewReader([]byte{0x5a}), UploadTestReader{Error: Case.Error})
			Stream := &UploadTestStream{Reader: Reader}
			Output := Result{}
			Error := RunTestUpload(Stream, BufferBytes, &Output)
			if !errors.Is(Error, Case.Error) {
				t.Fatalf("terminal error = %v, want %v", Error, Case.Error)
			}
			if Output.Phase != "upload terminal" || Output.TerminalWaitSeconds <= 0 ||
				Output.Upload == nil || Output.Upload.AckBytesReceived != 1 || Output.Upload.AckVerified ||
				Output.Upload.TargetAcknowledgedBytes != 0 || Output.RemoteEndObserved ||
				Output.AggregateMiBPerSecond != 0 {
				t.Fatalf("terminal error produced a success result: %+v", Output)
			}
		})
	}
}

// UploadGatedTerminalReader 先交付确认，再等待测试允许结束读取。
type UploadGatedTerminalReader struct {
	AckSent         bool
	TerminalStarted chan struct{}
	AllowEnd        <-chan struct{}
}

func (Reader *UploadGatedTerminalReader) Read(Data []byte) (int, error) {
	if !Reader.AckSent {
		Reader.AckSent = true
		Data[0] = 0x5a
		return 1, nil
	}
	close(Reader.TerminalStarted)
	<-Reader.AllowEnd
	return 0, io.EOF
}

func TestUploadWaitsForTerminalAfterAck(t *testing.T) {
	AllowEnd := make(chan struct{})
	Reader := &UploadGatedTerminalReader{TerminalStarted: make(chan struct{}), AllowEnd: AllowEnd}
	Stream := &UploadTestStream{Reader: Reader}
	Output := Result{}
	Done := make(chan error, 1)
	Released, Collected := false, false
	defer func() {
		if !Released {
			close(AllowEnd)
		}
		if !Collected {
			select {
			case <-Done:
			case <-time.After(10 * time.Second):
				t.Error("upload did not return after releasing terminal")
			}
		}
	}()
	go func() { Done <- RunTestUpload(Stream, BufferBytes, &Output) }()
	select {
	case <-Reader.TerminalStarted:
	case Error := <-Done:
		Collected = true
		t.Fatalf("upload returned before terminal read: %v", Error)
	case <-time.After(10 * time.Second):
		t.Fatal("upload did not start terminal read")
	}
	select {
	case Error := <-Done:
		Collected = true
		t.Fatalf("upload returned before terminal EOF: %v", Error)
	default:
	}
	if Output.Phase != "upload terminal" || Output.Upload == nil || Output.Upload.AckBytesReceived != 1 ||
		Output.Upload.AckVerified || Output.Upload.TargetAcknowledgedBytes != 0 || Output.RemoteEndObserved ||
		Output.ElapsedSeconds <= 0 || Output.ElapsedSeconds != Output.Upload.AckReceivedSeconds {
		t.Fatalf("upload confirmed before terminal EOF: %+v", Output)
	}
	AckElapsed := Output.ElapsedSeconds
	close(AllowEnd)
	Released = true
	Error := WaitUploadResult(t, Done)
	Collected = true
	if Error != nil {
		t.Fatalf("upload failed after terminal EOF: %v", Error)
	}
	if !Output.RemoteEndObserved || !Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != BufferBytes || Output.TerminalWaitSeconds <= 0 ||
		Output.ElapsedSeconds != AckElapsed {
		t.Fatalf("terminal completion or ACK timing was lost: %+v", Output)
	}
}

// UploadWriteFailureCase 描述上传写入失败位置及预期字节数。
type UploadWriteFailureCase struct {
	Name         string
	FailureAfter int
	WriteError   error
	MarkerBytes  int
	PayloadBytes int64
}

func CheckUploadWriteFailure(t *testing.T, Case UploadWriteFailureCase) {
	t.Helper()
	Stream := &UploadTestStream{Reader: UploadTestReader{Value: 0x5a, Count: 1},
		FailureAfter: Case.FailureAfter, WriteError: Case.WriteError}
	Output := Result{}
	Error := RunTestUpload(Stream, BufferBytes, &Output)
	if !errors.Is(Error, Case.WriteError) {
		t.Fatalf("error = %v, want %v", Error, Case.WriteError)
	}
	if Output.ControlBytesSent != Case.MarkerBytes || Output.UploadBytes != Case.PayloadBytes ||
		Output.Upload == nil || Output.Upload.AckBytesReceived != 0 || Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != 0 || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("partial write was incorrectly accounted or accepted: %+v", Output)
	}
}

func TestUploadPreservesPartialWriteErrors(t *testing.T) {
	Cases := []UploadWriteFailureCase{
		{Name: "marker accepted with cancellation", FailureAfter: 1, WriteError: context.Canceled, MarkerBytes: 1},
		{Name: "partial payload with error", FailureAfter: 1 + 123, WriteError: io.ErrClosedPipe,
			MarkerBytes: 1, PayloadBytes: 123},
		{Name: "partial payload with timeout", FailureAfter: 1 + 456, WriteError: context.DeadlineExceeded,
			MarkerBytes: 1, PayloadBytes: 456},
		{Name: "full payload with cancellation", FailureAfter: 1 + BufferBytes, WriteError: context.Canceled,
			MarkerBytes: 1, PayloadBytes: BufferBytes},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) { CheckUploadWriteFailure(t, Case) })
	}
}

// UploadNoProgressStream 模拟读取结束且写入没有进展的流。
type UploadNoProgressStream struct{}

func (UploadNoProgressStream) Read([]byte) (int, error)  { return 0, io.EOF }
func (UploadNoProgressStream) Write([]byte) (int, error) { return 0, nil }

func TestUploadRejectsZeroWriteProgressAndInvalidSize(t *testing.T) {
	Output := Result{}
	if Error := RunTestUpload(UploadNoProgressStream{}, BufferBytes, &Output); !errors.Is(Error, io.ErrNoProgress) {
		t.Fatalf("zero write progress error = %v", Error)
	}
	if Output.ControlBytesSent != 0 || Output.UploadBytes != 0 || Output.Upload.AckVerified {
		t.Fatalf("zero write progress produced a success result: %+v", Output)
	}
	Partial := &UploadTestStream{Reader: UploadTestReader{Value: 0x5a, Count: 1}, NoProgressAfter: 1 + 123}
	if Error := RunTestUpload(Partial, BufferBytes, &Output); !errors.Is(Error, io.ErrNoProgress) {
		t.Fatalf("partial payload followed by zero progress error = %v", Error)
	}
	if Output.ControlBytesSent != 1 || Output.UploadBytes != 123 || Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != 0 || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("partial payload followed by zero progress was incorrectly accepted: %+v", Output)
	}
	Stream := &UploadTestStream{Reader: UploadTestReader{Value: 0x5a, Count: 1}}
	if Error := RunTestUpload(Stream, BufferBytes-1, &Output); Error == nil || Stream.Written.Len() != 0 {
		t.Fatalf("invalid payload size was accepted or written: %v", Error)
	}
}

func TestWorkloadValidation(t *testing.T) {
	Base := Options{Protocol: "trojan", ProxyPort: 1, TargetPort: 2, ServerName: "tls.m0.invalid",
		Timeout: time.Second, SingleBytes: BufferBytes}
	Cases := []struct {
		Name      string
		Protocol  string
		Workload  string
		WantError bool
	}{
		{Name: "existing default", Protocol: "trojan"},
		{Name: "trojan download", Protocol: "trojan", Workload: "single"},
		{Name: "vless download", Protocol: "vless", Workload: "single"},
		{Name: "anytls download", Protocol: "anytls", Workload: "single"},
		{Name: "trojan upload", Protocol: "trojan", Workload: "upload"},
		{Name: "vless upload unsupported", Protocol: "vless", Workload: "upload", WantError: true},
		{Name: "anytls upload unsupported", Protocol: "anytls", Workload: "upload", WantError: true},
		{Name: "unknown workload", Protocol: "trojan", Workload: "other", WantError: true},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) {
			Value := Base
			Value.Protocol, Value.Workload = Case.Protocol, Case.Workload
			Error := Validate(Value)
			if (Error != nil) != Case.WantError {
				t.Fatalf("validation error = %v, want error %v", Error, Case.WantError)
			}
		})
	}
}

func TestSingleResultOmitsUploadDetails(t *testing.T) {
	Data, Error := json.Marshal(Result{Workload: "single"})
	if Error != nil {
		t.Fatal(Error)
	}
	if bytes.Contains(Data, []byte(`"upload":`)) {
		t.Fatalf("existing download result contains upload details: %s", Data)
	}
}

// UploadObservedConn 包装连接并通知测试读取已经开始。
type UploadObservedConn struct {
	net.Conn
	ReadStarted chan struct{}
	Once        sync.Once
}

func (Conn *UploadObservedConn) Read(Data []byte) (int, error) {
	Conn.Once.Do(func() { close(Conn.ReadStarted) })
	return Conn.Conn.Read(Data)
}

func CheckUploadTarget(Reader io.Reader, Size int) error {
	var Marker [1]byte
	if _, Error := io.ReadFull(Reader, Marker[:]); Error != nil {
		return Error
	}
	if Marker[0] != 0xa5 {
		return errors.New("unexpected target marker")
	}
	Data := make([]byte, Size)
	if _, Error := io.ReadFull(Reader, Data); Error != nil {
		return Error
	}
	if !bytes.Equal(Data, make([]byte, Size)) {
		return errors.New("unexpected target payload")
	}
	return nil
}

func WaitUploadResult(t *testing.T, Done <-chan error) error {
	t.Helper()
	select {
	case Error := <-Done:
		return Error
	case <-time.After(10 * time.Second):
		t.Fatal("upload test exceeded its deadline")
		return nil
	}
}

// WaitingUploadTarget 接收上传载荷并等待测试允许发送确认。
type WaitingUploadTarget struct {
	Conn            net.Conn
	PayloadReceived chan<- struct{}
	AllowAck        <-chan struct{}
	Done            chan<- error
}

func (Target WaitingUploadTarget) Run() {
	var RunError error
	defer func() {
		CloseError := Target.Conn.Close()
		if RunError == nil {
			RunError = CloseError
		}
		Target.Done <- RunError
	}()
	if Error := CheckUploadTarget(Target.Conn, BufferBytes); Error != nil {
		RunError = Error
		return
	}
	close(Target.PayloadReceived)
	<-Target.AllowAck
	Count, Error := Target.Conn.Write([]byte{0x5a})
	if Error == nil && Count != 1 {
		Error = io.ErrShortWrite
	}
	RunError = Error
}

func TestUploadWaitsForTargetAck(t *testing.T) {
	Client, Target := net.Pipe()
	defer Client.Close()
	defer Target.Close()
	Deadline := time.Now().Add(10 * time.Second)
	if Error := Client.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	if Error := Target.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	Observed := &UploadObservedConn{Conn: Client, ReadStarted: make(chan struct{})}
	PayloadReceived := make(chan struct{})
	AllowAck := make(chan struct{})
	Released := false
	defer func() {
		if !Released {
			close(AllowAck)
		}
	}()
	TargetDone := make(chan error, 1)
	Probe := WaitingUploadTarget{Conn: Target, PayloadReceived: PayloadReceived, AllowAck: AllowAck, Done: TargetDone}
	go Probe.Run()
	Output := Result{}
	ClientDone := make(chan error, 1)
	go func() { ClientDone <- RunTestUpload(Observed, BufferBytes, &Output) }()
	select {
	case <-PayloadReceived:
	case Error := <-TargetDone:
		t.Fatalf("target rejected upload: %v", Error)
	case <-time.After(10 * time.Second):
		t.Fatal("target did not receive the payload")
	}
	select {
	case <-Observed.ReadStarted:
	case Error := <-ClientDone:
		t.Fatalf("client returned before waiting for ack: %v", Error)
	case <-time.After(10 * time.Second):
		t.Fatal("client did not wait for the acknowledgement")
	}
	select {
	case Error := <-ClientDone:
		t.Fatalf("client returned before the target sent ack: %v", Error)
	default:
	}
	close(AllowAck)
	Released = true
	if Error := WaitUploadResult(t, ClientDone); Error != nil {
		t.Fatalf("client failed after ack: %v", Error)
	}
	if Error := WaitUploadResult(t, TargetDone); Error != nil {
		t.Fatalf("target failed: %v", Error)
	}
	if Output.Upload == nil || !Output.Upload.AckVerified || Output.Upload.TargetAcknowledgedBytes != BufferBytes {
		t.Fatalf("client did not record verified acknowledgement: %+v", Output)
	}
}

func TestUploadReadDeadlineDoesNotConfirmPayload(t *testing.T) {
	Client, Target := net.Pipe()
	defer Client.Close()
	defer Target.Close()
	Deadline := time.Now().Add(10 * time.Second)
	if Error := Client.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	if Error := Target.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	Observed := &UploadObservedConn{Conn: Client, ReadStarted: make(chan struct{})}
	TargetDone := make(chan error, 1)
	go func() { TargetDone <- CheckUploadTarget(Target, BufferBytes) }()
	Output := Result{}
	ClientDone := make(chan error, 1)
	go func() { ClientDone <- RunTestUpload(Observed, BufferBytes, &Output) }()
	if Error := WaitUploadResult(t, TargetDone); Error != nil {
		t.Fatalf("target failed to receive payload: %v", Error)
	}
	select {
	case <-Observed.ReadStarted:
	case Error := <-ClientDone:
		t.Fatalf("client returned before the read deadline: %v", Error)
	case <-time.After(10 * time.Second):
		t.Fatal("client did not begin waiting for the acknowledgement")
	}
	if Error := Client.SetReadDeadline(time.Now()); Error != nil {
		t.Fatal(Error)
	}
	Error := WaitUploadResult(t, ClientDone)
	var NetworkError net.Error
	if !errors.As(Error, &NetworkError) || !NetworkError.Timeout() {
		t.Fatalf("expected a read timeout, got %v", Error)
	}
	if Output.UploadBytes != BufferBytes || Output.Upload == nil || Output.Upload.AckBytesReceived != 0 ||
		Output.Upload.AckVerified || Output.Upload.TargetAcknowledgedBytes != 0 || Output.AggregateMiBPerSecond != 0 {
		t.Fatalf("read timeout incorrectly confirmed the upload: %+v", Output)
	}
}

// TrojanUploadTarget 通过 TLS 验证 Trojan 上传请求并报告结果。
type TrojanUploadTarget struct {
	Conn            *tls.Conn
	ExpectedRequest []byte
	Done            chan<- error
}

func (Target TrojanUploadTarget) Run() {
	var RunError error
	defer func() {
		CloseError := Target.Conn.Close()
		if RunError == nil {
			RunError = CloseError
		}
		Target.Done <- RunError
	}()
	RequestData := make([]byte, len(Target.ExpectedRequest))
	if _, Error := io.ReadFull(Target.Conn, RequestData); Error != nil {
		RunError = Error
		return
	}
	if !bytes.Equal(RequestData, Target.ExpectedRequest) {
		RunError = errors.New("unexpected Trojan request")
		return
	}
	if Error := CheckUploadTarget(Target.Conn, BufferBytes); Error != nil {
		RunError = Error
		return
	}
	Count, Error := Target.Conn.Write([]byte{0x5a})
	if Error == nil && Count != 1 {
		Error = io.ErrShortWrite
	}
	RunError = Error
}

func TestTrojanUploadOverTLS(t *testing.T) {
	Key, Error := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if Error != nil {
		t.Fatal(Error)
	}
	Now := time.Now()
	Template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: Now.Add(-time.Minute),
		NotAfter: Now.Add(time.Hour), DNSNames: []string{"tls.m0.invalid"}, IsCA: true,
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
	ClientSocket, ServerSocket := net.Pipe()
	defer ClientSocket.Close()
	defer ServerSocket.Close()
	Deadline := time.Now().Add(10 * time.Second)
	if Error = ClientSocket.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	if Error = ServerSocket.SetDeadline(Deadline); Error != nil {
		t.Fatal(Error)
	}
	Client := tls.Client(ClientSocket, &tls.Config{ServerName: "tls.m0.invalid", RootCAs: Roots,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	Server := tls.Server(ServerSocket, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{Der}, PrivateKey: Key}},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	t.Setenv("PRISM_M0_PASSWORD", "upload-test-password")
	Value := Options{Protocol: "trojan", Workload: "upload", TargetPort: 24680, SingleBytes: BufferBytes}
	Hash := sha256.Sum224([]byte("upload-test-password"))
	ExpectedRequest := append([]byte(hex.EncodeToString(Hash[:])), '\r', '\n', 1, 1, 127, 0, 0, 1,
		byte(Value.TargetPort>>8), byte(Value.TargetPort), '\r', '\n')
	TargetDone := make(chan error, 1)
	Probe := TrojanUploadTarget{Conn: Server, ExpectedRequest: ExpectedRequest, Done: TargetDone}
	go Probe.Run()
	Wire, Error := Request(Value)
	if Error != nil {
		t.Fatal(Error)
	}
	if Error = WriteAll(Client, Wire); Error != nil {
		t.Fatal(Error)
	}
	Output := Result{}
	if Error = RunTestUpload(Client, Value.SingleBytes, &Output); Error != nil {
		t.Fatalf("TLS upload failed: %v", Error)
	}
	if Error = WaitUploadResult(t, TargetDone); Error != nil {
		t.Fatalf("TLS target failed: %v", Error)
	}
	if len(Client.ConnectionState().VerifiedChains) == 0 || Output.Upload == nil ||
		!Output.Upload.AckVerified || !Output.RemoteEndObserved || Output.UploadBytes != BufferBytes {
		t.Fatal("TLS upload did not verify its peer, acknowledgement and terminal EOF")
	}
}
