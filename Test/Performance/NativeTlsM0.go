//go:build ignore

// NativeTlsM0 是独立的单流 TLS 基准客户端；目标端使用 NativeLoopbackM0 的 single 或 upload 协议。
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const DefaultSingleBytes int64 = 1 << 30
const MaxSingleBytes int64 = 64 << 30
const BufferBytes = 64 << 10
const MeasurementWindowBytes int64 = 64 << 20
const AnyStreamID uint32 = 1

const (
	AnyWaste          byte = 0
	AnySyn            byte = 1
	AnyPush           byte = 2
	AnyFin            byte = 3
	AnySettings       byte = 4
	AnyAlert          byte = 5
	AnyUpdatePadding  byte = 6
	AnySynAck         byte = 7
	AnyHeartRequest   byte = 8
	AnyHeartResponse  byte = 9
	AnyServerSettings byte = 10
)

// ClientFailure 只包含本客户端定义的固定文本，避免输出凭据或服务端内容。
type ClientFailure string

func (Value ClientFailure) Error() string { return string(Value) }

// Options 保存原生 TLS 负载的协议、端点与运行选项。
type Options struct {
	Protocol    string
	Workload    string
	ProxyPort   int
	TargetPort  int
	ServerName  string
	CAFile      string
	Timeout     time.Duration
	SingleBytes int64
}

// Result 汇总原生 TLS 负载的阶段、传输量和错误。
type Result struct {
	Status                string        `json:"status"`
	Error                 string        `json:"error,omitempty"`
	Phase                 string        `json:"phase"`
	Role                  string        `json:"role"`
	Protocol              string        `json:"protocol,omitempty"`
	Workload              string        `json:"workload"`
	Pid                   int           `json:"pid"`
	Streams               int           `json:"streams"`
	BytesPerStream        int64         `json:"bytesPerStream"`
	UploadBytes           int64         `json:"uploadBytes"`
	DownloadBytes         int64         `json:"downloadBytes"`
	VerifiedBytes         int64         `json:"verifiedBytes"`
	ControlBytesSent      int           `json:"controlBytesSent"`
	ElapsedSeconds        float64       `json:"elapsedSeconds,omitempty"`
	TerminalWaitSeconds   float64       `json:"terminalWaitSeconds,omitempty"`
	RemoteEndObserved     bool          `json:"remoteEndObserved"`
	TlsVerified           bool          `json:"tlsVerified"`
	TlsVersion            string        `json:"tlsVersion,omitempty"`
	TlsCipher             string        `json:"tlsCipher,omitempty"`
	AggregateMiBPerSecond float64       `json:"aggregateMiBPerSecond,omitempty"`
	TcpConnectSeconds     float64       `json:"tcpConnectSeconds,omitempty"`
	TlsHandshakeSeconds   float64       `json:"tlsHandshakeSeconds,omitempty"`
	ProtocolSetupSeconds  float64       `json:"protocolSetupSeconds,omitempty"`
	FirstBlockSeconds     float64       `json:"firstBlockSeconds,omitempty"`
	WindowBytes           int64         `json:"windowBytes"`
	WindowSeconds         []float64     `json:"windowSeconds,omitempty"`
	Upload                *UploadResult `json:"upload,omitempty"`
}

// UploadResult 区分本地写入和目标确认；ack 只表示目标按自身契约检查了前 N 个零字节。
// 这不证明字节的原始顺序、没有尾随字节，或目标检测到了最后一次底层读取的错误。
type UploadResult struct {
	AckBytesReceived            int     `json:"ackBytesReceived"`
	AckVerified                 bool    `json:"ackVerified"`
	TargetAcknowledgedBytes     int64   `json:"targetAcknowledgedBytes"`
	PayloadWriteSeconds         float64 `json:"payloadWriteSeconds"`
	PayloadWriteCompleteSeconds float64 `json:"payloadWriteCompleteSeconds"`
	AckWaitSeconds              float64 `json:"ackWaitSeconds"`
	AckReceivedSeconds          float64 `json:"ackReceivedSeconds"`
}

// AnyFrame 保存一帧 AnyTLS 的类型、流编号和载荷。
type AnyFrame struct {
	Kind     byte
	StreamID uint32
	Payload  []byte
}

// AnyReader 将一个 AnyTLS 流的数据帧还原为字节流，并处理必要的会话控制帧。
type AnyReader struct {
	Conn        *tls.Conn
	Remaining   int
	Pending     error
	Settings    bool
	SynAck      bool
	FinObserved bool
}

func SafeError(Error error) string {
	var Failure ClientFailure
	if errors.As(Error, &Failure) {
		return string(Failure)
	}
	var CertificateError *tls.CertificateVerificationError
	if errors.As(Error, &CertificateError) {
		return "TLS certificate verification failed"
	}
	var NetworkError net.Error
	if errors.As(Error, &NetworkError) && NetworkError.Timeout() {
		return "operation timed out"
	}
	if errors.Is(Error, io.EOF) || errors.Is(Error, io.ErrUnexpectedEOF) {
		return "unexpected end of stream"
	}
	return "I/O or TLS operation failed"
}

func WriteAll(Writer io.Writer, Data []byte) error {
	for len(Data) != 0 {
		Count, Error := Writer.Write(Data)
		if Count < 0 || Count > len(Data) {
			return io.ErrShortWrite
		}
		Data = Data[Count:]
		if Error != nil {
			return Error
		}
		if Count == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func WriteAnyFrame(Writer io.Writer, Frame AnyFrame) error {
	if len(Frame.Payload) > 65535 {
		return ClientFailure("AnyTLS frame too large")
	}
	Wire := make([]byte, 7+len(Frame.Payload))
	Wire[0] = Frame.Kind
	binary.BigEndian.PutUint32(Wire[1:5], Frame.StreamID)
	binary.BigEndian.PutUint16(Wire[5:7], uint16(len(Frame.Payload)))
	copy(Wire[7:], Frame.Payload)
	return WriteAll(Writer, Wire)
}

func ParseUUID(Text string) ([]byte, error) {
	if len(Text) == 36 {
		if Text[8] != '-' || Text[13] != '-' || Text[18] != '-' || Text[23] != '-' {
			return nil, ClientFailure("VLESS UUID unavailable or invalid")
		}
		Text = strings.ReplaceAll(Text, "-", "")
	}
	if len(Text) != 32 {
		return nil, ClientFailure("VLESS UUID unavailable or invalid")
	}
	Uuid, Error := hex.DecodeString(Text)
	if Error != nil || len(Uuid) != 16 {
		return nil, ClientFailure("VLESS UUID unavailable or invalid")
	}
	return Uuid, nil
}

func Request(Value Options) ([]byte, error) {
	Port := []byte{byte(Value.TargetPort >> 8), byte(Value.TargetPort)}
	Address := []byte{1, 127, 0, 0, 1}
	if Value.Protocol == "vless" {
		Uuid, Error := ParseUUID(os.Getenv("PRISM_M0_UUID"))
		if Error != nil {
			return nil, Error
		}
		Wire := append([]byte{0}, Uuid...)
		Wire = append(Wire, 0, 1)
		Wire = append(Wire, Port...)
		return append(Wire, Address...), nil
	}
	Password, Present := os.LookupEnv("PRISM_M0_PASSWORD")
	if !Present || len(Password) == 0 || len(Password) > 4096 {
		return nil, ClientFailure("password unavailable or invalid")
	}
	if Value.Protocol == "trojan" {
		Hash := sha256.Sum224([]byte(Password))
		Wire := []byte(hex.EncodeToString(Hash[:]))
		Wire = append(Wire, '\r', '\n', 1)
		Wire = append(Wire, Address...)
		Wire = append(Wire, Port...)
		return append(Wire, '\r', '\n'), nil
	}
	Hash := sha256.Sum256([]byte(Password))
	return append(Hash[:], 0, 0), nil
}

func TlsOptions(Value Options) (*tls.Config, error) {
	Config := &tls.Config{ServerName: Value.ServerName, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	if Value.CAFile == "" {
		return Config, nil
	}
	Pem, Error := os.ReadFile(Value.CAFile)
	if Error != nil {
		return nil, ClientFailure("cannot read CA file")
	}
	Pool := x509.NewCertPool()
	if !Pool.AppendCertsFromPEM(Pem) {
		return nil, ClientFailure("CA file contains no usable certificates")
	}
	Config.RootCAs = Pool
	return Config, nil
}

func Connect(Value Options, Config *tls.Config, Output *Result) (*tls.Conn, error) {
	Deadline := time.Now().Add(Value.Timeout)
	Dialer := net.Dialer{Deadline: Deadline}
	Address := net.JoinHostPort("127.0.0.1", strconv.Itoa(Value.ProxyPort))
	Started := time.Now()
	Raw, Error := Dialer.Dial("tcp4", Address)
	Output.TcpConnectSeconds = time.Since(Started).Seconds()
	if Error != nil {
		return nil, Error
	}
	if Error = Raw.SetDeadline(Deadline); Error != nil {
		Raw.Close()
		return nil, Error
	}
	Conn := tls.Client(Raw, Config)
	Started = time.Now()
	Error = Conn.Handshake()
	Output.TlsHandshakeSeconds = time.Since(Started).Seconds()
	if Error != nil {
		Conn.Close()
		return nil, Error
	}
	if len(Conn.ConnectionState().VerifiedChains) == 0 {
		Conn.Close()
		return nil, ClientFailure("TLS certificate verification unavailable")
	}
	return Conn, nil
}

func SetupAny(Conn *tls.Conn, Value Options) error {
	Settings := []byte("v=2\nclient=prism-native-m0\n")
	if Error := WriteAnyFrame(Conn, AnyFrame{Kind: AnySettings, Payload: Settings}); Error != nil {
		return Error
	}
	if Error := WriteAnyFrame(Conn, AnyFrame{Kind: AnySyn, StreamID: AnyStreamID}); Error != nil {
		return Error
	}
	Target := []byte{1, 127, 0, 0, 1, byte(Value.TargetPort >> 8), byte(Value.TargetPort)}
	return WriteAnyFrame(Conn, AnyFrame{Kind: AnyPush, StreamID: AnyStreamID, Payload: Target})
}

func VersionTwo(Data []byte) bool {
	Found := false
	for _, Line := range strings.Split(string(Data), "\n") {
		if strings.HasPrefix(Line, "v=") {
			if Found || Line != "v=2" {
				return false
			}
			Found = true
		}
	}
	return Found
}

func UnexpectedEnd(Error error) error {
	if errors.Is(Error, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return Error
}

func (Reader *AnyReader) ReadControl(Kind byte, StreamID uint32, Size int) error {
	if Kind == AnyAlert {
		return ClientFailure("AnyTLS server reported an alert")
	}
	if Kind == AnyWaste || Kind == AnyUpdatePadding {
		if Kind == AnyUpdatePadding && StreamID != 0 {
			return ClientFailure("invalid AnyTLS padding control frame")
		}
		_, Error := io.CopyN(io.Discard, Reader.Conn, int64(Size))
		return UnexpectedEnd(Error)
	}
	if Kind == AnyServerSettings {
		if StreamID != 0 || Reader.Settings {
			return ClientFailure("invalid AnyTLS server settings")
		}
		Data := make([]byte, Size)
		if _, Error := io.ReadFull(Reader.Conn, Data); Error != nil {
			return UnexpectedEnd(Error)
		}
		if !VersionTwo(Data) {
			return ClientFailure("unsupported AnyTLS server version")
		}
		Reader.Settings = true
		return nil
	}
	if Kind == AnySynAck {
		if StreamID != AnyStreamID || Size != 0 || !Reader.Settings || Reader.SynAck {
			return ClientFailure("AnyTLS stream was rejected or its acknowledgement was invalid")
		}
		Reader.SynAck = true
		return nil
	}
	if Kind == AnyHeartRequest && Size == 0 {
		return WriteAnyFrame(Reader.Conn, AnyFrame{Kind: AnyHeartResponse, StreamID: StreamID})
	}
	if Kind == AnyHeartResponse && Size == 0 {
		return nil
	}
	return ClientFailure("unexpected AnyTLS control frame")
}

func (Reader *AnyReader) Read(Data []byte) (int, error) {
	if len(Data) == 0 {
		return 0, nil
	}
	for {
		if Reader.Pending != nil {
			return 0, Reader.Pending
		}
		if Reader.FinObserved {
			return 0, io.EOF
		}
		if Reader.Remaining > 0 {
			Size := len(Data)
			if Size > Reader.Remaining {
				Size = Reader.Remaining
			}
			Count, Error := Reader.Conn.Read(Data[:Size])
			Reader.Remaining -= Count
			if Error != nil && Count > 0 {
				Reader.Pending = UnexpectedEnd(Error)
				return Count, nil
			}
			return Count, UnexpectedEnd(Error)
		}
		var Header [7]byte
		if _, Error := io.ReadFull(Reader.Conn, Header[:]); Error != nil {
			return 0, UnexpectedEnd(Error)
		}
		Kind := Header[0]
		StreamID := binary.BigEndian.Uint32(Header[1:5])
		Size := int(binary.BigEndian.Uint16(Header[5:7]))
		if Kind == AnyPush || Kind == AnyFin {
			if StreamID != AnyStreamID || !Reader.Settings || !Reader.SynAck {
				return 0, ClientFailure("invalid AnyTLS stream frame")
			}
			if Kind == AnyFin {
				if Size != 0 {
					return 0, ClientFailure("invalid AnyTLS FIN frame")
				}
				Reader.FinObserved = true
				return 0, io.EOF
			}
			Reader.Remaining = Size
			continue
		}
		if Error := Reader.ReadControl(Kind, StreamID, Size); Error != nil {
			return 0, Error
		}
	}
}

func ReadVlessResponse(Reader io.Reader) error {
	var Header [2]byte
	if _, Error := io.ReadFull(Reader, Header[:]); Error != nil {
		return Error
	}
	if Header != [2]byte{0, 0} {
		return ClientFailure("invalid VLESS response header")
	}
	return nil
}

func ReceiveZeros(Reader io.Reader, Output *Result, Started time.Time) error {
	Buffer := make([]byte, BufferBytes)
	Zeros := make([]byte, BufferBytes)
	WindowStarted := time.Now()
	WindowEnd := MeasurementWindowBytes
	Output.WindowBytes = MeasurementWindowBytes
	for Output.DownloadBytes < Output.BytesPerStream {
		Size := int64(len(Buffer))
		if Left := Output.BytesPerStream - Output.DownloadBytes; Left < Size {
			Size = Left
		}
		Count, Error := io.ReadFull(Reader, Buffer[:int(Size)])
		Output.DownloadBytes += int64(Count)
		if !bytes.Equal(Buffer[:Count], Zeros[:Count]) {
			for Index, Value := range Buffer[:Count] {
				if Value != 0 {
					Output.VerifiedBytes += int64(Index)
					return ClientFailure("target payload mismatch")
				}
			}
		}
		Output.VerifiedBytes += int64(Count)
		if Output.FirstBlockSeconds == 0 && Count > 0 {
			Output.FirstBlockSeconds = time.Since(Started).Seconds()
		}
		if Output.DownloadBytes >= WindowEnd {
			Now := time.Now()
			Output.WindowSeconds = append(Output.WindowSeconds, Now.Sub(WindowStarted).Seconds())
			WindowStarted = Now
			WindowEnd += MeasurementWindowBytes
		}
		if Error != nil {
			return Error
		}
	}
	return nil
}

func RequireEnd(Reader io.Reader) error {
	var Extra [1]byte
	Count, Error := io.ReadFull(Reader, Extra[:])
	if Count != 0 {
		return ClientFailure("unexpected trailing target payload")
	}
	if errors.Is(Error, io.EOF) {
		return nil
	}
	if Error == nil {
		return io.ErrNoProgress
	}
	return Error
}

// WriteUploadBytes 在失败时也返回 Writer 已接受的有效字节数。
func WriteUploadBytes(Writer io.Writer, Data []byte) (int, error) {
	Total := 0
	for len(Data) != 0 {
		Count, Error := Writer.Write(Data)
		if Count < 0 || Count > len(Data) {
			return Total, io.ErrShortWrite
		}
		Total += Count
		Data = Data[Count:]
		if Error != nil {
			return Total, Error
		}
		if Count == 0 {
			return Total, io.ErrNoProgress
		}
	}
	return Total, nil
}

// UploadOperation 将时钟限制在单次上传内；正式入口始终使用 time.Now。
type UploadOperation struct {
	Now func() time.Time
}

// SendPayload 发送目标端约定的全零字节，不将本地写入当作目标校验。
func (Operation UploadOperation) SendPayload(Writer io.Writer, Size int64, Output *Result) error {
	Started := Operation.Now()
	defer func() { Output.Upload.PayloadWriteSeconds = Operation.Now().Sub(Started).Seconds() }()
	Buffer := make([]byte, BufferBytes)
	for Output.UploadBytes < Size {
		Chunk := int64(len(Buffer))
		if Remaining := Size - Output.UploadBytes; Remaining < Chunk {
			Chunk = Remaining
		}
		Count, Error := WriteUploadBytes(Writer, Buffer[:int(Chunk)])
		Output.UploadBytes += int64(Count)
		if Error != nil {
			return Error
		}
	}
	return nil
}

// Upload 是使用真实时钟的正式入口。
func Upload(Conn io.ReadWriter, Size int64, Output *Result) error {
	return (UploadOperation{Now: time.Now}).Run(Conn, Size, Output)
}

// Run 完成 marker、payload 和目标确认；计时从 marker 开始，到有效 ack 结束。
func (Operation UploadOperation) Run(Conn io.ReadWriter, Size int64, Output *Result) error {
	Started := Operation.Now()
	Output.Workload = "upload"
	Output.BytesPerStream = Size
	Output.UploadBytes = 0
	Output.DownloadBytes = 0
	Output.VerifiedBytes = 0
	Output.ControlBytesSent = 0
	Output.RemoteEndObserved = false
	Output.ElapsedSeconds = 0
	Output.AggregateMiBPerSecond = 0
	Output.Upload = &UploadResult{}
	HasAckElapsed := false
	defer func() {
		if !HasAckElapsed && Output.ElapsedSeconds == 0 {
			Output.ElapsedSeconds = Operation.Now().Sub(Started).Seconds()
		}
	}()
	if Size < BufferBytes || Size > MaxSingleBytes || Size%BufferBytes != 0 {
		return ClientFailure("single bytes must be a 64 KiB multiple from 64 KiB through 64 GiB")
	}

	Output.Phase = "marker"
	Count, Error := WriteUploadBytes(Conn, []byte{0xa5})
	Output.ControlBytesSent = Count
	if Error != nil {
		return Error
	}
	Output.Phase = "upload"
	if Error = Operation.SendPayload(Conn, Size, Output); Error != nil {
		return Error
	}
	Output.Upload.PayloadWriteCompleteSeconds = Operation.Now().Sub(Started).Seconds()
	Output.Phase = "upload acknowledgement"
	AckStarted := Operation.Now()
	var Ack [1]byte
	Count, Error = Conn.Read(Ack[:])
	Output.Upload.AckWaitSeconds = Operation.Now().Sub(AckStarted).Seconds()
	if Count < 0 || Count > len(Ack) {
		return ClientFailure("invalid upload acknowledgement read count")
	}
	Output.Upload.AckBytesReceived = Count
	if Count != 0 {
		Output.Upload.AckReceivedSeconds = Operation.Now().Sub(Started).Seconds()
	}
	if Error != nil && !errors.Is(Error, io.EOF) {
		return Error
	}
	if Count == 0 {
		if Error != nil {
			return Error
		}
		return io.ErrNoProgress
	}
	if Ack[0] != 0x5a {
		return ClientFailure("upload target acknowledgement mismatch")
	}
	HasAckElapsed = true
	Output.ElapsedSeconds = Output.Upload.AckReceivedSeconds
	if Output.ElapsedSeconds <= 0 {
		return ClientFailure("invalid upload elapsed time")
	}
	Output.Phase = "upload terminal"
	if !errors.Is(Error, io.EOF) {
		TerminalStarted := Operation.Now()
		Error = RequireEnd(Conn)
		Output.TerminalWaitSeconds = Operation.Now().Sub(TerminalStarted).Seconds()
		if Error != nil {
			return Error
		}
	}
	Output.RemoteEndObserved = true
	Output.Upload.AckVerified = true
	Output.Upload.TargetAcknowledgedBytes = Output.UploadBytes
	Output.AggregateMiBPerSecond = float64(Output.UploadBytes) / (1 << 20) / Output.ElapsedSeconds
	return nil
}

func Validate(Value Options) error {
	if Value.Protocol != "trojan" && Value.Protocol != "vless" && Value.Protocol != "anytls" {
		return ClientFailure("protocol must be trojan, vless or anytls")
	}
	if Value.Workload != "" && Value.Workload != "single" && Value.Workload != "upload" {
		return ClientFailure("workload must be single or upload")
	}
	if Value.Workload == "upload" && Value.Protocol != "trojan" {
		return ClientFailure("upload workload requires trojan")
	}
	if Value.ProxyPort < 1 || Value.ProxyPort > 65535 || Value.TargetPort < 1 || Value.TargetPort > 65535 {
		return ClientFailure("invalid loopback port")
	}
	if Value.ServerName == "" || strings.TrimSpace(Value.ServerName) != Value.ServerName {
		return ClientFailure("server name is required")
	}
	if Value.SingleBytes < BufferBytes || Value.SingleBytes > MaxSingleBytes || Value.SingleBytes%BufferBytes != 0 {
		return ClientFailure("single bytes must be a 64 KiB multiple from 64 KiB through 64 GiB")
	}
	if Value.Timeout <= 0 || Value.Timeout > 24*time.Hour {
		return ClientFailure("timeout must be greater than zero and at most 24 hours")
	}
	return nil
}

func Transfer(Conn *tls.Conn, Value Options, Output *Result) error {
	if Value.Workload == "upload" {
		return Upload(Conn, Value.SingleBytes, Output)
	}
	Started := time.Now()
	defer func() {
		if Output.ElapsedSeconds == 0 {
			Output.ElapsedSeconds = time.Since(Started).Seconds()
		}
	}()
	Output.Phase = "marker"
	var Error error
	if Value.Protocol == "anytls" {
		Error = WriteAnyFrame(Conn, AnyFrame{Kind: AnyPush, StreamID: AnyStreamID, Payload: []byte{0xa5}})
	} else {
		Error = WriteAll(Conn, []byte{0xa5})
	}
	if Error != nil {
		return Error
	}
	Output.ControlBytesSent = 1
	Output.Phase = "response"
	var Reader io.Reader = Conn
	var Any *AnyReader
	if Value.Protocol == "vless" {
		if Error = ReadVlessResponse(Conn); Error != nil {
			return Error
		}
	} else if Value.Protocol == "anytls" {
		Any = &AnyReader{Conn: Conn}
		Reader = Any
	}
	Output.Phase = "payload"
	Error = ReceiveZeros(Reader, Output, Started)
	Output.ElapsedSeconds = time.Since(Started).Seconds()
	if Error != nil {
		return Error
	}
	Output.AggregateMiBPerSecond = float64(Output.DownloadBytes) / (1 << 20) / Output.ElapsedSeconds
	Output.Phase = "terminal"
	TerminalStarted := time.Now()
	Error = RequireEnd(Reader)
	Output.TerminalWaitSeconds = time.Since(TerminalStarted).Seconds()
	if Error != nil {
		return Error
	}
	Output.RemoteEndObserved = true
	if Any != nil {
		if !Any.FinObserved {
			return ClientFailure("AnyTLS stream ended without FIN")
		}
		return WriteAnyFrame(Conn, AnyFrame{Kind: AnyFin, StreamID: AnyStreamID})
	}
	return nil
}

func Run(Value Options, Output *Result) error {
	if Value.Workload == "" {
		Value.Workload = "single"
	}
	Output.Workload = Value.Workload
	if Error := Validate(Value); Error != nil {
		return Error
	}
	Output.Protocol = Value.Protocol
	Wire, Error := Request(Value)
	if Error != nil {
		return Error
	}
	Config, Error := TlsOptions(Value)
	if Error != nil {
		return Error
	}
	Output.Phase = "connect and TLS"
	Conn, Error := Connect(Value, Config, Output)
	if Error != nil {
		return Error
	}
	defer Conn.Close()
	State := Conn.ConnectionState()
	Output.TlsVerified = true
	Output.TlsVersion = tls.VersionName(State.Version)
	Output.TlsCipher = tls.CipherSuiteName(State.CipherSuite)
	Output.Phase = "protocol setup"
	SetupStarted := time.Now()
	if Error = WriteAll(Conn, Wire); Error != nil {
		return Error
	}
	if Value.Protocol == "anytls" {
		if Error = SetupAny(Conn, Value); Error != nil {
			return Error
		}
	}
	Output.ProtocolSetupSeconds = time.Since(SetupStarted).Seconds()
	return Transfer(Conn, Value, Output)
}

func main() {
	Value := Options{}
	flag.StringVar(&Value.Protocol, "protocol", "", "trojan, vless or anytls")
	flag.StringVar(&Value.Workload, "workload", "single", "single/download or upload (trojan only)")
	flag.IntVar(&Value.ProxyPort, "proxy-port", 0, "proxy port on 127.0.0.1")
	flag.IntVar(&Value.TargetPort, "target-port", 0, "target port on 127.0.0.1")
	flag.StringVar(&Value.ServerName, "server-name", "", "TLS certificate name and DNS SNI")
	flag.StringVar(&Value.CAFile, "ca", "", "PEM trust roots; defaults to system roots")
	flag.DurationVar(&Value.Timeout, "timeout", 120*time.Second, "overall network deadline")
	flag.Int64Var(&Value.SingleBytes, "single-bytes", DefaultSingleBytes, "verified bytes, 64 KiB multiple, at most 64 GiB")
	flag.Parse()
	Output := Result{Status: "FAIL", Phase: "configuration", Role: "client", Workload: Value.Workload,
		Pid: os.Getpid(), Streams: 1, BytesPerStream: Value.SingleBytes}
	var Error error
	if flag.NArg() != 0 {
		Error = ClientFailure("unexpected positional argument")
	} else {
		Error = Run(Value, &Output)
	}
	if Error != nil {
		Output.Error = SafeError(Error)
	} else {
		Output.Status = "PASS"
		Output.Phase = "complete"
	}
	if Error = json.NewEncoder(os.Stdout).Encode(Output); Error != nil {
		os.Exit(2)
	}
	if Output.Status != "PASS" {
		os.Exit(1)
	}
}
