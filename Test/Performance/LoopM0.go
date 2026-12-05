// NativeLoopbackM0 is a real TCP benchmark client and target for the M0 gates.
// It implements SOCKS5, HTTP CONNECT, plaintext VLESS and a direct control relay.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultSingleBytes int64 = 1 << 30
const MaxSingleBytes int64 = 64 << 30
const DefaultOperationTimeout = 120 * time.Second
const DurationDeadlineGrace = 30 * time.Second
const EchoBytes = 2 << 20
const BufferBytes = 64 << 10
const DefaultTargetWriteBytes = BufferBytes
const MaxConnectHeaderBytes = 16 << 10
const T173ReadBufferBytes = 8 << 10
const T173BucketNs int64 = 100000000
const T173ProgressBytes int64 = 64 << 20
const T242MinimumSpanMilliseconds = 1.0

// TcpSnapshot 保存一次 TCP 状态和可用字节数采样。
type TcpSnapshot struct {
	Captured          bool   `json:"captured"`
	AvailableBytes    uint32 `json:"availableBytes"`
	AvailableError    string `json:"availableError,omitempty"`
	TcpInfoSupported  bool   `json:"tcpInfoSupported"`
	TcpInfoError      string `json:"tcpInfoError,omitempty"`
	State             uint32 `json:"state"`
	Mss               uint32 `json:"mss"`
	ConnectionTimeMs  uint64 `json:"connectionTimeMs"`
	TimestampsEnabled bool   `json:"timestampsEnabled,omitempty"`
	RttUs             uint32 `json:"rttUs"`
	MinRttUs          uint32 `json:"minRttUs"`
	BytesInFlight     uint32 `json:"bytesInFlight"`
	Cwnd              uint32 `json:"cwnd"`
	SndWnd            uint32 `json:"sndWnd"`
	RcvWnd            uint32 `json:"rcvWnd"`
	RcvBuf            uint32 `json:"rcvBuf"`
	BytesOut          uint64 `json:"bytesOut"`
	BytesIn           uint64 `json:"bytesIn"`
	BytesReordered    uint32 `json:"bytesReordered,omitempty"`
	BytesRetrans      uint32 `json:"bytesRetrans,omitempty"`
	FastRetrans       uint32 `json:"fastRetrans,omitempty"`
	DupAcksIn         uint32 `json:"dupAcksIn,omitempty"`
	TimeoutEpisodes   uint32 `json:"timeoutEpisodes,omitempty"`
	SynRetrans        uint8  `json:"synRetrans,omitempty"`
}

// SocketEventSample 关联一次 TCP 快照与采样时钟。
type SocketEventSample struct {
	Qpc uint64      `json:"qpc"`
	Tcp TcpSnapshot `json:"tcp"`
}

// EventDiagnosticWriter 同步写入套接字事件诊断记录。
type EventDiagnosticWriter struct {
	File   *os.File
	Writer *bufio.Writer
	Mutex  sync.Mutex
	Pid    int
}

var EventDiagnostics *EventDiagnosticWriter

func OpenEventDiagnostics(Role string) error {
	Directory := os.Getenv("PRISM_M0_EVENT_DIAGNOSTICS_DIR")
	if Directory == "" {
		return nil
	}
	if Error := os.MkdirAll(Directory, 0o755); Error != nil {
		return Error
	}
	Pid := os.Getpid()
	Path := filepath.Join(Directory, fmt.Sprintf("%s-%d.jsonl", Role, Pid))
	File, Error := os.OpenFile(Path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if Error != nil {
		return Error
	}
	EventDiagnostics = &EventDiagnosticWriter{
		File: File, Writer: bufio.NewWriterSize(File, 1<<20), Pid: Pid,
	}
	fmt.Fprintf(EventDiagnostics.Writer,
		"{\"kind\":\"meta\",\"role\":%q,\"pid\":%d,\"qpcFrequency\":%d}\n",
		Role, Pid, EventClockFrequencyHz())
	return nil
}

func (Diagnostics *EventDiagnosticWriter) Record(Kind string, Stream int, Direction int,
	Operation uint64, Bytes int64, Cumulative int64, Error error) {
	if Diagnostics == nil {
		return
	}
	ErrorText := ""
	if Error != nil {
		ErrorText = Error.Error()
	}
	Diagnostics.Mutex.Lock()
	defer Diagnostics.Mutex.Unlock()
	fmt.Fprintf(Diagnostics.Writer,
		"{\"kind\":\"event\",\"pid\":%d,\"event\":%q,\"stream\":%d,\"direction\":%d,"+
			"\"operation\":%d,\"bytes\":%d,\"cumulative\":%d,\"qpc\":%d,\"error\":%q}\n",
		Diagnostics.Pid, Kind, Stream, Direction, Operation, Bytes, Cumulative,
		EventClockNow(), ErrorText)
}

func (Diagnostics *EventDiagnosticWriter) RecordSocketSpan(Event string, Stream int, Direction int,
	Operation uint64, Bytes int64, Cumulative int64, Start SocketEventSample,
	End SocketEventSample, Error error) {
	if Diagnostics == nil {
		return
	}
	ErrorText := ""
	if Error != nil {
		ErrorText = Error.Error()
	}
	Frequency := EventClockFrequencyHz()
	DurationMilliseconds := 0.0
	if Frequency != 0 && End.Qpc >= Start.Qpc {
		DurationMilliseconds = float64(End.Qpc-Start.Qpc) * 1000.0 / float64(Frequency)
	}
	Record := struct {
		Kind       string      `json:"kind"`
		Pid        int         `json:"pid"`
		Event      string      `json:"event"`
		Stream     int         `json:"stream"`
		Direction  int         `json:"direction"`
		Operation  uint64      `json:"operation"`
		Bytes      int64       `json:"bytes"`
		Cumulative int64       `json:"cumulative"`
		StartQpc   uint64      `json:"startQpc"`
		EndQpc     uint64      `json:"endQpc"`
		DurationMs float64     `json:"durationMs"`
		StartTcp   TcpSnapshot `json:"startTcp"`
		EndTcp     TcpSnapshot `json:"endTcp"`
		Error      string      `json:"error"`
	}{
		Kind: "event", Pid: Diagnostics.Pid, Event: Event, Stream: Stream,
		Direction: Direction, Operation: Operation, Bytes: Bytes, Cumulative: Cumulative,
		StartQpc: Start.Qpc, EndQpc: End.Qpc, DurationMs: DurationMilliseconds,
		StartTcp: Start.Tcp, EndTcp: End.Tcp, Error: ErrorText,
	}
	Encoded, Error := json.Marshal(Record)
	if Error != nil {
		return
	}
	Diagnostics.Mutex.Lock()
	defer Diagnostics.Mutex.Unlock()
	_, _ = Diagnostics.Writer.Write(Encoded)
	_ = Diagnostics.Writer.WriteByte('\n')
}

func CloseEventDiagnostics() error {
	if EventDiagnostics == nil {
		return nil
	}
	Diagnostics := EventDiagnostics
	EventDiagnostics = nil
	Diagnostics.Mutex.Lock()
	defer Diagnostics.Mutex.Unlock()
	if Error := Diagnostics.Writer.Flush(); Error != nil {
		Diagnostics.File.Close()
		return Error
	}
	return Diagnostics.File.Close()
}

func T242ReadinessEnabled() bool {
	return os.Getenv("PRISM_M0_T242_READINESS") == "1"
}

func CaptureSocketEvent(Conn net.Conn) SocketEventSample {
	Sample := SocketEventSample{Qpc: EventClockNow()}
	TcpConn, Ok := Conn.(*net.TCPConn)
	if !Ok {
		Sample.Tcp.AvailableError = "connection is not TCP"
		Sample.Tcp.TcpInfoError = "connection is not TCP"
		return Sample
	}
	Sample.Tcp = ReadTCPSnapshot(TcpConn)
	return Sample
}

// Result 汇总一次流负载运行的配置、计数和错误。
type Result struct {
	Status                      string           `json:"status"`
	Error                       string           `json:"error,omitempty"`
	Role                        string           `json:"role"`
	Protocol                    string           `json:"protocol,omitempty"`
	Workload                    string           `json:"workload"`
	Pid                         int              `json:"pid"`
	Streams                     int              `json:"streams"`
	BytesPerStream              int64            `json:"bytesPerStream"`
	TargetWriteBytes            int              `json:"targetWriteBytes,omitempty"`
	TargetSendBufferBytes       int              `json:"targetSendBufferBytes"`
	TargetSendBufferActualBytes int              `json:"targetSendBufferActualBytes"`
	ConfiguredDurationSeconds   int              `json:"configuredDurationSeconds,omitempty"`
	MeasuredDurationSeconds     float64          `json:"measuredDurationSeconds,omitempty"`
	UploadBytes                 int64            `json:"uploadBytes"`
	DownloadBytes               int64            `json:"downloadBytes"`
	ElapsedSeconds              float64          `json:"elapsedSeconds,omitempty"`
	AggregateMiBPerSecond       float64          `json:"aggregateMiBPerSecond,omitempty"`
	StreamCompletionP50Ms       float64          `json:"streamCompletionP50Ms,omitempty"`
	StreamCompletionP95Ms       float64          `json:"streamCompletionP95Ms,omitempty"`
	StreamCompletionP99Ms       float64          `json:"streamCompletionP99Ms,omitempty"`
	LatencySamples              int              `json:"latencySamples,omitempty"`
	TimerResolutionNs           int64            `json:"timerResolutionNs,omitempty"`
	StreamIntervals             []StreamInterval `json:"streamIntervals,omitempty"`

	T173DownloadBuckets    []T173Bucket   `json:"t173DownloadBuckets,omitempty"`
	T173FirstByteOffsetNs  int64          `json:"t173FirstByteOffsetNs,omitempty"`
	T173ReadCalls          int            `json:"t173ReadCalls,omitempty"`
	T173ReadMaxGapMs       float64        `json:"t173ReadMaxGapMs,omitempty"`
	T173ReadP99Ms          float64        `json:"t173ReadP99Ms,omitempty"`
	T173SendProgress       []T173Progress `json:"t173SendProgress,omitempty"`
	T173FirstWriteOffsetNs int64          `json:"t173FirstWriteOffsetNs,omitempty"`
	T173LastWriteOffsetNs  int64          `json:"t173LastWriteOffsetNs,omitempty"`
	T173WriteCalls         int            `json:"t173WriteCalls,omitempty"`
	T173WriteBlockedP50Ms  float64        `json:"t173WriteBlockedP50Ms,omitempty"`
	T173WriteBlockedP99Ms  float64        `json:"t173WriteBlockedP99Ms,omitempty"`
	T173WriteBlockedMaxMs  float64        `json:"t173WriteBlockedMaxMs,omitempty"`
	T173StartUnixNs        int64          `json:"t173StartUnixNs,omitempty"`
	T173EndUnixNs          int64          `json:"t173EndUnixNs,omitempty"`
}

// T173Bucket is one 100 ms download-aggregation bucket (T173 instrumentation only).
type T173Bucket struct {
	OffsetMs        int64 `json:"offsetMs"`
	Bytes           int64 `json:"bytes"`
	CumulativeBytes int64 `json:"cumulativeBytes"`
}

// T173Progress is one 64 MiB target send-progress point (T173 instrumentation only).
type T173Progress struct {
	OffsetNs int64 `json:"offsetNs"`
	Bytes    int64 `json:"bytes"`
}

// Options 保存流负载运行所需的协议、端口及工作量选项。
type Options struct {
	Role                  string
	Protocol              string
	Workload              string
	ProxyPort             int
	TargetPort            int
	SingleBytes           int64
	BulkStreams           int
	AckBeforeFin          bool
	DurationSeconds       int
	TargetWriteBytes      int
	TargetSendBufferBytes int
}

// StreamResult 记录单条流的传输量、阶段时间和错误。
type StreamResult struct {
	Error                          error
	Upload                         int64
	Download                       int64
	Elapsed                        time.Duration
	MeasuredDurationSeconds        float64
	StreamID                       int
	StartOffsetNs                  int64
	EndOffsetNs                    int64
	PayloadFirstVerifiedOffsetNs   int64
	PayloadLastVerifiedOffsetNs    int64
	ResponseHeaderReceivedOffsetNs int64
	ResponseHeaderObserved         bool

	T173DownloadBuckets       []T173Bucket
	T173FirstByteOffsetNs     int64
	T173ReadCalls             int
	T173ReadGapsMs            []float64
	T173SendProgress          []T173Progress
	T173FirstWriteOffsetNs    int64
	T173LastWriteOffsetNs     int64
	T173WriteCalls            int
	T173WriteBlockDurationsMs []float64
	T173StartUnixNs           int64
	T173EndUnixNs             int64
}

// StreamInterval 记录单条流及其响应阶段相对窗口的时间。
type StreamInterval struct {
	StreamID                       int   `json:"streamId"`
	StartOffsetNs                  int64 `json:"startOffsetNs"`
	EndOffsetNs                    int64 `json:"endOffsetNs"`
	ElapsedNs                      int64 `json:"elapsedNs"`
	PayloadFirstVerifiedOffsetNs   int64 `json:"payloadFirstVerifiedOffsetNs,omitempty"`
	PayloadLastVerifiedOffsetNs    int64 `json:"payloadLastVerifiedOffsetNs,omitempty"`
	ResponseHeaderReceivedOffsetNs int64 `json:"responseHeaderReceivedOffsetNs"`
	ResponseHeaderObserved         bool  `json:"responseHeaderObserved"`
}

func BytesAndStreams(Value Options) (int64, int, error) {
	switch Value.Workload {
	case "single", "upload":
		if Value.DurationSeconds > 0 {
			if Value.Workload != "single" {
				return 0, 0, errors.New("duration mode requires the single workload")
			}
			return 0, 1, nil
		}
		return Value.SingleBytes, max(1, Value.BulkStreams), nil
	case "echo":
		return EchoBytes, 8, nil
	default:
		return 0, 0, errors.New("workload must be single, upload or echo")
	}
}

// OperationTimeout returns the socket deadline for fixed or duration work.
func OperationTimeout(Value Options) time.Duration {
	if Value.DurationSeconds > 0 {
		return time.Duration(Value.DurationSeconds)*time.Second + DurationDeadlineGrace
	}
	return DefaultOperationTimeout
}

// NewDurationPattern returns deterministic bytes for duration-mode validation.
func NewDurationPattern(Size int) []byte {
	Payload := make([]byte, Size)
	Value := uint32(0x7f4a7c15)
	for Offset := 0; Offset < len(Payload); Offset += 4 {
		Value ^= Value << 13
		Value ^= Value >> 17
		Value ^= Value << 5
		binary.LittleEndian.PutUint32(Payload[Offset:], Value)
	}
	return Payload
}

// EqualPatternAt compares a fragment with a repeating pattern at Offset.
func EqualPatternAt(Data []byte, Pattern []byte, Offset int64) bool {
	if len(Pattern) == 0 {
		return len(Data) == 0
	}
	PatternOffset := int(Offset % int64(len(Pattern)))
	for Consumed := 0; Consumed < len(Data); {
		Count := len(Pattern) - PatternOffset
		if Remaining := len(Data) - Consumed; Remaining < Count {
			Count = Remaining
		}
		if !bytes.Equal(Data[Consumed:Consumed+Count], Pattern[PatternOffset:PatternOffset+Count]) {
			return false
		}
		Consumed += Count
		PatternOffset = 0
	}
	return true
}

// EffectiveTargetWriteBytes applies the test target's 64 KiB compatibility default.
func EffectiveTargetWriteBytes(Value Options) int {
	if Value.TargetWriteBytes > 0 {
		return Value.TargetWriteBytes
	}
	return DefaultTargetWriteBytes
}

// ApplyTargetSendBuffer distinguishes the target's kernel send-buffer setting
// from the application write chunk without changing any Prism behavior.
func ApplyTargetSendBuffer(Conn net.Conn, Requested int) (int, error) {
	TcpConn, Ok := Conn.(*net.TCPConn)
	if !Ok {
		return 0, errors.New("target send buffer requires a TCP connection")
	}
	if Requested > 0 {
		if Error := TcpConn.SetWriteBuffer(Requested); Error != nil {
			return 0, Error
		}
	}
	return ReadTCPWriteBuffer(TcpConn)
}

func ReadFull(Conn net.Conn, Buffer []byte) error {
	_, Error := io.ReadFull(Conn, Buffer)
	return Error
}

// ReadUploadFull preserves the byte count and read error even when the buffer is filled.
func ReadUploadFull(Reader io.Reader, Buffer []byte) (int, error) {
	Total := 0
	for len(Buffer) > 0 {
		Count, Error := Reader.Read(Buffer)
		Total += Count
		if Error != nil {
			return Total, Error
		}
		if Count == 0 {
			return Total, io.ErrNoProgress
		}
		Buffer = Buffer[Count:]
	}
	return Total, nil
}

func WriteFull(Conn net.Conn, Buffer []byte) error {
	for len(Buffer) > 0 {
		Written, Error := Conn.Write(Buffer)
		if Error != nil {
			return Error
		}
		if Written == 0 {
			return io.ErrNoProgress
		}
		Buffer = Buffer[Written:]
	}
	return nil
}

func SocksHandshake(Conn net.Conn, TargetPort int) error {
	User, Password := os.Getenv("PRISM_M0_USER"), os.Getenv("PRISM_M0_PASSWORD")
	if len(User) < 1 || len(User) > 255 || len(Password) < 1 || len(Password) > 255 {
		return errors.New("SOCKS credentials unavailable or invalid")
	}
	if Error := WriteFull(Conn, []byte{5, 1, 2}); Error != nil {
		return Error
	}
	Reply := make([]byte, 2)
	if Error := ReadFull(Conn, Reply); Error != nil {
		return Error
	}
	if !bytes.Equal(Reply, []byte{5, 2}) {
		return errors.New("SOCKS authentication method rejected")
	}
	Auth := append([]byte{1, byte(len(User))}, []byte(User)...)
	Auth = append(Auth, byte(len(Password)))
	Auth = append(Auth, []byte(Password)...)
	if Error := WriteFull(Conn, Auth); Error != nil {
		return Error
	}
	if Error := ReadFull(Conn, Reply); Error != nil {
		return Error
	}
	if !bytes.Equal(Reply, []byte{1, 0}) {
		return errors.New("SOCKS authentication failed")
	}
	Request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(TargetPort >> 8), byte(TargetPort)}
	if Error := WriteFull(Conn, Request); Error != nil {
		return Error
	}
	Header := make([]byte, 4)
	if Error := ReadFull(Conn, Header); Error != nil {
		return Error
	}
	if Header[0] != 5 || Header[1] != 0 {
		return fmt.Errorf("SOCKS connect failed: code %d", Header[1])
	}
	Length := 0
	switch Header[3] {
	case 1:
		Length = 4
	case 4:
		Length = 16
	case 3:
		if Error := ReadFull(Conn, Reply[:1]); Error != nil {
			return Error
		}
		Length = int(Reply[0])
	default:
		return errors.New("SOCKS connect reply address type invalid")
	}
	return ReadFull(Conn, make([]byte, Length+2))
}

// HttpConnectHandshake consumes exactly the response header, preserving any tunnel bytes.
func HttpConnectHandshake(Conn net.Conn, TargetPort int) error {
	User, Password := os.Getenv("PRISM_M0_USER"), os.Getenv("PRISM_M0_PASSWORD")
	if len(User) < 1 || len(User) > 255 || len(Password) < 1 || len(Password) > 255 ||
		strings.ContainsAny(User, ":\r\n") || strings.ContainsAny(Password, "\r\n") {
		return errors.New("HTTP proxy credentials unavailable or invalid")
	}
	Authority := fmt.Sprintf("127.0.0.1:%d", TargetPort)
	Credential := base64.StdEncoding.EncodeToString([]byte(User + ":" + Password))
	Request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		Authority, Authority, Credential)
	if Error := WriteFull(Conn, []byte(Request)); Error != nil {
		return Error
	}
	return ReadHttpConnectResponse(Conn)
}

func ReadHttpConnectResponse(Conn net.Conn) error {
	Header := make([]byte, 0, 512)
	var Byte [1]byte
	for len(Header) < MaxConnectHeaderBytes {
		if Error := ReadFull(Conn, Byte[:]); Error != nil {
			return fmt.Errorf("HTTP CONNECT response incomplete: %w", Error)
		}
		Header = append(Header, Byte[0])
		if len(Header) >= 4 && bytes.Equal(Header[len(Header)-4:], []byte("\r\n\r\n")) {
			Response, Error := http.ReadResponse(bufio.NewReader(bytes.NewReader(Header)),
				&http.Request{Method: http.MethodConnect})
			if Error != nil {
				return fmt.Errorf("HTTP CONNECT response invalid: %w", Error)
			}
			if Response.StatusCode < 200 || Response.StatusCode >= 300 {
				return fmt.Errorf("HTTP CONNECT rejected: status %d", Response.StatusCode)
			}
			return nil
		}
	}
	return errors.New("HTTP CONNECT response headers exceed limit")
}

func VlessHandshake(Conn net.Conn, TargetPort int) error {
	Uuid, Error := hex.DecodeString(strings.ReplaceAll(os.Getenv("PRISM_M0_UUID"), "-", ""))
	if Error != nil || len(Uuid) != 16 {
		return errors.New("VLESS UUID unavailable or invalid")
	}
	Request := append([]byte{0}, Uuid...)
	Request = append(Request, 0, 1, byte(TargetPort>>8), byte(TargetPort), 1, 127, 0, 0, 1)
	return WriteFull(Conn, Request)
}

func ReadVlessResponse(Conn net.Conn) error {
	Header := make([]byte, 2)
	if Error := ReadFull(Conn, Header); Error != nil {
		return Error
	}
	if Header[0] != 0 {
		return errors.New("VLESS response version invalid")
	}
	if Header[1] == 0 {
		return nil
	}
	return ReadFull(Conn, make([]byte, int(Header[1])))
}

func NewPayload() []byte {
	Payload := make([]byte, EchoBytes)
	Value := uint32(0x31cbe219)
	for Offset := 0; Offset < len(Payload); Offset += 4 {
		Value ^= Value << 13
		Value ^= Value >> 17
		Value ^= Value << 5
		binary.LittleEndian.PutUint32(Payload[Offset:], Value)
	}
	return Payload
}

func Percentile(Samples []float64, Percent int) float64 {
	sort.Float64s(Samples)
	Index := (len(Samples)*Percent+99)/100 - 1
	return Samples[Index]
}

func ConnectProxy(Value Options) (*net.TCPConn, error) {
	Address := fmt.Sprintf("127.0.0.1:%d", Value.ProxyPort)
	Connection, Error := net.DialTimeout("tcp4", Address, 10*time.Second)
	if Error != nil {
		return nil, Error
	}
	Conn := Connection.(*net.TCPConn)
	if Error = Conn.SetDeadline(time.Now().Add(OperationTimeout(Value))); Error != nil {
		Conn.Close()
		return nil, Error
	}
	switch Value.Protocol {
	case "socks5":
		Error = SocksHandshake(Conn, Value.TargetPort)
	case "http":
		Error = HttpConnectHandshake(Conn, Value.TargetPort)
	case "vless":
		Error = VlessHandshake(Conn, Value.TargetPort)
	case "direct":
		// The direct control relay accepts raw bytes and forwards them to the
		// same target process; the client and target semantics stay unchanged.
	default:
		Error = errors.New("protocol must be socks5, http, vless or direct")
	}
	if Error != nil {
		Conn.Close()
		return nil, Error
	}
	return Conn, nil
}

// RelayDirectionResult 记录中继单个方向的传输量和结果。
type RelayDirectionResult struct {
	Upload bool
	Bytes  int64
	Error  error
}

// CopyRelayDirection moves one direction and propagates the matching TCP write
// half-close. Closing both sockets on failure releases the opposite copy.
func CopyRelayDirection(Source *net.TCPConn, Sink *net.TCPConn, Upload bool, Done chan<- RelayDirectionResult) {
	Buffer := make([]byte, BufferBytes)
	Direction := 1
	if Upload {
		Direction = 0
	}
	ReadinessDiagnostics := T242ReadinessEnabled()
	var Total int64
	var Operation uint64
	var Error error
	for {
		Operation++
		var ReadStart SocketEventSample
		if ReadinessDiagnostics {
			ReadStart = CaptureSocketEvent(Source)
		}
		Count, ReadError := Source.Read(Buffer)
		var ReadEnd SocketEventSample
		if ReadinessDiagnostics {
			ReadEnd = CaptureSocketEvent(Source)
		}
		if Count > 0 {
			if ReadinessDiagnostics {
				EventDiagnostics.RecordSocketSpan("relay_read_span", 0, Direction, Operation,
					int64(Count), Total, ReadStart, ReadEnd, ReadError)
			} else {
				EventDiagnostics.Record("relay_read_resume", 0, Direction, Operation,
					int64(Count), Total, ReadError)
			}
			var WriteStart SocketEventSample
			if ReadinessDiagnostics {
				WriteStart = CaptureSocketEvent(Sink)
			}
			Error = WriteFull(Sink, Buffer[:Count])
			if ReadinessDiagnostics {
				WriteEnd := CaptureSocketEvent(Sink)
				EventDiagnostics.RecordSocketSpan("relay_write_span", 0, Direction, Operation,
					int64(Count), Total, WriteStart, WriteEnd, Error)
			} else {
				EventDiagnostics.Record("relay_write_resume", 0, Direction, Operation,
					int64(Count), Total, Error)
			}
			if Error != nil {
				break
			}
			Total += int64(Count)
		}
		if ReadError != nil {
			Error = ReadError
			break
		}
		if Count == 0 {
			Error = io.ErrNoProgress
			break
		}
	}
	if Error == io.EOF {
		Error = nil
	}
	if CloseError := Sink.CloseWrite(); Error == nil {
		Error = CloseError
	}
	if Error != nil {
		Source.Close()
		Sink.Close()
	}
	Done <- RelayDirectionResult{Upload: Upload, Bytes: Total, Error: Error}
}

// RelayTCP is the test-only direct control counterpart to RelayLane. Both
// directions use one 64 KiB Go buffer and keep source reads serial with sink
// writes for that direction.
func RelayTCP(Client *net.TCPConn, Target *net.TCPConn) (int64, int64, error) {
	Done := make(chan RelayDirectionResult, 2)
	go CopyRelayDirection(Client, Target, true, Done)
	go CopyRelayDirection(Target, Client, false, Done)
	var Upload, Download int64
	var Failure error
	for Index := 0; Index < 2; Index++ {
		Result := <-Done
		if Result.Upload {
			Upload = Result.Bytes
		} else {
			Download = Result.Bytes
		}
		if Result.Error != nil && Failure == nil {
			Failure = Result.Error
		}
	}
	return Upload, Download, Failure
}

func WriteEcho(Conn *net.TCPConn, Payload []byte, Done chan<- error) {
	Error := WriteFull(Conn, Payload)
	if Error == nil {
		Error = Conn.CloseWrite()
	}
	Done <- Error
}

func ReceiveEcho(Conn net.Conn, Payload []byte) (int64, time.Time, time.Time, error) {
	Buffer := make([]byte, BufferBytes)
	var First, Last time.Time
	for Offset := 0; Offset < len(Payload); Offset += len(Buffer) {
		Part := Buffer[:min(len(Buffer), len(Payload)-Offset)]
		if Error := ReadFull(Conn, Part); Error != nil {
			return int64(Offset), First, Last, Error
		}
		if !bytes.Equal(Part, Payload[Offset:Offset+len(Part)]) {
			return int64(Offset), First, Last, errors.New("echo content mismatch")
		}
		if Offset == 0 {
			First = time.Now()
		}
		if Offset+len(Part) == len(Payload) {
			Last = time.Now()
		}
	}
	return int64(len(Payload)), First, Last, nil
}

// ReceiveSingleDetail consumes exactly Bytes with 8 KiB reads and records T173 read attribution.
func ReceiveSingleDetail(Conn net.Conn, Bytes int64, StartAt *time.Time, Output *StreamResult) (int64, error) {
	Buffer := make([]byte, T173ReadBufferBytes)
	ReadinessDiagnostics := T242ReadinessEnabled()
	// Preallocate the per-read gap samples so the measured window does not
	// reallocate a growing slice and perturb the Go client with extra GC work.
	Output.T173ReadGapsMs = make([]float64, 0, int(Bytes/T173ReadBufferBytes)+16)
	Buckets := make(map[int64]int64)
	var Total, PreviousOffsetNs, FinalBucket, Operation int64
	FirstSeen := false
	defer func() {
		if !FirstSeen {
			return
		}
		Cumulative := int64(0)
		for Index := int64(0); Index <= FinalBucket; Index++ {
			Cumulative += Buckets[Index]
			Output.T173DownloadBuckets = append(Output.T173DownloadBuckets, T173Bucket{
				OffsetMs:        Index * 100,
				Bytes:           Buckets[Index],
				CumulativeBytes: Cumulative,
			})
		}
	}()
	for Total < Bytes {
		Operation++
		ReadSize := len(Buffer)
		if Remaining := Bytes - Total; Remaining < int64(ReadSize) {
			ReadSize = int(Remaining)
		}
		var Submit SocketEventSample
		if ReadinessDiagnostics {
			Submit = CaptureSocketEvent(Conn)
		} else {
			EventDiagnostics.Record("client_read_submit", 0, 1, uint64(Operation), 0, Total, nil)
		}
		Count, Error := Conn.Read(Buffer[:ReadSize])
		if ReadinessDiagnostics {
			Resume := CaptureSocketEvent(Conn)
			Frequency := EventClockFrequencyHz()
			DurationMilliseconds := 0.0
			if Frequency != 0 && Resume.Qpc >= Submit.Qpc {
				DurationMilliseconds = float64(Resume.Qpc-Submit.Qpc) * 1000.0 / float64(Frequency)
			}
			if DurationMilliseconds >= T242MinimumSpanMilliseconds {
				EventDiagnostics.RecordSocketSpan("client_read_span", 0, 1, uint64(Operation),
					int64(Count), Total, Submit, Resume, Error)
			}
		} else {
			EventDiagnostics.Record("client_read_resume", 0, 1, uint64(Operation), int64(Count), Total, Error)
		}
		Output.T173ReadCalls++
		if Count > 0 {
			OffsetNs := time.Since(*StartAt).Nanoseconds()
			if FirstSeen {
				Output.T173ReadGapsMs = append(Output.T173ReadGapsMs,
					float64(OffsetNs-PreviousOffsetNs)/float64(time.Millisecond))
			} else {
				Output.T173FirstByteOffsetNs = OffsetNs
				FirstSeen = true
			}
			PreviousOffsetNs = OffsetNs
			Bucket := OffsetNs / T173BucketNs
			Buckets[Bucket] += int64(Count)
			if Bucket > FinalBucket {
				FinalBucket = Bucket
			}
			Total += int64(Count)
		}
		EventDiagnostics.Record("client_read_complete", 0, 1, uint64(Operation), int64(Count), Total, Error)
		if Total == Bytes {
			return Total, nil
		}
		if Error != nil {
			return Total, Error
		}
		if Count == 0 {
			return Total, io.ErrNoProgress
		}
	}
	return Total, nil
}

// ReceiveDuration consumes a deterministic stream until the target half-closes.
func ReceiveDuration(Conn net.Conn, StartAt *time.Time, Output *StreamResult) (int64, error) {
	Buffer := make([]byte, BufferBytes)
	Pattern := NewDurationPattern(BufferBytes)
	Buckets := make(map[int64]int64)
	var Total, FinalBucket int64
	defer func() {
		Cumulative := int64(0)
		for Index := int64(0); Index <= FinalBucket; Index++ {
			Cumulative += Buckets[Index]
			Output.T173DownloadBuckets = append(Output.T173DownloadBuckets, T173Bucket{
				OffsetMs:        Index * 100,
				Bytes:           Buckets[Index],
				CumulativeBytes: Cumulative,
			})
		}
		Output.MeasuredDurationSeconds = time.Since(*StartAt).Seconds()
	}()
	for {
		Count, Error := Conn.Read(Buffer)
		Output.T173ReadCalls++
		if Count > 0 {
			if !EqualPatternAt(Buffer[:Count], Pattern, Total) {
				return Total, errors.New("duration payload mismatch")
			}
			OffsetNs := time.Since(*StartAt).Nanoseconds()
			if Total == 0 {
				Output.T173FirstByteOffsetNs = OffsetNs
			}
			Bucket := OffsetNs / T173BucketNs
			Buckets[Bucket] += int64(Count)
			if Bucket > FinalBucket {
				FinalBucket = Bucket
			}
			Total += int64(Count)
		}
		if errors.Is(Error, io.EOF) {
			if Total == 0 {
				return 0, errors.New("duration stream completed without payload")
			}
			return Total, nil
		}
		if Error != nil {
			return Total, Error
		}
		if Count == 0 {
			return Total, io.ErrNoProgress
		}
	}
}

func RequireHttpEof(Conn net.Conn) error {
	var Extra [1]byte
	Read, Error := Conn.Read(Extra[:])
	if Read != 0 {
		return errors.New("unexpected trailing tunnel data")
	}
	if errors.Is(Error, io.EOF) {
		return nil
	}
	if Error == nil {
		return io.ErrNoProgress
	}
	return Error
}

func RunStream(Conn *net.TCPConn, Value Options, Payload []byte, Ready chan<- struct{}, Start <-chan struct{}, StartAt *time.Time, StreamID int, Done chan<- StreamResult) {
	defer Conn.Close()
	Ready <- struct{}{}
	<-Start
	Started := time.Now()
	Output := StreamResult{StreamID: StreamID, StartOffsetNs: Started.Sub(*StartAt).Nanoseconds()}
	if Error := WriteFull(Conn, []byte{0xa5}); Error != nil {
		Output.Error = Error
		Output.EndOffsetNs = time.Since(*StartAt).Nanoseconds()
		Done <- Output
		return
	}
	if Value.Workload == "upload" {
		Buffer := make([]byte, BufferBytes)
		for Output.Upload < Value.SingleBytes && Output.Error == nil {
			Output.Error = WriteFull(Conn, Buffer)
			if Output.Error == nil {
				Output.Upload += int64(len(Buffer))
			}
		}
		if Output.Error == nil && !Value.AckBeforeFin {
			Output.Error = Conn.CloseWrite()
		}
		if Output.Error == nil && Value.Protocol == "vless" {
			Output.Error = ReadVlessResponse(Conn)
		}
		if Output.Error == nil {
			var Ack [1]byte
			Output.Error = ReadFull(Conn, Ack[:])
			if Output.Error == nil && Ack[0] != 0x5a {
				Output.Error = errors.New("upload target acknowledgement mismatch")
			}
		}
		if Output.Error == nil && Value.AckBeforeFin {
			Output.Error = Conn.CloseWrite()
		}
	} else if Value.Workload == "echo" {
		WriteDone := make(chan error, 1)
		go WriteEcho(Conn, Payload, WriteDone)
		if Value.Protocol == "vless" {
			Output.Error = ReadVlessResponse(Conn)
			if Output.Error == nil {
				Output.ResponseHeaderReceivedOffsetNs = time.Since(*StartAt).Nanoseconds()
				Output.ResponseHeaderObserved = true
			}
		}
		if Output.Error == nil {
			var First, Last time.Time
			Output.Download, First, Last, Output.Error = ReceiveEcho(Conn, Payload)
			if !First.IsZero() && !Last.IsZero() {
				Output.PayloadFirstVerifiedOffsetNs = First.Sub(*StartAt).Nanoseconds()
				Output.PayloadLastVerifiedOffsetNs = Last.Sub(*StartAt).Nanoseconds()
			}
		}
		if Output.Error == nil && Value.Protocol == "http" {
			Output.Error = RequireHttpEof(Conn)
		}
		if Output.Error != nil {
			Conn.Close()
		}
		if Error := <-WriteDone; Error != nil && Output.Error == nil {
			Output.Error = Error
		}
		if Output.Error == nil {
			Output.Upload = int64(len(Payload))
		}
	} else {
		if Value.Protocol == "vless" {
			Output.Error = ReadVlessResponse(Conn)
			EventDiagnostics.Record("client_vless_response_complete", StreamID, 1, 0, 0, 0, Output.Error)
		}
		if Output.Error == nil {
			EventDiagnostics.Record("client_download_start", StreamID, 1, 0, 0, 0, nil)
			if Value.Workload == "single" && Value.DurationSeconds > 0 {
				Output.Download, Output.Error = ReceiveDuration(Conn, StartAt, &Output)
			} else if Value.Workload == "single" && os.Getenv("PRISM_T173_CLIENT_DETAIL") != "" {
				Output.Download, Output.Error = ReceiveSingleDetail(Conn, Value.SingleBytes, StartAt, &Output)
			} else {
				Output.Download, Output.Error = io.CopyN(io.Discard, Conn, Value.SingleBytes)
			}
		}
		if Output.Error == nil && Value.Protocol == "http" && Value.DurationSeconds == 0 {
			Output.Error = RequireHttpEof(Conn)
		}
	}
	Output.Elapsed = time.Since(Started)
	Output.EndOffsetNs = time.Since(*StartAt).Nanoseconds()
	EventDiagnostics.Record("client_stream_complete", StreamID, 1, 0, 0, Output.Download, Output.Error)
	Done <- Output
}

func MeasureTimerResolution() int64 {
	Minimum := int64(0)
	Previous := time.Now()
	for Index := 0; Index < 10000; Index++ {
		Current := time.Now()
		Delta := Current.Sub(Previous).Nanoseconds()
		if Delta > 0 && (Minimum == 0 || Delta < Minimum) {
			Minimum = Delta
		}
		Previous = Current
	}
	return Minimum
}

func RunClient(Value Options) (Result, error) {
	Bytes, Streams, Error := BytesAndStreams(Value)
	Output := Result{
		Role:                      "client",
		Protocol:                  Value.Protocol,
		Workload:                  Value.Workload,
		Pid:                       os.Getpid(),
		Streams:                   Streams,
		BytesPerStream:            Bytes,
		ConfiguredDurationSeconds: Value.DurationSeconds,
	}
	Output.TargetWriteBytes = EffectiveTargetWriteBytes(Value)
	Output.TargetSendBufferBytes = Value.TargetSendBufferBytes
	if Error != nil {
		return Output, Error
	}
	if EventError := OpenEventDiagnostics("client"); EventError != nil {
		return Output, EventError
	}
	defer func() {
		_ = CloseEventDiagnostics()
	}()
	Connections := make([]*net.TCPConn, 0, Streams)
	defer func() {
		for _, Conn := range Connections {
			Conn.Close()
		}
	}()
	for Index := 0; Index < Streams; Index++ {
		Conn, Error := ConnectProxy(Value)
		if Error != nil {
			return Output, Error
		}
		Connections = append(Connections, Conn)
	}
	EventDiagnostics.Record("client_connections_ready", 0, 1, 0, 0, 0, nil)
	Payload := NewPayload()
	Output.TimerResolutionNs = MeasureTimerResolution()
	Ready := make(chan struct{}, Streams)
	Start := make(chan struct{})
	Done := make(chan StreamResult, Streams)
	StartAt := time.Time{}
	for StreamID, Conn := range Connections {
		go RunStream(Conn, Value, Payload, Ready, Start, &StartAt, StreamID, Done)
	}
	for Index := 0; Index < Streams; Index++ {
		<-Ready
	}
	StartAt = time.Now()
	Started := StartAt
	close(Start)
	Samples := make([]float64, 0, Streams)
	Intervals := make([]StreamInterval, 0, Streams)
	Single := StreamResult{}
	for Index := 0; Index < Streams; Index++ {
		Item := <-Done
		if Item.Error != nil && Error == nil {
			Error = Item.Error
		}
		Output.UploadBytes += Item.Upload
		Output.DownloadBytes += Item.Download
		Samples = append(Samples, float64(Item.Elapsed)/float64(time.Millisecond))
		Intervals = append(Intervals, StreamInterval{
			StreamID: Item.StreamID, StartOffsetNs: Item.StartOffsetNs, EndOffsetNs: Item.EndOffsetNs,
			ElapsedNs:                      Item.Elapsed.Nanoseconds(),
			PayloadFirstVerifiedOffsetNs:   Item.PayloadFirstVerifiedOffsetNs,
			PayloadLastVerifiedOffsetNs:    Item.PayloadLastVerifiedOffsetNs,
			ResponseHeaderReceivedOffsetNs: Item.ResponseHeaderReceivedOffsetNs,
			ResponseHeaderObserved:         Item.ResponseHeaderObserved,
		})
		if Value.Workload == "single" {
			Single = Item
		}
	}
	EndAt := time.Now()
	Output.StreamIntervals = Intervals
	Output.ElapsedSeconds = time.Since(Started).Seconds()
	if Value.Workload == "single" && Value.DurationSeconds > 0 {
		Output.BytesPerStream = Output.DownloadBytes
		Output.MeasuredDurationSeconds = Output.ElapsedSeconds
	}
	Output.AggregateMiBPerSecond = float64(Output.UploadBytes+Output.DownloadBytes) / (1 << 20) / Output.ElapsedSeconds
	Output.StreamCompletionP50Ms = Percentile(Samples, 50)
	Output.StreamCompletionP95Ms = Percentile(Samples, 95)
	Output.StreamCompletionP99Ms = Percentile(Samples, 99)
	Output.LatencySamples = len(Samples)
	if Value.Workload == "single" && os.Getenv("PRISM_T173_CLIENT_DETAIL") != "" {
		Output.T173DownloadBuckets = Single.T173DownloadBuckets
		Output.T173FirstByteOffsetNs = Single.T173FirstByteOffsetNs
		Output.T173ReadCalls = Single.T173ReadCalls
		Output.T173SendProgress = Single.T173SendProgress
		Output.T173FirstWriteOffsetNs = Single.T173FirstWriteOffsetNs
		Output.T173LastWriteOffsetNs = Single.T173LastWriteOffsetNs
		Output.T173WriteCalls = Single.T173WriteCalls
		if len(Single.T173ReadGapsMs) > 0 {
			Gaps := append([]float64(nil), Single.T173ReadGapsMs...)
			for _, Gap := range Gaps {
				if Gap > Output.T173ReadMaxGapMs {
					Output.T173ReadMaxGapMs = Gap
				}
			}
			Output.T173ReadP99Ms = Percentile(Gaps, 99)
		}
		Output.T173StartUnixNs = StartAt.UnixNano()
		Output.T173EndUnixNs = EndAt.UnixNano()
	}
	return Output, Error
}

func ServeStream(Conn net.Conn, Value Options, Done chan<- StreamResult) {
	defer Conn.Close()
	Output := StreamResult{}
	if Error := Conn.SetDeadline(time.Now().Add(OperationTimeout(Value))); Error != nil {
		Output.Error = Error
		Done <- Output
		return
	}
	Marker := make([]byte, 1)
	var MarkerError error
	if Value.Workload == "upload" {
		_, MarkerError = ReadUploadFull(Conn, Marker)
	} else {
		MarkerError = ReadFull(Conn, Marker)
	}
	if MarkerError != nil {
		Output.Error = MarkerError
		Done <- Output
		return
	}
	if Marker[0] != 0xa5 {
		Output.Error = errors.New("target marker mismatch")
		Done <- Output
		return
	}
	EventDiagnostics.Record("target_marker_complete", 0, 1, 0, 0, 0, nil)
	var TargetWriteOperation int64
	if Value.Workload == "upload" {
		Buffer, Expected := make([]byte, BufferBytes), make([]byte, BufferBytes)
		for Output.Download < Value.SingleBytes && Output.Error == nil {
			Count, Error := ReadUploadFull(Conn, Buffer)
			if Error == io.EOF && Count == len(Buffer) && Output.Download+int64(Count) == Value.SingleBytes {
				Error = nil
			}
			Output.Error = Error
			if Output.Error == nil && !bytes.Equal(Buffer, Expected) {
				Output.Error = errors.New("upload content mismatch")
			}
			if Output.Error == nil {
				Output.Download += int64(len(Buffer))
			}
		}
		if Output.Error == nil {
			Output.Error = WriteFull(Conn, []byte{0x5a})
		}
	} else if Value.Workload == "single" && Value.DurationSeconds > 0 {
		Buffer := make([]byte, EffectiveTargetWriteBytes(Value))
		copy(Buffer, NewDurationPattern(len(Buffer)))
		StartAt := time.Now()
		StopAt := StartAt.Add(time.Duration(Value.DurationSeconds) * time.Second)
		Output.T173StartUnixNs = StartAt.UnixNano()
		for time.Now().Before(StopAt) && Output.Error == nil {
			TargetWriteOperation++
			if Output.T173WriteCalls == 0 {
				Output.T173FirstWriteOffsetNs = time.Since(StartAt).Nanoseconds()
			}
			Output.Error = WriteFull(Conn, Buffer)
			Output.T173WriteCalls++
			if Output.Error == nil {
				Output.Upload += int64(len(Buffer))
			}
		}
		if Output.Error == nil {
			TcpConn, Ok := Conn.(*net.TCPConn)
			if !Ok {
				Output.Error = errors.New("duration target requires a TCP connection")
			} else {
				Output.Error = TcpConn.CloseWrite()
			}
		}
		Output.T173LastWriteOffsetNs = time.Since(StartAt).Nanoseconds()
		Output.T173EndUnixNs = time.Now().UnixNano()
		Output.MeasuredDurationSeconds = time.Since(StartAt).Seconds()
	} else if Value.Workload == "single" {
		Buffer := make([]byte, EffectiveTargetWriteBytes(Value))
		ReadinessDiagnostics := T242ReadinessEnabled()
		if os.Getenv("PRISM_T173_TARGET_DETAIL") != "" {
			StartAt := time.Now()
			Output.T173StartUnixNs = StartAt.UnixNano()
			// Preallocate the write-duration and progress samples outside the
			// measured send loop for the same reason as the client gaps.
			Output.T173WriteBlockDurationsMs = make([]float64, 0,
				int(Value.SingleBytes/int64(len(Buffer)))+16)
			Output.T173SendProgress = make([]T173Progress, 0,
				int(Value.SingleBytes/T173ProgressBytes)+2)
			MarkedBytes := int64(0)
			for Output.Upload < Value.SingleBytes && Output.Error == nil {
				TargetWriteOperation++
				if Output.T173WriteCalls == 0 {
					Output.T173FirstWriteOffsetNs = time.Since(StartAt).Nanoseconds()
				}
				WriteStarted := time.Now()
				var Submit SocketEventSample
				if ReadinessDiagnostics {
					Submit = CaptureSocketEvent(Conn)
				} else {
					EventDiagnostics.Record("target_write_submit", 0, 1,
						uint64(TargetWriteOperation), 0, Output.Upload, nil)
				}
				Output.Error = WriteFull(Conn, Buffer)
				if ReadinessDiagnostics {
					Resume := CaptureSocketEvent(Conn)
					EventDiagnostics.RecordSocketSpan("target_write_span", 0, 1,
						uint64(TargetWriteOperation), int64(len(Buffer)),
						Output.Upload, Submit, Resume, Output.Error)
				} else {
					EventDiagnostics.Record("target_write_resume", 0, 1,
						uint64(TargetWriteOperation), int64(len(Buffer)), Output.Upload, Output.Error)
				}
				Output.T173WriteCalls++
				Output.T173WriteBlockDurationsMs = append(Output.T173WriteBlockDurationsMs,
					float64(time.Since(WriteStarted))/float64(time.Millisecond))
				if Output.Error != nil {
					break
				}
				Output.Upload += int64(len(Buffer))
				if Output.Upload-MarkedBytes >= T173ProgressBytes {
					Output.T173SendProgress = append(Output.T173SendProgress, T173Progress{
						OffsetNs: time.Since(StartAt).Nanoseconds(),
						Bytes:    Output.Upload,
					})
					MarkedBytes = Output.Upload
				}
			}
			if Output.Error == nil && Output.Upload > 0 && MarkedBytes != Output.Upload {
				Output.T173SendProgress = append(Output.T173SendProgress, T173Progress{
					OffsetNs: time.Since(StartAt).Nanoseconds(),
					Bytes:    Output.Upload,
				})
			}
			Output.T173LastWriteOffsetNs = time.Since(StartAt).Nanoseconds()
			Output.T173EndUnixNs = time.Now().UnixNano()
		} else {
			for Output.Upload < Value.SingleBytes && Output.Error == nil {
				TargetWriteOperation++
				var Submit SocketEventSample
				if ReadinessDiagnostics {
					Submit = CaptureSocketEvent(Conn)
				} else {
					EventDiagnostics.Record("target_write_submit", 0, 1,
						uint64(TargetWriteOperation), 0, Output.Upload, nil)
				}
				Output.Error = WriteFull(Conn, Buffer)
				if ReadinessDiagnostics {
					Resume := CaptureSocketEvent(Conn)
					EventDiagnostics.RecordSocketSpan("target_write_span", 0, 1,
						uint64(TargetWriteOperation), int64(len(Buffer)),
						Output.Upload, Submit, Resume, Output.Error)
				} else {
					EventDiagnostics.Record("target_write_resume", 0, 1,
						uint64(TargetWriteOperation), int64(len(Buffer)), Output.Upload, Output.Error)
				}
				if Output.Error == nil {
					Output.Upload += int64(len(Buffer))
				}
			}
		}
	} else {
		Output.Download, Output.Error = io.CopyN(Conn, Conn, EchoBytes)
		Output.Upload = Output.Download
	}
	EventDiagnostics.Record("target_stream_complete", 0, 1, 0, 0, Output.Upload, Output.Error)
	Done <- Output
}

func RunServer(Value Options) (Result, error) {
	Bytes, Streams, Error := BytesAndStreams(Value)
	Output := Result{
		Role:                      "server",
		Workload:                  Value.Workload,
		Pid:                       os.Getpid(),
		Streams:                   Streams,
		BytesPerStream:            Bytes,
		ConfiguredDurationSeconds: Value.DurationSeconds,
	}
	Output.TargetWriteBytes = EffectiveTargetWriteBytes(Value)
	Output.TargetSendBufferBytes = Value.TargetSendBufferBytes
	if Error != nil {
		return Output, Error
	}
	if EventError := OpenEventDiagnostics("server"); EventError != nil {
		return Output, EventError
	}
	defer func() {
		_ = CloseEventDiagnostics()
	}()
	Listener, Error := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", Value.TargetPort))
	if Error != nil {
		return Output, Error
	}
	defer Listener.Close()
	Done := make(chan StreamResult, Streams)
	for Index := 0; Index < Streams; Index++ {
		Conn, Error := Listener.Accept()
		if Error != nil {
			return Output, Error
		}
		ActualSendBufferBytes, BufferError := ApplyTargetSendBuffer(Conn, Value.TargetSendBufferBytes)
		if BufferError != nil {
			Conn.Close()
			return Output, BufferError
		}
		if Output.TargetSendBufferActualBytes == 0 {
			Output.TargetSendBufferActualBytes = ActualSendBufferBytes
		}
		go ServeStream(Conn, Value, Done)
	}
	Single := StreamResult{}
	StartUnixNs, EndUnixNs := int64(0), int64(0)
	for Index := 0; Index < Streams; Index++ {
		Item := <-Done
		if Item.Error != nil && Error == nil {
			Error = Item.Error
		}
		Output.UploadBytes += Item.Upload
		Output.DownloadBytes += Item.Download
		if Value.Workload == "single" {
			Single = Item
			if Item.T173StartUnixNs != 0 && (StartUnixNs == 0 || Item.T173StartUnixNs < StartUnixNs) {
				StartUnixNs = Item.T173StartUnixNs
			}
			if Item.T173EndUnixNs > EndUnixNs {
				EndUnixNs = Item.T173EndUnixNs
			}
		}
	}
	if Value.Workload == "single" && os.Getenv("PRISM_T173_TARGET_DETAIL") != "" {
		Output.T173DownloadBuckets = Single.T173DownloadBuckets
		Output.T173FirstByteOffsetNs = Single.T173FirstByteOffsetNs
		Output.T173ReadCalls = Single.T173ReadCalls
		Output.T173SendProgress = Single.T173SendProgress
		Output.T173FirstWriteOffsetNs = Single.T173FirstWriteOffsetNs
		Output.T173LastWriteOffsetNs = Single.T173LastWriteOffsetNs
		Output.T173WriteCalls = Single.T173WriteCalls
		if len(Single.T173WriteBlockDurationsMs) > 0 {
			Durations := append([]float64(nil), Single.T173WriteBlockDurationsMs...)
			for _, Duration := range Durations {
				if Duration > Output.T173WriteBlockedMaxMs {
					Output.T173WriteBlockedMaxMs = Duration
				}
			}
			Output.T173WriteBlockedP50Ms = Percentile(Durations, 50)
			Output.T173WriteBlockedP99Ms = Percentile(Durations, 99)
		}
		Output.T173StartUnixNs = StartUnixNs
		Output.T173EndUnixNs = EndUnixNs
	}
	if Value.Workload == "single" && Value.DurationSeconds > 0 {
		Output.BytesPerStream = Output.UploadBytes
		Output.MeasuredDurationSeconds = Single.MeasuredDurationSeconds
		Output.T173StartUnixNs = Single.T173StartUnixNs
		Output.T173EndUnixNs = Single.T173EndUnixNs
	}
	return Output, Error
}

func RunRelay(Value Options) (Result, error) {
	Bytes, Streams, Error := BytesAndStreams(Value)
	Output := Result{
		Role:           "relay",
		Protocol:       "direct",
		Workload:       Value.Workload,
		Pid:            os.Getpid(),
		Streams:        Streams,
		BytesPerStream: Bytes,
	}
	if Error != nil {
		return Output, Error
	}
	if EventError := OpenEventDiagnostics("relay"); EventError != nil {
		return Output, EventError
	}
	defer func() {
		_ = CloseEventDiagnostics()
	}()
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: Value.ProxyPort,
	})
	if Error != nil {
		return Output, Error
	}
	defer Listener.Close()
	Done := make(chan StreamResult, Streams)
	for Index := 0; Index < Streams; Index++ {
		ClientConnection, AcceptError := Listener.AcceptTCP()
		if AcceptError != nil {
			return Output, AcceptError
		}
		TargetConnection, DialError := net.DialTimeout(
			"tcp4", fmt.Sprintf("127.0.0.1:%d", Value.TargetPort), 10*time.Second)
		if DialError != nil {
			ClientConnection.Close()
			return Output, DialError
		}
		Target := TargetConnection.(*net.TCPConn)
		Deadline := time.Now().Add(120 * time.Second)
		if DeadlineError := ClientConnection.SetDeadline(Deadline); DeadlineError != nil {
			ClientConnection.Close()
			Target.Close()
			return Output, DeadlineError
		}
		if DeadlineError := Target.SetDeadline(Deadline); DeadlineError != nil {
			ClientConnection.Close()
			Target.Close()
			return Output, DeadlineError
		}
		go func(StreamID int, Client *net.TCPConn, Target *net.TCPConn) {
			defer Client.Close()
			defer Target.Close()
			Upload, Download, RelayError := RelayTCP(Client, Target)
			Done <- StreamResult{
				StreamID: StreamID,
				Upload:   Upload,
				Download: Download,
				Error:    RelayError,
			}
		}(Index, ClientConnection, Target)
	}
	for Index := 0; Index < Streams; Index++ {
		Item := <-Done
		if Item.Error != nil && Error == nil {
			Error = Item.Error
		}
		Output.UploadBytes += Item.Upload
		Output.DownloadBytes += Item.Download
	}
	return Output, Error
}

func main() {
	Value := Options{}
	flag.StringVar(&Value.Role, "role", "", "client, server or relay")
	flag.StringVar(&Value.Protocol, "protocol", "", "socks5, http, vless or direct")
	flag.StringVar(&Value.Workload, "workload", "", "single/download or upload (1 GiB), or echo (8 x 2 MiB each way)")
	flag.IntVar(&Value.ProxyPort, "proxy-port", 0, "loopback proxy port")
	flag.IntVar(&Value.TargetPort, "target-port", 0, "loopback target port")
	flag.Int64Var(&Value.SingleBytes, "single-bytes", DefaultSingleBytes, "single/upload bytes, 64 KiB multiple, at most 64 GiB")
	flag.IntVar(&Value.BulkStreams, "bulk-streams", 1, "concurrent fixed-size upload or download streams")
	flag.BoolVar(&Value.AckBeforeFin, "ack-before-fin", false, "wait for the target ACK before half-closing an upload")
	flag.IntVar(&Value.DurationSeconds, "duration-seconds", 0, "single workload duration; zero uses single-bytes")
	flag.IntVar(&Value.TargetWriteBytes, "target-write-bytes", DefaultTargetWriteBytes, "target download write chunk, 4 KiB through 1 MiB")
	flag.IntVar(&Value.TargetSendBufferBytes, "target-send-buffer-bytes",
		0, "target TCP send buffer, zero for OS default or 4 KiB through 64 MiB")
	flag.Parse()
	var Output Result
	var Error error
	if Value.TargetPort < 1 || Value.TargetPort > 65535 ||
		((Value.Role == "client" || Value.Role == "relay") && (Value.ProxyPort < 1 || Value.ProxyPort > 65535)) {
		Error = errors.New("invalid loopback port")
	} else if Value.BulkStreams < 1 || Value.BulkStreams > 64 ||
		(Value.BulkStreams != 1 && (Value.Workload == "echo" || Value.DurationSeconds > 0)) {
		Error = errors.New("bulk-streams must be from 1 through 64 for a fixed-size bulk workload")
	} else if Value.AckBeforeFin && Value.Workload != "upload" {
		Error = errors.New("ack-before-fin requires the upload workload")
	} else if Value.DurationSeconds < 0 || Value.DurationSeconds > 900 {
		Error = errors.New("duration seconds must be from zero through 900")
	} else if Value.DurationSeconds > 0 && Value.Workload != "single" {
		Error = errors.New("duration seconds require the single workload")
	} else if Value.SingleBytes < BufferBytes || Value.SingleBytes > MaxSingleBytes || Value.SingleBytes%BufferBytes != 0 {
		Error = errors.New("single bytes must be a 64 KiB multiple from 64 KiB through 64 GiB")
	} else if Value.TargetWriteBytes < 4<<10 || Value.TargetWriteBytes > 1<<20 ||
		Value.SingleBytes%int64(Value.TargetWriteBytes) != 0 {
		Error = errors.New("target write bytes must divide single bytes and be from 4 KiB through 1 MiB")
	} else if Value.TargetSendBufferBytes < 0 || (Value.TargetSendBufferBytes > 0 &&
		(Value.TargetSendBufferBytes < 4<<10 || Value.TargetSendBufferBytes > 64<<20)) {
		Error = errors.New("target send buffer must be zero or from 4 KiB through 64 MiB")
	} else if Value.Role == "server" {
		Output, Error = RunServer(Value)
	} else if Value.Role == "client" {
		Output, Error = RunClient(Value)
	} else if Value.Role == "relay" {
		Output, Error = RunRelay(Value)
	} else {
		Error = errors.New("role must be client, server or relay")
	}
	if Error != nil {
		Output.Status = "FAIL"
		Output.Error = Error.Error()
	} else {
		Output.Status = "PASS"
	}
	if Error := json.NewEncoder(os.Stdout).Encode(Output); Error != nil {
		os.Exit(2)
	}
	if Output.Status != "PASS" {
		os.Exit(1)
	}
}
