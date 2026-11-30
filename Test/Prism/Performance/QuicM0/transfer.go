package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
)

type StreamResult struct {
	Index                 int     `json:"index"`
	PayloadStreamID       int     `json:"payload_stream_id"`
	QuicStreamID          *uint64 `json:"quic_stream_id,omitempty"`
	Upload                uint64  `json:"upload_payload_bytes"`
	Download              uint64  `json:"download_payload_bytes"`
	Verified              uint64  `json:"verified_payload_bytes"`
	Records               uint64  `json:"verified_application_records"`
	MaxProgressGapSeconds float64 `json:"max_verified_record_gap_seconds"`
	Error                 string  `json:"error,omitempty"`
}

type ClientResult struct {
	Status                string         `json:"status"`
	Error                 string         `json:"error,omitempty"`
	Protocol              string         `json:"protocol"`
	PID                   int            `json:"pid"`
	ExecutableSHA256      string         `json:"executable_sha256"`
	RequestedStreams      int            `json:"requested_streams"`
	OpenedStreams         int            `json:"opened_streams"`
	TLSVerified           bool           `json:"tls_chain_and_name_verified"`
	ALPN                  string         `json:"alpn"`
	UDPLocalSocket        string         `json:"udp_local_socket,omitempty"`
	UDPRemoteSocket       string         `json:"udp_remote_socket,omitempty"`
	RecordPayloadBytes    int            `json:"record_payload_bytes"`
	MinimumBytesPerStream uint64         `json:"minimum_verified_bytes_per_stream"`
	IOTimeoutSeconds      float64        `json:"io_timeout_seconds"`
	MaxDurationSeconds    float64        `json:"max_duration_seconds"`
	TransferStartedUTC    string         `json:"transfer_started_utc,omitempty"`
	CommonEndedUTC        string         `json:"common_ended_utc,omitempty"`
	TerminalEndedUTC      string         `json:"terminal_ended_utc,omitempty"`
	CommonSeconds         float64        `json:"four_stream_common_seconds"`
	TotalSeconds          float64        `json:"transfer_and_terminal_seconds"`
	Upload                uint64         `json:"upload_payload_bytes"`
	Download              uint64         `json:"download_payload_bytes"`
	Verified              uint64         `json:"verified_payload_bytes"`
	Records               uint64         `json:"verified_application_records"`
	Failures              int            `json:"stream_failures"`
	Timeouts              int            `json:"stream_timeouts"`
	Resets                int            `json:"stream_reset_errors"`
	Streams               []StreamResult `json:"streams"`
	Before                Counts         `json:"before_transfer"`
	Common                Counts         `json:"during_four_stream_common_interval"`
	ThroughTerminal       Counts         `json:"transfer_through_terminal"`
	QuicSentPPS           float64        `json:"quic_sent_events_per_second"`
	QuicReceivedPPS       float64        `json:"quic_received_events_per_second"`
	UDPSentPPS            float64        `json:"udp_successful_send_calls_per_second"`
	UDPReceivedPPS        float64        `json:"udp_successful_receive_calls_per_second"`
	ObservedQuicSentPPS   float64        `json:"observed_quic_sent_events_per_second_through_terminal"`
	ObservedQuicRecvPPS   float64        `json:"observed_quic_received_events_per_second_through_terminal"`
	ObservedUDPSentPPS    float64        `json:"observed_udp_send_calls_per_second_through_terminal"`
	ObservedUDPRecvPPS    float64        `json:"observed_udp_receive_calls_per_second_through_terminal"`
	G7                    string         `json:"g7"`
}

type TransferState struct {
	Stop            atomic.Bool
	Reached         atomic.Int32
	Counters        *Counters
	Started         time.Time
	ThresholdTime   time.Time
	ThresholdCounts Counts
}

type TransferWork struct {
	Connection net.Conn
	Index      int
	StreamID   uint64
	Timeout    time.Duration
	State      *TransferState
}

type ClientTransfer struct {
	Connections []net.Conn
	StreamIDs   []uint64
	Timeout     time.Duration
	Counters    *Counters
	Context     context.Context
	Cancel      context.CancelFunc
	Result      *ClientResult
}

func SafeError(Err error) string {
	if Err == nil {
		return ""
	}
	if errors.Is(Err, context.DeadlineExceeded) || errors.Is(Err, os.ErrDeadlineExceeded) {
		return "timeout"
	}
	var Timeout net.Error
	if errors.As(Err, &Timeout) && Timeout.Timeout() {
		return "timeout"
	}
	var Reset *quic.StreamError
	if errors.As(Err, &Reset) {
		return "stream_reset"
	}
	if errors.Is(Err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(Err, io.EOF) || errors.Is(Err, io.ErrUnexpectedEOF) {
		return "unexpected_eof"
	}
	return "io_or_protocol_failure"
}

func WriteRecord(Conn net.Conn, Record []byte) (uint64, error) {
	Written := 0
	for Written < len(Record) {
		N, Err := Conn.Write(Record[Written:])
		Written += N
		if Err != nil {
			return uint64(max(0, Written-1)), Err
		}
		if N == 0 {
			return uint64(max(0, Written-1)), io.ErrShortWrite
		}
	}
	return uint64(Written - 1), nil
}

func Terminal(Conn net.Conn, Timeout time.Duration) error {
	if Err := Conn.SetDeadline(time.Now().Add(Timeout)); Err != nil {
		return Err
	}
	if N, Err := Conn.Write([]byte{1}); Err != nil {
		return Err
	} else if N != 1 {
		return io.ErrShortWrite
	}
	var Ack [1]byte
	if _, Err := io.ReadFull(Conn, Ack[:]); Err != nil {
		return Err
	}
	if Ack[0] != 1 {
		return errors.New("terminal_ack_mismatch")
	}
	N, Err := Conn.Read(Ack[:])
	if N != 0 {
		return errors.New("terminal_extra_data")
	}
	if !errors.Is(Err, io.EOF) {
		if Err != nil {
			return Err
		}
		return errors.New("terminal_eof_missing")
	}
	return nil
}

func TransferStream(Work TransferWork) StreamResult {
	Conn, Index, StreamID, Timeout, State := Work.Connection, Work.Index, Work.StreamID, Work.Timeout, Work.State
	Result := StreamResult{Index: Index, PayloadStreamID: Index, QuicStreamID: &StreamID}
	Record := make([]byte, PayloadSize+1)
	for I := 1; I < len(Record); I++ {
		Record[I] = byte((I*31 + Index*17) % 251)
	}
	Record[9] = byte(Index)
	Received := make([]byte, PayloadSize)
	Announced := false
	PreviousProgress := State.Started
	for !State.Stop.Load() {
		binary.BigEndian.PutUint64(Record[1:9], Result.Records)
		if Err := Conn.SetDeadline(time.Now().Add(Timeout)); Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		N, Err := WriteRecord(Conn, Record)
		Result.Upload += N
		if Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		Read, Err := io.ReadFull(Conn, Received)
		Result.Download += uint64(Read)
		if Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		if !bytes.Equal(Received, Record[1:]) {
			Result.Error = "payload_mismatch"
			return Result
		}
		Result.Verified += uint64(Read)
		Result.Records++
		Now := time.Now()
		Gap := Now.Sub(PreviousProgress)
		if Gap.Seconds() > Result.MaxProgressGapSeconds {
			Result.MaxProgressGapSeconds = Gap.Seconds()
		}
		if Gap > Timeout {
			Result.Error = "timeout"
			return Result
		}
		PreviousProgress = Now
		if !Announced && Result.Verified >= MinimumPerStream {
			Announced = true
			if State.Reached.Add(1) == StreamCount {
				State.ThresholdTime = time.Now()
				State.ThresholdCounts = State.Counters.Snapshot()
				State.Stop.Store(true)
			}
		}
	}
	if State.Reached.Load() == StreamCount {
		if Err := Terminal(Conn, Timeout); Err != nil {
			Result.Error = SafeError(Err)
		}
	} else {
		Result.Error = "cancelled"
	}
	return Result
}

func OpenStreams(Ctx context.Context, Opener Opener, Timeout time.Duration) ([]net.Conn, error) {
	Conns := make([]net.Conn, 0, StreamCount)
	for len(Conns) < StreamCount {
		Attempt, Cancel := context.WithTimeout(Ctx, Timeout)
		Conn, Err := Opener.Open(Attempt)
		Cancel()
		if Err != nil {
			return Conns, Err
		}
		Conns = append(Conns, Conn)
	}
	return Conns, nil
}

func StreamID(Conn net.Conn) (uint64, bool) {
	var Current any = Conn
	for range 8 {
		if Stream, Ok := Current.(interface{ StreamID() quic.StreamID }); Ok {
			return uint64(Stream.StreamID()), true
		}
		Wrapper, Ok := Current.(interface{ Upstream() any })
		if !Ok {
			break
		}
		Current = Wrapper.Upstream()
	}
	return 0, false
}

func RunClient(Value Options) ClientResult {
	Result := ClientResult{Status: "failed", Protocol: Value.Protocol, PID: os.Getpid(),
		RequestedStreams: StreamCount, ALPN: Value.ALPN, RecordPayloadBytes: PayloadSize,
		MinimumBytesPerStream: MinimumPerStream, IOTimeoutSeconds: Value.IOTimeout.Seconds(),
		MaxDurationSeconds: Value.MaxDuration.Seconds(), G7: "not_determined_requires_wire_capture_and_interoperability"}
	Hash, Err := ExecutableHash()
	if Err != nil {
		Result.Error = "binary_hash_failed"
		return Result
	}
	Result.ExecutableSHA256 = Hash
	Ctx, Cancel := context.WithTimeout(context.Background(), Value.MaxDuration)
	defer Cancel()
	Counters := &Counters{}
	var Verified atomic.Bool
	Dial, Err := NewDial(Value, Counters, &Verified)
	if Err != nil {
		Result.Error = "configuration_failure"
		return Result
	}
	defer Dial.Close()
	Opener, Err := NewOpener(Ctx, Value, Dial)
	if Err != nil {
		Result.Error = "configuration_failure"
		return Result
	}
	defer Opener.Close()
	Conns, Err := OpenStreams(Ctx, Opener, Value.IOTimeout)
	defer func() {
		for _, Conn := range Conns {
			_ = Conn.Close()
		}
	}()
	Result.OpenedStreams = len(Conns)
	Result.TLSVerified = Verified.Load()
	if Err != nil {
		Result.Error = SafeError(Err)
		Result.Before = Counters.Snapshot()
		return Result
	}
	if !Result.TLSVerified || Dial.Calls.Load() != 1 {
		Result.Error = "connection_or_tls_unverified"
		return Result
	}
	Result.UDPLocalSocket = Dial.Conn.LocalAddr().String()
	Result.UDPRemoteSocket = Dial.Conn.RemoteAddr().String()
	StreamIDs := make([]uint64, StreamCount)
	Seen := make(map[uint64]bool, StreamCount)
	for I, Conn := range Conns {
		Id, Ok := StreamID(Conn)
		if !Ok || Id%4 != 0 || Seen[Id] {
			Result.Error = "quic_stream_id_unavailable_or_duplicate"
			return Result
		}
		StreamIDs[I] = Id
		Seen[Id] = true
	}
	Transfer := ClientTransfer{Connections: Conns, StreamIDs: StreamIDs, Timeout: Value.IOTimeout,
		Counters: Counters, Context: Ctx, Cancel: Cancel, Result: &Result}
	Transfer.Measure()
	return Result
}

func (Transfer *ClientTransfer) Measure() {
	Result := Transfer.Result
	State := &TransferState{Counters: Transfer.Counters}
	StartGate := make(chan struct{})
	Done := make(chan StreamResult, StreamCount)
	for I, Conn := range Transfer.Connections {
		go func(Index int, Id uint64, Conn net.Conn) {
			<-StartGate
			Done <- TransferStream(TransferWork{Conn, Index, Id, Transfer.Timeout, State})
		}(I, Transfer.StreamIDs[I], Conn)
	}
	Finished := make(chan struct{})
	WatcherDone := make(chan struct{})
	go func() { defer close(WatcherDone); Transfer.Watch(Finished, State) }()
	Result.Before = Transfer.Counters.Snapshot()
	Start := time.Now()
	Result.TransferStartedUTC = Start.UTC().Format(time.RFC3339Nano)
	State.Started = Start
	close(StartGate)
	Result.Streams = make([]StreamResult, StreamCount)
	for range StreamCount {
		Stream := <-Done
		Result.Streams[Stream.Index] = Stream
		if Stream.Error != "" {
			State.Stop.Store(true)
			Transfer.Cancel()
		}
	}
	close(Finished)
	<-WatcherDone
	Transfer.Finalize(State, Start)
}

func (Transfer *ClientTransfer) Watch(Finished <-chan struct{}, State *TransferState) {
	select {
	case <-Transfer.Context.Done():
		State.Stop.Store(true)
		for _, Conn := range Transfer.Connections {
			_ = Conn.SetDeadline(time.Now())
		}
	case <-Finished:
	}
}

func (Transfer *ClientTransfer) Finalize(State *TransferState, Start time.Time) {
	Result := Transfer.Result
	End := time.Now()
	Result.TerminalEndedUTC = End.UTC().Format(time.RFC3339Nano)
	Result.TotalSeconds = End.Sub(Start).Seconds()
	Result.ThroughTerminal = Transfer.Counters.Snapshot().Minus(Result.Before)
	if Result.TotalSeconds > 0 {
		Result.ObservedQuicSentPPS = float64(Result.ThroughTerminal.QuicSent) / Result.TotalSeconds
		Result.ObservedQuicRecvPPS = float64(Result.ThroughTerminal.QuicReceived) / Result.TotalSeconds
		Result.ObservedUDPSentPPS = float64(Result.ThroughTerminal.UDPSent) / Result.TotalSeconds
		Result.ObservedUDPRecvPPS = float64(Result.ThroughTerminal.UDPReceived) / Result.TotalSeconds
	}
	if !State.ThresholdTime.IsZero() {
		Result.CommonEndedUTC = State.ThresholdTime.UTC().Format(time.RFC3339Nano)
		Result.CommonSeconds = State.ThresholdTime.Sub(Start).Seconds()
		Result.Common = State.ThresholdCounts.Minus(Result.Before)
		Result.QuicSentPPS = float64(Result.Common.QuicSent) / Result.CommonSeconds
		Result.QuicReceivedPPS = float64(Result.Common.QuicReceived) / Result.CommonSeconds
		Result.UDPSentPPS = float64(Result.Common.UDPSent) / Result.CommonSeconds
		Result.UDPReceivedPPS = float64(Result.Common.UDPReceived) / Result.CommonSeconds
	}
	for _, Stream := range Result.Streams {
		Result.Upload += Stream.Upload
		Result.Download += Stream.Download
		Result.Verified += Stream.Verified
		Result.Records += Stream.Records
		if Stream.Error != "" {
			Result.Failures++
		}
		if Stream.Error == "timeout" {
			Result.Timeouts++
		}
		if Stream.Error == "stream_reset" {
			Result.Resets++
		}
	}
	if Result.Failures > 0 || State.Reached.Load() != StreamCount || Transfer.Context.Err() != nil {
		Result.Error = "transfer_failed_or_incomplete"
		return
	}
	M := Result.ThroughTerminal
	if M.SentReset+M.ReceivedReset+M.SentStop+M.ReceivedStop != 0 {
		Result.Error = "reset_or_stop_sending_observed"
		return
	}
	if M.UDPSendErrors+M.UDPReceiveErrors != 0 || Result.Common.QuicSent == 0 || Result.Common.QuicReceived == 0 || Result.Common.UDPSent == 0 || Result.Common.UDPReceived == 0 {
		Result.Error = "packet_observation_incomplete"
		return
	}
	if Transfer.Counters.Connections.Load() != 1 {
		Result.Error = "multiple_quic_connections"
		return
	}
	Result.Status = "completed"
}
