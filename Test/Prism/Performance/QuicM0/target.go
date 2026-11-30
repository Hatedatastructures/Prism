package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"time"
)

type TargetResult struct {
	Status           string               `json:"status"`
	Error            string               `json:"error,omitempty"`
	PID              int                  `json:"pid"`
	ExecutableSHA256 string               `json:"executable_sha256"`
	Accepted         int                  `json:"accepted_streams"`
	Upload           uint64               `json:"received_payload_bytes"`
	Download         uint64               `json:"echoed_payload_bytes"`
	Failures         int                  `json:"stream_failures"`
	Timeouts         int                  `json:"stream_timeouts"`
	Streams          []TargetStreamResult `json:"streams"`
}

type TargetStreamResult struct {
	Index           int    `json:"index"`
	PayloadStreamID int    `json:"payload_stream_id"`
	Received        uint64 `json:"received_payload_bytes"`
	Echoed          uint64 `json:"echoed_payload_bytes"`
	Records         uint64 `json:"echoed_application_records"`
	Error           string `json:"error,omitempty"`
}

func WriteAll(Conn net.Conn, Data []byte) (int, error) {
	Total := 0
	for Total < len(Data) {
		N, Err := Conn.Write(Data[Total:])
		Total += N
		if Err != nil {
			return Total, Err
		}
		if N == 0 {
			return Total, io.ErrShortWrite
		}
	}
	return Total, nil
}

func ServeTarget(Conn *net.TCPConn, Index int, Timeout time.Duration) TargetStreamResult {
	defer Conn.Close()
	Result := TargetStreamResult{Index: Index, PayloadStreamID: -1}
	var Marker [1]byte
	Payload := make([]byte, PayloadSize)
	for {
		if Err := Conn.SetDeadline(time.Now().Add(Timeout)); Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		if _, Err := io.ReadFull(Conn, Marker[:]); Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		if Marker[0] == 1 {
			if _, Err := WriteAll(Conn, Marker[:]); Err != nil {
				Result.Error = SafeError(Err)
				return Result
			}
			if Err := Conn.CloseWrite(); Err != nil {
				Result.Error = SafeError(Err)
			}
			return Result
		}
		if Marker[0] != 0 {
			Result.Error = "invalid_record_marker"
			return Result
		}
		N, Err := io.ReadFull(Conn, Payload)
		Result.Received += uint64(N)
		if Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		PayloadID := int(Payload[8])
		if PayloadID >= StreamCount || binary.BigEndian.Uint64(Payload[:8]) != Result.Records ||
			(Result.PayloadStreamID >= 0 && PayloadID != Result.PayloadStreamID) {
			Result.Error = "invalid_record_sequence_or_stream"
			return Result
		}
		Result.PayloadStreamID = PayloadID
		N, Err = WriteAll(Conn, Payload)
		Result.Echoed += uint64(N)
		if Err != nil {
			Result.Error = SafeError(Err)
			return Result
		}
		Result.Records++
	}
}

func WatchTarget(Ctx context.Context, Finished <-chan struct{}, Conns []*net.TCPConn) {
	select {
	case <-Ctx.Done():
		for _, Conn := range Conns {
			_ = Conn.SetDeadline(time.Now())
		}
	case <-Finished:
	}
}

func RunTarget(Value Options) TargetResult {
	Result := TargetResult{Status: "failed", PID: os.Getpid()}
	Hash, Err := ExecutableHash()
	if Err != nil {
		Result.Error = "binary_hash_failed"
		return Result
	}
	Result.ExecutableSHA256 = Hash
	Listener, Err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(Value.Target))
	if Err != nil {
		Result.Error = "listen_failed"
		return Result
	}
	defer Listener.Close()
	PrintJSON(map[string]any{"status": "ready", "pid": Result.PID, "target": Value.Target.String()})
	Ctx, Cancel := context.WithTimeout(context.Background(), Value.MaxDuration)
	defer Cancel()
	Conns := make([]*net.TCPConn, 0, StreamCount)
	Done := make(chan TargetStreamResult, StreamCount)
	for len(Conns) < StreamCount {
		Deadline := time.Now().Add(Value.IOTimeout)
		if End, Ok := Ctx.Deadline(); Ok && End.Before(Deadline) {
			Deadline = End
		}
		_ = Listener.SetDeadline(Deadline)
		Conn, Err := Listener.AcceptTCP()
		if Err != nil {
			for _, C := range Conns {
				_ = C.Close()
			}
			Result.Accepted = len(Conns)
			Result.Streams = make([]TargetStreamResult, len(Conns))
			for range len(Conns) {
				Stream := <-Done
				Result.Streams[Stream.Index] = Stream
				Result.Upload += Stream.Received
				Result.Download += Stream.Echoed
				if Stream.Error != "" {
					Result.Failures++
				}
				if Stream.Error == "timeout" {
					Result.Timeouts++
				}
			}
			Result.Error = SafeError(Err)
			return Result
		}
		Conns = append(Conns, Conn)
		go func(Index int, C *net.TCPConn) { Done <- ServeTarget(C, Index, Value.IOTimeout) }(len(Conns)-1, Conn)
	}
	Result.Accepted = len(Conns)
	Finished := make(chan struct{})
	WatcherDone := make(chan struct{})
	go func() { defer close(WatcherDone); WatchTarget(Ctx, Finished, Conns) }()
	Result.Streams = make([]TargetStreamResult, StreamCount)
	for range StreamCount {
		Stream := <-Done
		Result.Streams[Stream.Index] = Stream
		Result.Upload += Stream.Received
		Result.Download += Stream.Echoed
		if Stream.Error != "" {
			Result.Failures++
			Cancel()
		}
		if Stream.Error == "timeout" {
			Result.Timeouts++
		}
	}
	close(Finished)
	<-WatcherDone
	if Result.Failures != 0 || Ctx.Err() != nil {
		Result.Error = "target_failed_or_incomplete"
		return Result
	}
	Seen := make(map[int]bool, StreamCount)
	for _, Stream := range Result.Streams {
		if Stream.Received < MinimumPerStream || Stream.Echoed != Stream.Received {
			Result.Error = "target_insufficient_or_inconsistent_payload"
			return Result
		}
		if Stream.PayloadStreamID < 0 || Seen[Stream.PayloadStreamID] {
			Result.Error = "target_stream_id_missing_or_duplicate"
			return Result
		}
		Seen[Stream.PayloadStreamID] = true
	}
	if Result.Upload != Result.Download {
		Result.Error = "target_byte_mismatch"
		return Result
	}
	Result.Status = "completed"
	return Result
}
