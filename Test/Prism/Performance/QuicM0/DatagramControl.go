package main

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

const DatagramControlRetry = 250 * time.Millisecond

type DatagramControlStats struct {
	Attempts      uint64 `json:"attempts"`
	Timeouts      uint64 `json:"response_timeouts"`
	Acknowledged  bool   `json:"acknowledged"`
	OtherControls uint64 `json:"other_control_echoes"`
	OtherData     uint64 `json:"other_data_echoes"`
}

func (Transfer *DatagramTransfer) ExchangeControl(Ctx context.Context, Association *DatagramAssociation,
	Kind byte) (DatagramControlStats, error) {
	var Stats DatagramControlStats
	Identity := DatagramIdentity{Run: Transfer.RunID, Association: Association.Index}
	Payload, Template := Identity.Payload(Kind, 0), Identity.Payload(Kind, 0)
	Conn, Target := Association.Conn, Transfer.Options.Target
	Buffer := make([]byte, 65536)
	for Ctx.Err() == nil {
		Stats.Attempts++
		Written, Err := Conn.WriteTo(Payload, net.UDPAddrFromAddrPort(Target))
		if Err != nil {
			return Stats, Err
		}
		if Written != len(Payload) {
			return Stats, io.ErrShortWrite
		}
		Deadline, Ok := Ctx.Deadline()
		if !Ok {
			return Stats, errors.New("control_deadline_required")
		}
		if Err = Conn.SetReadDeadline(Deadline); Err != nil {
			return Stats, Err
		}
		for {
			Count, Source, Err := Conn.ReadFrom(Buffer)
			if Err != nil {
				var Timeout net.Error
				if errors.As(Err, &Timeout) && Timeout.Timeout() {
					Stats.Timeouts++
					return Stats, Err
				}
				return Stats, Err
			}
			if !SameDatagramAddress(Source, Target) {
				return Stats, errors.New("unexpected_echo_source")
			}
			ReceivedKind, Sequence, Valid := Identity.Verify(Buffer[:Count], Template)
			if !Valid {
				return Stats, errors.New("control_payload_mismatch")
			}
			if ReceivedKind == Kind && Sequence == 0 {
				Stats.Acknowledged = true
				return Stats, Conn.SetReadDeadline(time.Time{})
			}
			if ReceivedKind == DatagramData {
				Stats.OtherData++
			} else {
				Stats.OtherControls++
			}
		}
	}
	return Stats, Ctx.Err()
}

func (Transfer *DatagramTransfer) Prepare(Ctx context.Context, Opener DatagramOpener) error {
	for Index := 0; Index < StreamCount; Index++ {
		DialStarted := time.Now()
		Result := &Transfer.Result.Associations[Index]
		Result.Association = Index + 1
		Result.Setup = NewDatagramSetupResult(DialStarted, time.Time{}, "starting", "")
		Conn, Err := Opener.Listen(Ctx)
		if Err != nil {
			Result.Setup = NewDatagramSetupResult(DialStarted, time.Time{}, "failed", DatagramError(Err))
			return Err
		}
		var Latency *DatagramLatencyObserver
		if Transfer.Observer {
			Latency = NewDatagramLatencyObserver()
		}
		Association := NewDatagramAssociation(Index+1, Conn, Latency)
		Transfer.Associations = append(Transfer.Associations, Association)
		Stats, Err := Transfer.ExchangeControl(Ctx, Association, DatagramProbe)
		Result.Probe = Stats
		if Err != nil {
			Result.Setup = NewDatagramSetupResult(DialStarted, time.Time{}, "failed", DatagramError(Err))
			return Err
		}
		Result.Setup = NewDatagramSetupResult(DialStarted, time.Now(), "completed", "")
		Transfer.Result.ReadyAssociations++
	}
	return nil
}

func (Transfer *DatagramTransfer) Finish() {
	Ctx, Cancel := context.WithTimeout(Transfer.Context, Transfer.Options.IOTimeout)
	defer Cancel()
	StopClose := context.AfterFunc(Ctx, Transfer.Dial.Close)
	defer StopClose()
	for Index, Association := range Transfer.Associations {
		Stats, Err := Transfer.ExchangeFinish(Ctx, Association)
		Transfer.Result.Associations[Index].Finish = Stats
		if Err != nil {
			Transfer.Result.Error = DatagramError(Err)
			return
		}
	}
	if !StopClose() || Ctx.Err() != nil {
		Transfer.Result.Error = "finish_timeout"
	}
}

// 测量接收协程始终是唯一的 ReadFrom 调用者，finish 只等待它转交的确认。
func (Transfer *DatagramTransfer) ExchangeFinish(Ctx context.Context, Association *DatagramAssociation) (DatagramControlStats, error) {
	var Stats DatagramControlStats
	Identity := DatagramIdentity{Run: Transfer.RunID, Association: Association.Index}
	Payload := Identity.Payload(DatagramFinish, 0)
	Target := net.UDPAddrFromAddrPort(Transfer.Options.Target)
	for Ctx.Err() == nil {
		Stats.Attempts++
		Written, Err := Association.Conn.WriteTo(Payload, Target)
		if Err != nil {
			return Stats, Err
		}
		if Written != len(Payload) {
			return Stats, io.ErrShortWrite
		}
		Timer := time.NewTimer(DatagramControlRetry)
		select {
		case <-Association.FinishAck:
			Timer.Stop()
			Stats.Acknowledged = true
			return Stats, nil
		case <-Timer.C:
			Stats.Timeouts++
		case <-Ctx.Done():
			Timer.Stop()
			return Stats, Ctx.Err()
		}
	}
	return Stats, Ctx.Err()
}

func (Transfer *DatagramTransfer) CloseAssociations() {
	for _, Association := range Transfer.Associations {
		_ = Association.Conn.Close()
	}
}
