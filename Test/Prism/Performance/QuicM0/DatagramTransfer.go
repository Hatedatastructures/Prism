package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
)

var ErrDatagramSend = errors.New("datagram_send_failed")
var ErrDatagramReceive = errors.New("datagram_receive_failed")
var ErrDatagramValidation = errors.New("datagram_validation_failed")
var ErrDatagramNoProgress = errors.New("association_no_progress_timeout")
var ErrDatagramConnection = errors.New("quic_connection_closed")
var ErrDatagramDeadline = errors.New("datagram_read_deadline_failed")
var ErrDatagramRecordLimit = errors.New("datagram_record_limit")

type DatagramTransfer struct {
	Context          context.Context
	Cancel           context.CancelCauseFunc
	Dial             *DatagramDial
	Options          Options
	RunID            uint64
	Result           *DatagramClientResult
	Observer         bool
	Associations     []*DatagramAssociation
	Reserved         atomic.Uint64
	NoProgress       atomic.Uint64
	CutoffNotified   atomic.Bool
	CutoffTime       atomic.Int64
	Draining         atomic.Bool
	Finishing        atomic.Bool
	Progress         chan struct{}
	DurationDeadline time.Time
}

type DatagramTimer struct {
	Common *DatagramCommon
	Stop   chan struct{}
	Start  chan time.Time
	Cancel chan struct{}
	Done   chan struct{}
}

func DatagramError(Err error) string {
	if Err == nil {
		return ""
	}
	for _, Known := range []error{ErrDatagramSend, ErrDatagramReceive, ErrDatagramValidation,
		ErrDatagramNoProgress, ErrDatagramConnection, ErrDatagramDeadline, ErrDatagramRecordLimit} {
		if errors.Is(Err, Known) {
			return Known.Error()
		}
	}
	var Reset *quic.StatelessResetError
	if errors.As(Err, &Reset) {
		return "quic_stateless_reset"
	}
	var StreamReset *quic.StreamError
	if errors.As(Err, &StreamReset) {
		return "quic_stream_reset"
	}
	var Application *quic.ApplicationError
	if errors.As(Err, &Application) {
		if Application.Remote {
			return "quic_remote_application_close"
		}
		return "quic_local_application_close"
	}
	var Transport *quic.TransportError
	if errors.As(Err, &Transport) {
		if Transport.Remote {
			return "quic_remote_transport_error"
		}
		return "quic_local_transport_error"
	}
	switch Err.Error() {
	case "password_environment_missing", "invalid_uuid", "multiple_quic_connections",
		"unexpected_echo_source", "control_payload_mismatch":
		return Err.Error()
	}
	return SafeError(Err)
}

func (Transfer *DatagramTransfer) Measure() {
	Result := Transfer.Result
	Common := &DatagramCommon{Associations: Transfer.Associations}
	Gate := make(chan struct{})
	Ready := make(chan struct{}, StreamCount*2)
	SendDone, ReceiveDone := make(chan struct{}, StreamCount), make(chan struct{}, StreamCount)
	Timer := &DatagramTimer{Common: Common, Stop: make(chan struct{}), Start: make(chan time.Time, 1),
		Cancel: make(chan struct{}), Done: make(chan struct{})}
	Transfer.Progress = make(chan struct{}, 1)
	go Transfer.DurationTimer(Timer)
	for Index := range Transfer.Associations {
		go func(Index int) {
			Ready <- struct{}{}
			<-Gate
			Transfer.Send(Index, Common, Timer)
			SendDone <- struct{}{}
		}(Index)
		go func(Index int) { Ready <- struct{}{}; <-Gate; Transfer.Receive(Index); ReceiveDone <- struct{}{} }(Index)
	}
	for range StreamCount * 2 {
		<-Ready
	}
	CancelDone := make(chan struct{})
	StopCancel := context.AfterFunc(Transfer.Context, func() {
		defer close(CancelDone)
		for _, Association := range Transfer.Associations {
			_ = Association.Conn.SetReadDeadline(time.Now())
		}
		Transfer.Dial.Close()
	})
	defer func() {
		if !StopCancel() {
			<-CancelDone
		}
	}()
	Start := time.Now()
	Result.TransferStartedUTC = Start.UTC().Format(time.RFC3339Nano)
	MonitorStop, MonitorDone := make(chan struct{}), make(chan struct{})
	go Transfer.Monitor(MonitorStop, MonitorDone, Start)
	close(Gate)
	// 发送者与接收者的完成必须分开等待，排空前接收者仍要持续读取。
	for range StreamCount {
		<-SendDone
	}
	End := time.Now()
	close(Timer.Cancel)
	<-Timer.Done
	Result.TransferEndedUTC = End.UTC().Format(time.RFC3339Nano)
	Result.SendSeconds = End.Sub(Start).Seconds()
	if !Common.Started.IsZero() {
		Transfer.DurationDeadline = Common.Started.Add(Transfer.Options.MeasureDuration)
		Result.MeasurementDeadlineUTC = Transfer.DurationDeadline.UTC().Format(time.RFC3339Nano)
	}
	if Stamp := Transfer.CutoffTime.Load(); Stamp != 0 {
		Result.CutoffNotifiedUTC = time.Unix(0, Stamp).UTC().Format(time.RFC3339Nano)
	}
	Common.Fill(Result)
	Transfer.Drain()
	Result.DrainWaitEndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	Conn, _ := Transfer.Dial.Current()
	Transfer.Finishing.Store(true)
	if Transfer.Context.Err() == nil && Conn.Context().Err() == nil {
		Transfer.Finish()
		Result.FinishEndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	close(MonitorStop)
	<-MonitorDone
	Transfer.StopReceivers()
	for range StreamCount {
		<-ReceiveDone
	}
	ReceiveEnd := time.Now()
	for _, Association := range Transfer.Associations {
		Association.ReclaimExpired(ReceiveEnd)
	}
	Result.ReceiveEndedUTC = ReceiveEnd.UTC().Format(time.RFC3339Nano)
}

func (Transfer *DatagramTransfer) DurationTimer(Control *DatagramTimer) {
	defer close(Control.Done)
	select {
	case Beginning := <-Control.Start:
		Deadline := Beginning.Add(Transfer.Options.MeasureDuration)
		Timer := time.NewTimer(time.Until(Deadline))
		Ticker := time.NewTicker(time.Minute)
		defer Timer.Stop()
		defer Ticker.Stop()
		LastSample := Beginning
		LastVerified := Control.Common.StartVerified
		LastLatency := Transfer.SnapshotLatencies()
		Minute := 0
		for {
			select {
			case Now := <-Ticker.C:
				var CurrentLatency []*DatagramLatencyObserver
				var Verified uint64
				var Ok bool
				Verified, CurrentLatency, Ok = Transfer.AppendMinuteSample(&Minute, LastSample, Now,
					LastVerified, LastLatency)
				if !Ok {
					Transfer.Cancel(errors.New("minute_measurement_regression"))
					return
				}
				LastSample = Now
				LastVerified = Verified
				LastLatency = CurrentLatency
			case <-Timer.C:
				Now := time.Now()
				if Now.Sub(LastSample) >= time.Second {
					if _, _, Ok := Transfer.AppendMinuteSample(&Minute, LastSample, Now, LastVerified, LastLatency); !Ok {
						Transfer.Cancel(errors.New("minute_measurement_regression"))
						return
					}
				}
				Transfer.CutoffTime.Store(Now.UnixNano())
				Transfer.CutoffNotified.Store(true)
				close(Control.Stop)
				return
			case <-Control.Cancel:
				return
			}
		}
	case <-Control.Cancel:
	}
}

func (Transfer *DatagramTransfer) AppendMinuteSample(Minute *int, Start, End time.Time,
	PreviousVerified uint64, PreviousLatency []*DatagramLatencyObserver) (uint64, []*DatagramLatencyObserver, bool) {
	CurrentVerified := Transfer.VerifiedCount()
	CurrentLatency := Transfer.SnapshotLatencies()
	if CurrentVerified < PreviousVerified {
		return 0, nil, false
	}
	Latency, Ok := DeltaDatagramLatencyObservers(CurrentLatency, PreviousLatency)
	if !Ok {
		return 0, nil, false
	}
	Seconds := End.Sub(Start).Seconds()
	if Seconds <= 0 {
		return 0, nil, false
	}
	Verified := CurrentVerified - PreviousVerified
	*Minute = *Minute + 1
	Transfer.Result.MinuteSamples = append(Transfer.Result.MinuteSamples, DatagramMinuteSample{
		Minute:      *Minute,
		StartedUTC:  Start.UTC().Format(time.RFC3339Nano),
		EndedUTC:    End.UTC().Format(time.RFC3339Nano),
		Seconds:     Seconds,
		Verified:    Verified,
		VerifiedPPS: float64(Verified) / Seconds,
		RTT:         latencyRTT(Latency),
		Jitter:      latencyJitter(Latency),
	})
	return CurrentVerified, CurrentLatency, true
}

func (Transfer *DatagramTransfer) VerifiedCount() uint64 {
	var Verified uint64
	for _, Association := range Transfer.Associations {
		Verified += Association.Verified.Load()
	}
	return Verified
}

func (Transfer *DatagramTransfer) SnapshotLatencies() []*DatagramLatencyObserver {
	Snapshots := make([]*DatagramLatencyObserver, len(Transfer.Associations))
	for Index, Association := range Transfer.Associations {
		Snapshots[Index] = Association.SnapshotLatency()
	}
	return Snapshots
}

func latencyRTT(Report *DatagramLatencyReport) *DatagramDistributionStats {
	if Report == nil {
		return nil
	}
	return Report.RTT
}

func latencyJitter(Report *DatagramLatencyReport) *DatagramDistributionStats {
	if Report == nil {
		return nil
	}
	return Report.Jitter
}

func (Transfer *DatagramTransfer) Notify() {
	select {
	case Transfer.Progress <- struct{}{}:
	default:
	}
}

func (Transfer *DatagramTransfer) Send(Index int, Common *DatagramCommon, Timer *DatagramTimer) {
	Association := Transfer.Associations[Index]
	Identity := DatagramIdentity{Run: Transfer.RunID, Association: Index + 1}
	Payload := Identity.Payload(DatagramData, 0)
	Target := net.UDPAddrFromAddrPort(Transfer.Options.Target)
	defer func() {
		Association.Ended = time.Now()
		Common.SenderEnded()
		Association.SenderDone.Store(true)
	}()
	for {
		var Verified uint64
		for _, Current := range Transfer.Associations {
			Verified += Current.Verified.Load()
		}
		if ShouldStopAtPayloadGoal(Transfer.Options.Workload, Verified) {
			return
		}
		Start := Transfer.Reserved.Add(DatagramBatch) - DatagramBatch
		if Start >= DatagramMaxRecords {
			Transfer.Cancel(ErrDatagramRecordLimit)
			return
		}
		Count := min(DatagramBatch, DatagramMaxRecords-Start)
		for range Count {
			Sequence, Ready := Association.Reserve(Transfer.Context, Timer.Stop)
			if !Ready {
				return
			}
			select {
			case <-Transfer.Context.Done():
				Association.CompleteWrite(Sequence, false)
				return
			case <-Timer.Stop:
				Association.CompleteWrite(Sequence, false)
				return
			default:
			}
			binary.BigEndian.PutUint64(Payload[16:24], Sequence)
			Association.Attempts++
			Written, Err := Association.Conn.WriteTo(Payload, Target)
			if Err != nil || Written != len(Payload) {
				Association.CompleteWrite(Sequence, false)
				Association.SendErrors++
				if Written > 0 {
					Association.PartialBytes += uint64(Written)
				}
				if Err == nil {
					Association.SendError = "short_write"
				} else {
					Association.SendError = DatagramError(Err)
				}
				Transfer.Cancel(ErrDatagramSend)
				return
			}
			Association.CompleteWrite(Sequence, true)
			if Transfer.CutoffNotified.Load() {
				Association.AcceptedAfterCutoff++
			}
			if Sequence == 0 {
				Association.First = time.Now()
				if Start := Common.FirstSend(); !Start.IsZero() {
					Timer.Start <- Start
				}
			}
		}
	}
}

func ShouldStopAtPayloadGoal(Workload string, Verified uint64) bool {
	return Workload == "performance" && Verified >= DatagramGoalRecords
}

func (Transfer *DatagramTransfer) Receive(Index int) {
	Association := Transfer.Associations[Index]
	Identity := DatagramIdentity{Run: Transfer.RunID, Association: Index + 1}
	Template := Identity.Payload(DatagramData, 0)
	Buffer := make([]byte, 65536)
	for {
		Count, Source, Err := Association.Conn.ReadFrom(Buffer)
		if Err != nil {
			var Timeout net.Error
			if Transfer.Context.Err() != nil || (Transfer.Draining.Load() && errors.As(Err, &Timeout) && Timeout.Timeout()) {
				return
			}
			Association.ReceiveErrors++
			Association.ReceiveError = DatagramError(Err)
			Transfer.Cancel(ErrDatagramReceive)
			return
		}
		if !SameDatagramAddress(Source, Transfer.Options.Target) {
			Association.ValidationErrors++
			Transfer.Cancel(ErrDatagramValidation)
			return
		}
		Kind, Sequence, Valid := Identity.Verify(Buffer[:Count], Template)
		if !Valid {
			Association.ValidationErrors++
			Transfer.Cancel(ErrDatagramValidation)
			return
		}
		if Kind != DatagramData {
			if Kind == DatagramFinish && Sequence == 0 {
				select {
				case Association.FinishAck <- struct{}{}:
				default:
				}
			} else {
				Association.OtherControls++
			}
			continue
		}
		if Transfer.Finishing.Load() {
			Association.DataAfterDrainWait++
		}
		if !Association.Observe(Sequence) {
			Association.ValidationErrors++
			Transfer.Cancel(ErrDatagramValidation)
			return
		}
		if Transfer.Draining.Load() {
			Transfer.Notify()
		}
	}
}

func (Transfer *DatagramTransfer) Monitor(Stop <-chan struct{}, Done chan<- struct{}, Start time.Time) {
	defer close(Done)
	Ticker := time.NewTicker(DatagramMonitorInterval)
	defer Ticker.Stop()
	var Counts [StreamCount]uint64
	var Last [StreamCount]time.Time
	for Index := range Last {
		Last[Index] = Start
	}
	Conn, _ := Transfer.Dial.Current()
	for {
		select {
		case <-Stop:
			return
		case <-Transfer.Context.Done():
			return
		case <-Conn.Context().Done():
			Transfer.Cancel(ErrDatagramConnection)
			return
		case <-Ticker.C:
			Now := time.Now()
			for Index, Association := range Transfer.Associations {
				Association.ReclaimExpired(Now)
				Current := Association.Sent.Load() + Association.Verified.Load()
				if Current != Counts[Index] {
					Counts[Index], Last[Index] = Current, Now
				}
				if !Association.SenderDone.Load() && Now.Sub(Last[Index]) >= Transfer.Options.IOTimeout {
					Transfer.NoProgress.Add(1)
					Transfer.Cancel(ErrDatagramNoProgress)
					return
				}
			}
		}
	}
}

func (Transfer *DatagramTransfer) Drain() {
	Transfer.Draining.Store(true)
	Deadline := time.Now().Add(DatagramDrainTimeout)
	Transfer.Result.DrainDeadlineUTC = Deadline.UTC().Format(time.RFC3339Nano)
	Timer := time.NewTimer(time.Until(Deadline))
	defer Timer.Stop()
	for {
		Complete := true
		for _, Association := range Transfer.Associations {
			if Association.Verified.Load() < Association.Sent.Load() {
				Complete = false
				break
			}
		}
		if Complete {
			break
		}
		select {
		case <-Transfer.Context.Done():
			Complete = true
		case <-Timer.C:
			Complete = true
		case <-Transfer.Progress:
		}
		if Complete {
			break
		}
	}
}

func (Transfer *DatagramTransfer) StopReceivers() {
	// finish 已结束；唤醒并等待全部 ReadFrom，之后不再复用这些连接。
	for _, Association := range Transfer.Associations {
		if Err := Association.Conn.SetReadDeadline(time.Now()); Err != nil {
			Transfer.Cancel(ErrDatagramDeadline)
			_ = Association.Conn.Close()
		}
	}
}

func (Transfer *DatagramTransfer) Finalize() {
	Result := Transfer.Result
	Result.QUICDialCalls = Transfer.Dial.Calls.Load()
	Result.NoProgressTimeouts = Transfer.NoProgress.Load()
	Conn, _ := Transfer.Dial.Current()
	if Conn != nil && Conn.Context().Err() != nil {
		Result.ObservedConnectionError = DatagramError(context.Cause(Conn.Context()))
	}
	for Index, Association := range Transfer.Associations {
		Item := &Result.Associations[Index]
		if !Association.First.IsZero() {
			Item.FirstSendUTC = Association.First.UTC().Format(time.RFC3339Nano)
		}
		if !Association.Ended.IsZero() {
			Item.SenderEndedUTC = Association.Ended.UTC().Format(time.RFC3339Nano)
		}
		Item.Attempts, Item.Sent = Association.Attempts, Association.Sent.Load()
		Item.AcceptedAfterCutoff = Association.AcceptedAfterCutoff
		Item.Verified = Association.VerifiedAccepted()
		if Item.Verified != Association.Verified.Load() {
			Item.AccountingErrors++
		}
		Item.Unanswered = Item.Sent - Item.Verified
		Item.Expired, Item.ExpiredUnanswered = Association.ExpiredAccepted()
		Item.LateVerified = Item.Expired - Item.ExpiredUnanswered
		Item.UnexpiredUnanswered = Item.Unanswered - Item.ExpiredUnanswered
		Item.Duplicates, Item.Unexpected = Association.Duplicates, Association.Unexpected
		Item.ExpiredDuplicates = Association.ExpiredDuplicates
		Item.UnacceptedDuplicates = Association.UnacceptedDuplicates
		if Association.HasUnaccepted {
			Sequence := Association.UnacceptedSequence
			Mask := uint64(1) << (Sequence % 64)
			if Association.Seen[Sequence/64]&Mask != 0 {
				Item.UnacceptedEchoes = 1
				if Association.Expired[Sequence/64]&Mask != 0 {
					Item.UnacceptedLateEchoes = 1
				}
			}
		}
		Item.OtherControls, Item.WindowWaits = Association.OtherControls, Association.WindowWaits
		Item.DataAfterDrainWait = Association.DataAfterDrainWait
		Item.SendErrors, Item.SendError, Item.PartialBytes = Association.SendErrors, Association.SendError, Association.PartialBytes
		Item.ReceiveErrors, Item.ReceiveError = Association.ReceiveErrors, Association.ReceiveError
		Item.ValidationErrors = Association.ValidationErrors
		Result.BitmapBytes += uint64(len(Association.Seen)) * 8
		Result.ExpiryBitmapBytes += uint64(len(Association.Expired)) * 8
		Result.Sent += Item.Sent
		Result.Verified += Item.Verified
		Result.Unanswered += Item.Unanswered
		Result.Expired += Item.Expired
		Result.ExpiredUnanswered += Item.ExpiredUnanswered
		Result.LateVerified += Item.LateVerified
		Result.UnexpiredUnanswered += Item.UnexpiredUnanswered
		Result.Duplicates += Item.Duplicates
		Result.ExpiredDuplicates += Item.ExpiredDuplicates
		Result.UnacceptedEchoes += Item.UnacceptedEchoes
		Result.UnacceptedLateEchoes += Item.UnacceptedLateEchoes
		Result.UnacceptedDuplicates += Item.UnacceptedDuplicates
		Result.SendErrors += Item.SendErrors
		Result.ReceiveErrors += Item.ReceiveErrors
		Result.ValidationErrors += Item.ValidationErrors
		Result.AccountingErrors += Item.AccountingErrors
	}
	Transfer.PopulateMeasurements()
	Result.SentBytes, Result.VerifiedBytes = Result.Sent*DatagramPayloadBytes, Result.Verified*DatagramPayloadBytes
	if Result.Sent > 0 {
		Result.UnansweredFraction = float64(Result.Unanswered) / float64(Result.Sent)
	}
	if Result.SendSeconds > 0 {
		Result.SentPPS = float64(Result.Sent) / Result.SendSeconds
	}
	if Result.Error == "" && Transfer.Context.Err() != nil {
		Result.Error = DatagramError(context.Cause(Transfer.Context))
	}
	if Result.Error == "" && Result.ObservedConnectionError != "" {
		Result.Error = "quic_connection_closed"
	}
	if Result.Error == "" && (Result.QUICDialCalls != 1 || Result.ReadyAssociations != StreamCount ||
		Result.SendErrors != 0 || Result.ReceiveErrors != 0 || Result.ValidationErrors != 0 ||
		Result.AccountingErrors != 0 || Result.CommonSeconds <= 0) {
		Result.Error = "transfer_incomplete_or_errors_observed"
	}
	if Result.Error != "" {
		Result.StopReason = "error"
		return
	}
	Result.Status, Result.StopReason, Result.Error = DecideDatagramBoundary(Transfer.Options.Workload,
		Result.VerifiedBytes, Transfer.CutoffNotified.Load(), Transfer.AllAssociationsActive(),
		Transfer.Options.MeasureDuration < DatagramMeasureDuration)
}

func DecideDatagramBoundary(Workload string, VerifiedBytes uint64, Cutoff, AllActive, Diagnostic bool) (string, string, string) {
	if Workload == "soak" && Cutoff && AllActive {
		return "completed", "soak_duration", ""
	}
	if Workload == "performance" {
		if VerifiedBytes >= DatagramGoalBytes {
			return "completed", "payload_goal", ""
		}
		if Cutoff && AllActive && Diagnostic {
			return "completed", "diagnostic_window", ""
		}
		if Cutoff {
			return "failed", "performance_timeout", "verified_payload_goal_not_reached"
		}
	}
	return "failed", "incomplete", "workload_boundary_not_reached"
}

func (Transfer *DatagramTransfer) AllAssociationsActive() bool {
	if Transfer.DurationDeadline.IsZero() {
		return false
	}
	for _, Association := range Transfer.Associations {
		if Association.First.IsZero() || Association.Ended.Before(Transfer.DurationDeadline) {
			return false
		}
	}
	return true
}

func (Transfer *DatagramTransfer) PopulateMeasurements() {
	Result := Transfer.Result
	Measurement := NewDatagramMeasurementResult()
	LatencyObservers := make([]*DatagramLatencyObserver, 0, len(Result.Associations))
	SetupDurations := make([]time.Duration, 0, len(Result.Associations))
	FirstPayloadDurations := make([]time.Duration, 0, len(Result.Associations))
	for Index := range Result.Associations {
		Item := &Result.Associations[Index]
		if Item.Association == 0 {
			Item.Association = Index + 1
		}
		if Item.Setup.Status == "" {
			Item.Setup = NewDatagramSetupResult(time.Time{}, time.Time{}, "not_started", "")
		}
		Measurement.SetupSamples = append(Measurement.SetupSamples, Item.Setup)
		if Item.Setup.DurationMS != nil {
			SetupDurations = append(SetupDurations, MillisecondsToDuration(*Item.Setup.DurationMS))
		}
		var Association *DatagramAssociation
		if Index < len(Transfer.Associations) {
			Association = Transfer.Associations[Index]
		}
		Item.Latency, Item.FirstPayload = associationMeasurements(Association, Transfer.Observer)
		Measurement.FirstPayloadSamples = append(Measurement.FirstPayloadSamples, Item.FirstPayload)
		if Item.FirstPayload.RTTMS != nil {
			FirstPayloadDurations = append(FirstPayloadDurations, MillisecondsToDuration(*Item.FirstPayload.RTTMS))
		}
		if Association != nil {
			LatencyObservers = append(LatencyObservers, Association.Latency)
		}
	}
	Measurement.Setup = SummarizeDatagramDurations(SetupDurations)
	Measurement.FirstPayload = SummarizeDatagramDurations(FirstPayloadDurations)
	Measurement.Latency = MergeDatagramLatencyObservers(LatencyObservers)
	Result.Measurement = Measurement
}

func associationMeasurements(Association *DatagramAssociation, Observer bool) (*DatagramLatencyReport,
	DatagramFirstPayloadResult) {
	if Association == nil {
		return nil, NewDatagramFirstPayloadResult(0, time.Time{}, time.Time{}, "not_ready", "")
	}
	Status, Failure := Association.FirstPayloadStatus, Association.FirstPayloadError
	if Status == "" {
		switch {
		case !Observer:
			Status = "observer_disabled"
		case Association.SendErrors != 0:
			Status, Failure = "send_failed", Association.SendError
		case !Association.FirstPayloadSent.IsZero():
			Status = "unanswered"
		default:
			Status = "not_sent"
		}
	}
	FirstPayload := NewDatagramFirstPayloadResult(0, Association.FirstPayloadSent,
		Association.FirstPayloadEcho, Status, Failure)
	if Status != "completed" {
		FirstPayload.RTTMS = nil
	}
	return Association.Latency.Report(), FirstPayload
}
