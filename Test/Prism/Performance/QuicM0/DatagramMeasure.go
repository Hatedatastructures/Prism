package main

import (
	"sync"
	"time"
)

const DatagramMeasureDuration = 5 * time.Minute
const DatagramDrainTimeout = 2 * time.Second

// 过期数包含迟到应答和最终未应答；最终未应答也包含尚未过期的包。
type DatagramAssociationResult struct {
	Association          int                        `json:"association"`
	Probe                DatagramControlStats       `json:"probe"`
	Finish               DatagramControlStats       `json:"finish"`
	Setup                DatagramSetupResult        `json:"setup"`
	FirstPayload         DatagramFirstPayloadResult `json:"first_payload"`
	Latency              *DatagramLatencyReport     `json:"latency"`
	FirstSendUTC         string                     `json:"first_accepted_send_utc,omitempty"`
	SenderEndedUTC       string                     `json:"sender_ended_utc,omitempty"`
	Attempts             uint64                     `json:"send_attempts"`
	Sent                 uint64                     `json:"accepted_payload_datagrams"`
	AcceptedAfterCutoff  uint64                     `json:"accepted_after_cutoff_notification"`
	Verified             uint64                     `json:"verified_accepted_echo_datagrams"`
	Unanswered           uint64                     `json:"unanswered_at_receive_end"`
	Expired              uint64                     `json:"expired_accepted_datagrams"`
	ExpiredUnanswered    uint64                     `json:"expired_unanswered_at_receive_end"`
	UnexpiredUnanswered  uint64                     `json:"unexpired_unanswered_at_receive_end"`
	LateVerified         uint64                     `json:"late_verified_accepted_echo_datagrams"`
	Duplicates           uint64                     `json:"duplicate_echoes"`
	ExpiredDuplicates    uint64                     `json:"duplicate_echoes_for_expired_datagrams"`
	UnacceptedEchoes     uint64                     `json:"unique_echoes_for_unaccepted_send"`
	UnacceptedLateEchoes uint64                     `json:"late_echoes_for_unaccepted_send"`
	UnacceptedDuplicates uint64                     `json:"duplicate_echoes_for_unaccepted_send"`
	Unexpected           uint64                     `json:"unexpected_sequences"`
	OtherControls        uint64                     `json:"control_echoes_during_measurement"`
	DataAfterDrainWait   uint64                     `json:"data_echoes_after_drain_wait"`
	SendErrors           uint64                     `json:"send_errors"`
	SendError            string                     `json:"send_error,omitempty"`
	PartialBytes         uint64                     `json:"partial_send_bytes"`
	ReceiveErrors        uint64                     `json:"receive_errors"`
	ReceiveError         string                     `json:"receive_error,omitempty"`
	ValidationErrors     uint64                     `json:"validation_errors"`
	AccountingErrors     uint64                     `json:"accounting_errors"`
	WindowWaits          uint64                     `json:"window_waits"`
}

type DatagramClientResult struct {
	Status                   string                      `json:"status"`
	Error                    string                      `json:"error,omitempty"`
	G7                       string                      `json:"g7"`
	ResetEvidence            string                      `json:"reset_evidence"`
	Accounting               string                      `json:"accounting"`
	Instrumentation          string                      `json:"instrumentation"`
	Observer                 string                      `json:"observer"`
	DialStartedUTC           *string                     `json:"dial_started_utc"`
	DialReadyUTC             *string                     `json:"dial_ready_utc"`
	DialDurationMS           *float64                    `json:"dial_duration_ms"`
	DialError                *string                     `json:"dial_error"`
	NativeUDPSocket          bool                        `json:"native_udp_socket"`
	ObservedConnectionError  string                      `json:"observed_quic_connection_error,omitempty"`
	Protocol                 string                      `json:"protocol"`
	Traffic                  string                      `json:"traffic"`
	Workload                 string                      `json:"workload"`
	PID                      int                         `json:"pid"`
	ExecutableSHA256         string                      `json:"executable_sha256"`
	RunID                    uint64                      `json:"run_id"`
	GoVersion                string                      `json:"go_version"`
	GOOS                     string                      `json:"goos"`
	GOARCH                   string                      `json:"goarch"`
	GOMAXPROCS               int                         `json:"gomaxprocs"`
	TLSVerified              bool                        `json:"tls_chain_and_name_verified"`
	ALPN                     string                      `json:"alpn"`
	QUICDialCalls            uint32                      `json:"quic_dial_calls"`
	UDPLocalSocket           string                      `json:"udp_local_socket,omitempty"`
	UDPRemoteSocket          string                      `json:"udp_remote_socket,omitempty"`
	RequestedAssociations    int                         `json:"requested_associations"`
	ReadyAssociations        int                         `json:"ready_associations"`
	PayloadBytes             int                         `json:"payload_bytes_per_datagram"`
	GoalBytes                uint64                      `json:"goal_payload_bytes"`
	WindowPerAssociation     int                         `json:"window_per_association"`
	BitmapBytes              uint64                      `json:"sequence_bitmap_bytes"`
	ExpiryBitmapBytes        uint64                      `json:"expiry_bitmap_bytes"`
	WindowExpirySeconds      float64                     `json:"window_expiry_seconds"`
	WindowSweepSeconds       float64                     `json:"window_sweep_interval_seconds"`
	WindowTracking           string                      `json:"window_tracking"`
	DrainTimeoutSeconds      float64                     `json:"drain_timeout_seconds"`
	NoProgressTimeoutSeconds float64                     `json:"no_progress_timeout_seconds"`
	MaxDurationSeconds       float64                     `json:"whole_run_timeout_seconds"`
	MeasureDurationSeconds   float64                     `json:"measurement_window_seconds"`
	TransferStartedUTC       string                      `json:"transfer_started_utc,omitempty"`
	MeasurementDeadlineUTC   string                      `json:"measurement_deadline_utc,omitempty"`
	CutoffNotifiedUTC        string                      `json:"cutoff_notified_utc,omitempty"`
	TransferEndedUTC         string                      `json:"senders_ended_utc,omitempty"`
	DrainDeadlineUTC         string                      `json:"drain_deadline_utc,omitempty"`
	DrainWaitEndedUTC        string                      `json:"drain_wait_ended_utc,omitempty"`
	FinishEndedUTC           string                      `json:"finish_ended_utc,omitempty"`
	ReceiveEndedUTC          string                      `json:"receive_ended_utc,omitempty"`
	StopReason               string                      `json:"stop_reason,omitempty"`
	SendSeconds              float64                     `json:"send_seconds"`
	CommonStartedUTC         string                      `json:"all_four_first_sends_utc,omitempty"`
	CommonEndedUTC           string                      `json:"first_sender_ended_utc,omitempty"`
	CommonSeconds            float64                     `json:"four_association_common_seconds"`
	CommonSent               uint64                      `json:"common_interval_accepted_snapshot_delta"`
	CommonVerified           uint64                      `json:"common_interval_verified_snapshot_delta"`
	CommonSentPPS            float64                     `json:"common_interval_accepted_pps"`
	CommonVerifiedPPS        float64                     `json:"common_interval_verified_pps"`
	Sent                     uint64                      `json:"accepted_payload_datagrams"`
	Verified                 uint64                      `json:"verified_accepted_echo_datagrams"`
	Unanswered               uint64                      `json:"unanswered_at_receive_end"`
	Expired                  uint64                      `json:"expired_accepted_datagrams"`
	ExpiredUnanswered        uint64                      `json:"expired_unanswered_at_receive_end"`
	UnexpiredUnanswered      uint64                      `json:"unexpired_unanswered_at_receive_end"`
	LateVerified             uint64                      `json:"late_verified_accepted_echo_datagrams"`
	Duplicates               uint64                      `json:"duplicate_echoes"`
	ExpiredDuplicates        uint64                      `json:"duplicate_echoes_for_expired_datagrams"`
	UnacceptedEchoes         uint64                      `json:"unique_echoes_for_unaccepted_send"`
	UnacceptedLateEchoes     uint64                      `json:"late_echoes_for_unaccepted_send"`
	UnacceptedDuplicates     uint64                      `json:"duplicate_echoes_for_unaccepted_send"`
	SentBytes                uint64                      `json:"accepted_payload_bytes"`
	VerifiedBytes            uint64                      `json:"verified_payload_bytes"`
	UnansweredFraction       float64                     `json:"unanswered_fraction"`
	SentPPS                  float64                     `json:"accepted_payload_datagrams_per_second"`
	SendErrors               uint64                      `json:"send_errors"`
	ReceiveErrors            uint64                      `json:"receive_errors"`
	ValidationErrors         uint64                      `json:"validation_errors"`
	AccountingErrors         uint64                      `json:"accounting_errors"`
	NoProgressTimeouts       uint64                      `json:"no_progress_timeouts"`
	Measurement              DatagramMeasurementResult   `json:"measurement"`
	MinuteSamples            []DatagramMinuteSample      `json:"minute_samples"`
	Associations             []DatagramAssociationResult `json:"associations"`
}

// 快照跨四个原子计数器依次读取；共同区间 pps 因此是近似值。
type DatagramCommon struct {
	Mutex          sync.Mutex
	Associations   []*DatagramAssociation
	StartedCount   int
	EndedBeforeAll bool
	Started        time.Time
	Ended          time.Time
	StartSent      uint64
	EndSent        uint64
	StartVerified  uint64
	EndVerified    uint64
}

func (Common *DatagramCommon) AppCounts() (uint64, uint64) {
	var Sent, Verified uint64
	for _, Association := range Common.Associations {
		Sent += Association.Sent.Load()
		Verified += Association.Verified.Load()
	}
	return Sent, Verified
}

func (Common *DatagramCommon) FirstSend() time.Time {
	Common.Mutex.Lock()
	defer Common.Mutex.Unlock()
	Common.StartedCount++
	if Common.StartedCount == StreamCount && !Common.EndedBeforeAll {
		Common.Started = time.Now()
		Common.StartSent, Common.StartVerified = Common.AppCounts()
		return Common.Started
	}
	return time.Time{}
}

func (Common *DatagramCommon) SenderEnded() {
	Common.Mutex.Lock()
	defer Common.Mutex.Unlock()
	if Common.Ended.IsZero() {
		if Common.Started.IsZero() {
			Common.EndedBeforeAll = true
		}
		Common.Ended = time.Now()
		Common.EndSent, Common.EndVerified = Common.AppCounts()
	}
}

func (Common *DatagramCommon) Fill(Result *DatagramClientResult) {
	if Common.Started.IsZero() || !Common.Ended.After(Common.Started) {
		return
	}
	Result.CommonStartedUTC = Common.Started.UTC().Format(time.RFC3339Nano)
	Result.CommonEndedUTC = Common.Ended.UTC().Format(time.RFC3339Nano)
	Result.CommonSeconds = Common.Ended.Sub(Common.Started).Seconds()
	Result.CommonSent = Common.EndSent - Common.StartSent
	Result.CommonVerified = Common.EndVerified - Common.StartVerified
	Result.CommonSentPPS = float64(Result.CommonSent) / Result.CommonSeconds
	Result.CommonVerifiedPPS = float64(Result.CommonVerified) / Result.CommonSeconds
}
