package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"
)

const DatagramFinishGrace = 2 * time.Second

type DatagramTargetAssociation struct {
	Association   int    `json:"association"`
	Source        string `json:"first_udp_source,omitempty"`
	SourceChanges uint64 `json:"source_changes"`
	Probes        uint64 `json:"probes"`
	DataReceived  uint64 `json:"data_received"`
	DataEchoed    uint64 `json:"data_echoed"`
	Finishes      uint64 `json:"finish_requests"`
}

type DatagramTargetResult struct {
	Status           string                      `json:"status"`
	Error            string                      `json:"error,omitempty"`
	PID              int                         `json:"pid"`
	ExecutableSHA256 string                      `json:"executable_sha256"`
	GoVersion        string                      `json:"go_version"`
	GOOS             string                      `json:"goos"`
	GOARCH           string                      `json:"goarch"`
	GOMAXPROCS       int                         `json:"gomaxprocs"`
	RunID            uint64                      `json:"run_id"`
	StartedUTC       string                      `json:"started_utc"`
	EndedUTC         string                      `json:"ended_utc,omitempty"`
	Invalid          uint64                      `json:"invalid_payloads"`
	OtherRuns        uint64                      `json:"other_run_payloads"`
	ReadErrors       uint64                      `json:"read_errors"`
	WriteErrors      uint64                      `json:"write_errors"`
	Associations     []DatagramTargetAssociation `json:"associations"`
}

func RunDatagramTarget(Value Options) DatagramTargetResult {
	Result := DatagramTargetResult{Status: "failed", PID: os.Getpid(),
		Associations: make([]DatagramTargetAssociation, StreamCount),
		GoVersion:    runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0)}
	Hash, Err := ExecutableHash()
	if Err != nil {
		Result.Error = "binary_hash_failed"
		return Result
	}
	Result.ExecutableSHA256 = Hash
	Socket, Err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(Value.Target))
	if Err != nil {
		Result.Error = "udp_listen_failed"
		return Result
	}
	defer Socket.Close()
	Start := time.Now()
	Result.StartedUTC = Start.UTC().Format(time.RFC3339Nano)
	for Index := range Result.Associations {
		Result.Associations[Index].Association = Index + 1
	}
	PrintJSON(map[string]any{"status": "ready", "pid": Result.PID, "traffic": "datagram",
		"target": Socket.LocalAddr().String()})
	RunDatagramTargetLoop(Socket, Start.Add(Value.MaxDuration), &Result)
	Result.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	return Result
}

func RunDatagramTargetLoop(Socket *net.UDPConn, End time.Time, Result *DatagramTargetResult) {
	if Err := Socket.SetReadDeadline(End); Err != nil {
		Result.Error = "udp_deadline_failed"
		return
	}
	Buffer := make([]byte, 65536)
	Templates := [StreamCount][]byte{}
	Sources := [StreamCount]netip.AddrPort{}
	Finishes := [StreamCount]bool{}
	var HasRun bool
	var GraceEnd time.Time
	for {
		Count, Source, Err := Socket.ReadFromUDPAddrPort(Buffer)
		if Err != nil {
			var Timeout net.Error
			if !GraceEnd.IsZero() && errors.As(Err, &Timeout) && Timeout.Timeout() &&
				!time.Now().Before(GraceEnd) && GraceEnd.Before(End) {
				Result.Status = "completed"
				return
			}
			Result.ReadErrors++
			Result.Error = DatagramError(Err)
			return
		}
		Payload := Buffer[:Count]
		if len(Payload) != DatagramPayloadBytes || string(Payload[:8]) != DatagramMagic ||
			Payload[24] < 1 || Payload[24] > StreamCount || Payload[25] > DatagramFinish {
			Result.Invalid++
			continue
		}
		Run := binary.BigEndian.Uint64(Payload[8:16])
		if !HasRun {
			if Payload[25] != DatagramProbe {
				Result.Invalid++
				continue
			}
			HasRun, Result.RunID = true, Run
			for Index := range Templates {
				Identity := DatagramIdentity{Run: Run, Association: Index + 1}
				Templates[Index] = Identity.Payload(DatagramData, 0)
			}
		}
		if Run != Result.RunID {
			Result.OtherRuns++
			continue
		}
		Index := int(Payload[24]) - 1
		Identity := DatagramIdentity{Run: Run, Association: Index + 1}
		Kind, _, Valid := Identity.Verify(Payload, Templates[Index])
		if !Valid {
			Result.Invalid++
			continue
		}
		Association := &Result.Associations[Index]
		if !Sources[Index].IsValid() {
			Sources[Index], Association.Source = Source, Source.String()
		} else if Sources[Index] != Source {
			Association.SourceChanges++
		}
		switch Kind {
		case DatagramProbe:
			Association.Probes++
		case DatagramData:
			Association.DataReceived++
		case DatagramFinish:
			Association.Finishes++
			Finishes[Index] = true
		}
		Written, Err := Socket.WriteToUDPAddrPort(Payload, Source)
		if Err != nil || Written != len(Payload) {
			Result.WriteErrors++
			continue
		}
		if Kind == DatagramData {
			Association.DataEchoed++
		}
		if GraceEnd.IsZero() && Finishes[0] && Finishes[1] && Finishes[2] && Finishes[3] {
			GraceEnd = time.Now().Add(DatagramFinishGrace)
			if GraceEnd.Before(End) {
				if Err = Socket.SetReadDeadline(GraceEnd); Err != nil {
					Result.Error = "udp_deadline_failed"
					return
				}
			}
		}
	}
}
