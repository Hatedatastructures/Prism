package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestReplayScheduleRejectsInvalidAction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schedule.json")
	data := []byte(`{"schema":"PrismEqualLoadSchedule/1","users":8,"events":[{"offsetMicros":0,"user":0,"kind":"churn","payloadBytes":64,"close":"end-of-window"}]}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readReplay(path, 8); err == nil {
		t.Fatal("churn without per-request close accepted")
	}
}

func TestReplayKeepsUserConnectionAndVerifiesResponses(t *testing.T) {
	connections := make([]net.Conn, 8)
	for i := range connections {
		client, target := net.Pipe()
		connections[i] = client
		defer client.Close()
		go func() { defer target.Close(); _, _ = io.Copy(target, target) }()
	}
	hz, now := clockFrequency(), clockNow()
	w := window{WarmupQpc: now, T0: now + hz/100, T1: now + hz/2, Frequency: hz}
	s := replaySchedule{Schema: "PrismEqualLoadSchedule/1", Users: 8, Events: []replayEvent{
		{OffsetMicros: 0, User: 0, Kind: "persistent", PayloadBytes: 64, Close: "end-of-window"},
		{OffsetMicros: 1000, User: 0, Kind: "persistent", PayloadBytes: 128, Close: "end-of-window"},
	}}
	out := runReplay(options{}, w, connections, s, "digest")
	if out.Failures != 0 || out.VerifiedBytes != 192 || len(out.Requests) != 2 || out.ScheduleSha256 != "digest" {
		t.Fatalf("unexpected replay result: %+v", out)
	}
	if out.Requests[0].User != 0 || out.Requests[1].Kind != "persistent" {
		t.Fatalf("request identity was lost: %+v", out.Requests)
	}
}

func TestOverloadScheduleRequiresPhaseAndGroupedUserIdentity(t *testing.T) {
	s := replaySchedule{Schema: "PrismOverloadReplay/1", Users: 8, SlowGroups: []slowGroupSpec{{Kind: "read", Connections: 1, BytesPerTick: 64, IntervalMillis: 1000}, {Kind: "write", Connections: 1, BytesPerTick: 64, IntervalMillis: 1000}}, Phases: []replayPhase{
		{Name: "steady", StartMicros: 0, DurationSeconds: 1, RatePerSecond: 1},
		{Name: "burst", StartMicros: 1000000, DurationSeconds: 1, RatePerSecond: 2},
		{Name: "recovery", StartMicros: 2000000, DurationSeconds: 1, RatePerSecond: 1},
	}}
	for _, sample := range []struct {
		offset int64
		user   int
	}{{0, 0}, {1000000, 1}, {1000000, 2}, {2000000, 3}} {
		s.Events = append(s.Events,
			replayEvent{OffsetMicros: sample.offset, User: sample.user, Kind: "churn", PayloadBytes: 64, Close: "after-response"},
			replayEvent{OffsetMicros: sample.offset, User: sample.user, Kind: "persistent", PayloadBytes: 64, Close: "end-of-window"})
	}
	path := filepath.Join(t.TempDir(), "schedule.json")
	write := func(value replaySchedule) {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(s)
	if parsed, hash, err := readReplay(path, 8); err != nil || hash == "" || len(parsed.Events) != 8 {
		t.Fatalf("valid overload plan rejected: %v", err)
	}

	invalidGroups := s
	invalidGroups.SlowGroups = append([]slowGroupSpec(nil), s.SlowGroups...)
	invalidGroups.SlowGroups[1].Kind = "read"
	write(invalidGroups)
	if _, _, err := readReplay(path, 8); err == nil {
		t.Fatal("duplicate slow group kind accepted")
	}
	s.Events[4].OffsetMicros++
	write(s)
	if _, _, err := readReplay(path, 8); err == nil {
		t.Fatal("altered grouped timestamp accepted")
	}
}

func TestOverloadQueueRejectsAfterWindowWithoutTouchingStream(t *testing.T) {
	hz := clockFrequency()
	w := window{T1: clockNow() - 1, Frequency: hz}
	r := existingOverloadRequest(7, w.T1-1, replayEvent{}, nil, nil, make(chan struct{}, 1), nil, w)
	if r.Index != 7 || r.Error != "client:persistent window ended" {
		t.Fatalf("unexpected result: %+v", r)
	}
}

func TestOverloadAllowsTenMinutesWithoutChangingLegacyLimit(t *testing.T) {
	s := replaySchedule{Schema: "PrismOverloadReplay/1", Users: 8, SlowGroups: []slowGroupSpec{{Kind: "read", Connections: 1, BytesPerTick: 64, IntervalMillis: 1000}, {Kind: "write", Connections: 1, BytesPerTick: 64, IntervalMillis: 1000}}, Phases: []replayPhase{
		{Name: "steady", StartMicros: 0, DurationSeconds: 299, RatePerSecond: 1},
		{Name: "burst", StartMicros: 299000000, DurationSeconds: 1, RatePerSecond: 2},
		{Name: "recovery", StartMicros: 300000000, DurationSeconds: 300, RatePerSecond: 1},
	}}
	var ordinal int64
	for _, phase := range s.Phases {
		for second := 0; second < phase.DurationSeconds; second++ {
			for tick := 0; tick < phase.RatePerSecond; tick++ {
				offset := phase.StartMicros + int64(second)*1000000 + int64(tick/s.Users*s.Users)*1000000/int64(phase.RatePerSecond)
				user := int((ordinal + int64(tick)) % int64(s.Users))
				s.Events = append(s.Events,
					replayEvent{OffsetMicros: offset, User: user, Kind: "churn", PayloadBytes: 64, Close: "after-response"},
					replayEvent{OffsetMicros: offset, User: user, Kind: "persistent", PayloadBytes: 64, Close: "end-of-window"})
			}
			ordinal += int64(phase.RatePerSecond)
		}
	}
	path := filepath.Join(t.TempDir(), "long.json")
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readReplay(path, 8); err != nil {
		t.Fatalf("ten-minute plan rejected: %v", err)
	}
	legacy := replaySchedule{Schema: "PrismEqualLoadSchedule/1", Users: 8, Events: []replayEvent{
		{OffsetMicros: 120000001, User: 0, Kind: "churn", PayloadBytes: 64, Close: "after-response"},
	}}
	data, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readReplay(path, 8); err == nil {
		t.Fatal("legacy schedule limit changed")
	}
}

func TestOverloadPersistentFailureCannotBeReused(t *testing.T) {
	client, target := net.Pipe()
	defer client.Close()
	go func() { var one [1]byte; _, _ = target.Read(one[:]); _ = target.Close() }()
	w := window{T1: clockNow() + 10*clockFrequency(), Frequency: clockFrequency()}
	var lock sync.Mutex
	broken := false
	slot := make(chan struct{}, 1)
	event := replayEvent{PayloadBytes: 64}
	first := existingOverloadRequest(0, clockNow(), event, client, &lock, slot, &broken, w)
	if first.Error == "" || !broken {
		t.Fatalf("failed stream was not sealed: %+v", first)
	}
	second := existingOverloadRequest(1, clockNow(), event, client, &lock, slot, &broken, w)
	if second.Error != "client:persistent stream previously failed" {
		t.Fatalf("failed stream reused: %+v", second)
	}
}

func TestSlowReadAndWriteUseIndependentVerifiedConnections(t *testing.T) {
	reader, source := net.Pipe()
	writer, echo := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	sourceDone, echoDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(sourceDone); defer source.Close(); _, _ = source.Write(payload()[:64]) }()
	go func() {
		defer close(echoDone)
		defer echo.Close()
		buf := make([]byte, 64)
		if _, err := io.ReadFull(echo, buf); err == nil {
			_, _ = echo.Write(buf)
		}
	}()
	w := window{Frequency: clockFrequency()}
	end := clockNow() + 2*w.Frequency
	var offset int64
	read := runSlowOperation(slowConnection{kind: "read", bytesPerTick: 64, conn: reader}, w, "steady", clockNow(), end, &offset, payload())
	write := runSlowOperation(slowConnection{kind: "write", bytesPerTick: 64, conn: writer}, w, "recovery", clockNow(), end, &offset, payload())
	_ = reader.Close()
	_ = writer.Close()
	<-sourceDone
	<-echoDone
	if read.Error != "" || read.VerifiedBytes != 64 || read.WrittenBytes != 0 || offset != 64 {
		t.Fatalf("slow read did not verify the independent source: %+v", read)
	}
	if write.Error != "" || write.WrittenBytes != 64 || write.VerifiedBytes != 64 {
		t.Fatalf("slow write did not verify the echo: %+v", write)
	}
}

func TestSlowWriteDeadlineDoesNotInventEcho(t *testing.T) {
	writer, target := net.Pipe()
	defer writer.Close()
	defer target.Close()
	w := window{Frequency: clockFrequency()}
	var offset int64
	end := clockNow() + w.Frequency/100
	result := runSlowOperation(slowConnection{kind: "write", bytesPerTick: 64, conn: writer}, w, "steady", clockNow(), end, &offset, payload())
	if result.Error == "" || result.VerifiedBytes != 0 || result.ReadStartQpc != 0 {
		t.Fatalf("blocked write was reported as a verified echo: %+v", result)
	}
}

// Both connections stay open while burst has no client I/O; all goroutines
// are joined after closing the in-memory peers.
func TestSlowGroupsPauseThroughBurstAndResume(t *testing.T) {
	reader, source := net.Pipe()
	writer, echo := net.Pipe()
	sourceDone, echoDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sourceDone)
		defer source.Close()
		for {
			if writeAll(source, payload()) != nil {
				return
			}
		}
	}()
	go func() { defer close(echoDone); defer echo.Close(); _, _ = io.Copy(echo, echo) }()
	hz := clockFrequency()
	t0 := clockNow() + hz/5
	w := window{T0: t0, T1: t0 + 4*hz, Frequency: hz}
	phases := []replayPhase{
		{Name: "steady", StartMicros: 0, DurationSeconds: 1},
		{Name: "burst", StartMicros: 1000000, DurationSeconds: 1},
		{Name: "recovery", StartMicros: 2000000, DurationSeconds: 1},
	}
	done := startSlowReplay(w, phases, []slowConnection{
		{kind: "read", bytesPerTick: 64, conn: reader},
		{kind: "write", bytesPerTick: 64, conn: writer},
	})
	results := <-done
	_ = reader.Close()
	_ = writer.Close()
	<-sourceDone
	<-echoDone
	for _, result := range results {
		if result.PauseEnteredQpc < t0+hz || result.PauseExitedQpc < t0+2*hz || result.CompletedQpc < w.T1 {
			t.Fatalf("pause or completion outside its phase: %+v", result)
		}
		steady, recovery := false, false
		for _, operation := range result.Operations {
			if operation.Error != "" || operation.VerifiedBytes == 0 ||
				operation.StartQpc < t0+2*hz && operation.EndQpc >= t0+hz {
				t.Fatalf("slow I/O failed or crossed the pause: %+v", operation)
			}
			steady = steady || operation.Phase == "steady"
			recovery = recovery || operation.Phase == "recovery"
		}
		if !steady || !recovery {
			t.Fatalf("slow group did not progress in both phases: %+v", result)
		}
	}
}

func TestDirectMixedSourcePortsAreDenseAndDisjoint(t *testing.T) {
	s := replaySchedule{Schema: "PrismEqualLoadSchedule/1", Users: 8}
	for i := 0; i < 3000; i++ {
		s.Events = append(s.Events,
			replayEvent{Kind: "churn", User: i % 8},
			replayEvent{Kind: "persistent", User: i % 8})
	}
	ports, err := directReplayPorts(s, 22000)
	if err != nil || len(ports) != 6000 {
		t.Fatalf("fixed plan rejected: %v", err)
	}
	for i := 0; i < 3000; i++ {
		if ports[2*i] != 22008+i || ports[2*i+1] != 22000+i%8 {
			t.Fatalf("source-port mapping differs at request %d", i)
		}
	}
	if _, err := directReplayPorts(s, 65536-3008); err != nil {
		t.Fatalf("last legal block rejected: %v", err)
	}
	if _, err := directReplayPorts(s, 65536-3007); err == nil {
		t.Fatal("source range beyond port 65535 accepted")
	}
	s.Events[0].Kind = "persistent"
	if _, err := directReplayPorts(s, 22000); err == nil {
		t.Fatal("missing short request accepted")
	}
}

func TestDirectReplayCannotRunWithoutVerifiedSourcePlan(t *testing.T) {
	s := replaySchedule{Schema: "PrismEqualLoadSchedule/1", Users: 8, Events: []replayEvent{{Kind: "churn"}}}
	out := runReplay(options{transport: "trojan-direct"}, window{}, nil, s, "plan")
	if out.Status != "failed" || out.Failures != 1 || out.ScheduleSha256 != "plan" {
		t.Fatalf("missing source plan was not rejected: %+v", out)
	}
}
