package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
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
