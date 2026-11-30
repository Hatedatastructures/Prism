package main

import (
	"math"
	"testing"
	"time"
)

func TestDecideDatagramBoundarySoakRunsThroughPayloadGoal(t *testing.T) {
	if ShouldStopAtPayloadGoal("soak", 2*DatagramGoalRecords) {
		t.Fatal("soak sender stopped at the performance payload goal")
	}
	Status, Stop, Failure := DecideDatagramBoundary("soak", 2*DatagramGoalBytes, true, true, false)
	if Status != "completed" || Stop != "soak_duration" || Failure != "" {
		t.Fatalf("duration-only soak stopped at payload goal: status=%s stop=%s error=%s", Status, Stop, Failure)
	}
	Status, Stop, Failure = DecideDatagramBoundary("performance", 2*DatagramGoalBytes, false, false, false)
	if Status != "completed" || Stop != "payload_goal" || Failure != "" {
		t.Fatalf("performance goal was not accepted: status=%s stop=%s error=%s", Status, Stop, Failure)
	}
}

func TestDecideDatagramBoundaryTimeoutIsFailure(t *testing.T) {
	Status, Stop, Failure := DecideDatagramBoundary("performance", DatagramGoalBytes-1, true, true, false)
	if Status != "failed" || Stop != "performance_timeout" || Failure == "" {
		t.Fatalf("performance timeout became success: status=%s stop=%s error=%s", Status, Stop, Failure)
	}
}

func TestAppendMinuteSampleUsesVerifiedDeltaAndRTTWindow(t *testing.T) {
	Observer := NewDatagramLatencyObserver()
	Association := NewDatagramAssociation(1, nil, Observer)
	Transfer := &DatagramTransfer{Associations: []*DatagramAssociation{Association},
		Result: &DatagramClientResult{MinuteSamples: make([]DatagramMinuteSample, 0)}}
	Previous := Transfer.SnapshotLatencies()
	Start := time.Now()
	for Index := uint64(0); Index < 10; Index++ {
		Sent := Start.Add(time.Duration(Index) * time.Second)
		Observer.Observe(Index, Sent, Sent.Add(2*time.Millisecond))
	}
	Association.Verified.Store(10)
	Minute := 0
	Verified, _, Ok := Transfer.AppendMinuteSample(&Minute, Start, Start.Add(time.Minute), 0, Previous)
	if !Ok || Verified != 10 || len(Transfer.Result.MinuteSamples) != 1 {
		t.Fatalf("minute sample failed: verified=%d samples=%d", Verified, len(Transfer.Result.MinuteSamples))
	}
	Sample := Transfer.Result.MinuteSamples[0]
	if Sample.Verified != 10 || math.Abs(Sample.VerifiedPPS-10.0/60.0) > 0.000001 ||
		Sample.RTT == nil || Sample.RTT.SampleCount != 10 ||
		Sample.Jitter == nil || Sample.Jitter.SampleCount != 9 {
		t.Fatalf("unexpected minute sample: %+v", Sample)
	}
}
