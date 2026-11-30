package main

import (
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestDatagramDurationPercentilesUseNearestRank(t *testing.T) {
	Values := make([]time.Duration, 0, 100)
	for Index := 1; Index <= 100; Index++ {
		Values = append(Values, time.Duration(Index)*time.Millisecond)
	}
	Stats := SummarizeDatagramDurations(Values)
	if Stats == nil || Stats.SampleCount != 100 || Stats.QuantileSource != "raw_exact" {
		t.Fatalf("unexpected duration stats: %+v", Stats)
	}
	if Stats.PercentilesMS.P50 != 50 || Stats.PercentilesMS.P95 != 95 || Stats.PercentilesMS.P99 != 99 {
		t.Fatalf("unexpected percentiles: %+v", Stats.PercentilesMS)
	}
}

func TestDatagramLatencyObserverComputesRTTAndRFC3550Jitter(t *testing.T) {
	Observer := NewDatagramLatencyObserver()
	Start := time.Now()
	Observer.Observe(0, Start, Start.Add(time.Millisecond))
	Observer.Observe(1, Start.Add(time.Second), Start.Add(time.Second+3*time.Millisecond))
	Observer.Observe(2, Start.Add(2*time.Second), Start.Add(2*time.Second+2*time.Millisecond))
	Report := Observer.Report()
	if Report.SampleCount != 3 || Report.RTT == nil || Report.RTT.PercentilesMS.P50 != 2 {
		t.Fatalf("unexpected RTT report: %+v", Report)
	}
	if Report.Jitter == nil || Report.Jitter.SampleCount != 2 {
		t.Fatalf("unexpected jitter report: %+v", Report)
	}
	if math.Abs(Report.Jitter.PercentilesMS.P99-0.1796875) > 0.000001 {
		t.Fatalf("unexpected RFC3550 jitter: %.9f", Report.Jitter.PercentilesMS.P99)
	}
	if len(Report.RawSamples) != 3 || Report.RawSamples[0].JitterMS != nil ||
		Report.RawSamples[1].JitterMS == nil || Report.RawSamples[2].JitterMS == nil {
		t.Fatalf("unexpected bounded raw samples: %+v", Report.RawSamples)
	}
}

func TestDatagramLatencyObserverBoundsRawSamplesWithoutLosingPopulation(t *testing.T) {
	Observer := NewDatagramLatencyObserver()
	Observer.RawLimit = 2
	Start := time.Now()
	for Index := uint64(0); Index < 100; Index++ {
		Sent := Start.Add(time.Duration(Index) * time.Second)
		Observer.Observe(Index, Sent, Sent.Add(time.Millisecond+time.Duration(Index)*time.Microsecond))
	}
	Report := Observer.Report()
	if Report.SampleCount != 100 || Report.RawSampleCount != 2 || Report.RawOmitted != 98 {
		t.Fatalf("raw bound lost population metadata: %+v", Report)
	}
	if Report.RTT == nil || Report.RTT.SampleCount != 100 ||
		Report.RTT.QuantileSource != "histogram_approx" {
		t.Fatalf("bounded raw samples did not preserve population stats: %+v", Report.RTT)
	}
}

func TestDatagramMeasurementJSONUsesExplicitNull(t *testing.T) {
	Result := DatagramClientResult{Workload: "soak", Measurement: NewDatagramMeasurementResult(),
		MinuteSamples: make([]DatagramMinuteSample, 0),
		Associations:  []DatagramAssociationResult{{Association: 1}}}
	Encoded, Err := json.Marshal(Result)
	if Err != nil {
		t.Fatal(Err)
	}
	var Object map[string]json.RawMessage
	if Err = json.Unmarshal(Encoded, &Object); Err != nil {
		t.Fatal(Err)
	}
	for _, Key := range []string{"dial_started_utc", "dial_ready_utc", "dial_duration_ms", "dial_error"} {
		if string(Object[Key]) != "null" {
			t.Fatalf("%s is not explicit null: %s", Key, Object[Key])
		}
	}
	if string(Object["workload"]) != `"soak"` || string(Object["minute_samples"]) != "[]" {
		t.Fatalf("workload or minute sample container is not explicit: workload=%s minute_samples=%s",
			Object["workload"], Object["minute_samples"])
	}
	var Measurement map[string]json.RawMessage
	if Err = json.Unmarshal(Object["measurement"], &Measurement); Err != nil {
		t.Fatal(Err)
	}
	for _, Key := range []string{"setup_ms", "first_payload_ms", "latency"} {
		if string(Measurement[Key]) != "null" {
			t.Fatalf("measurement.%s is not explicit null: %s", Key, Measurement[Key])
		}
	}
	var Associations []map[string]json.RawMessage
	if Err = json.Unmarshal(Object["associations"], &Associations); Err != nil {
		t.Fatal(Err)
	}
	Association := Associations[0]
	if string(Association["latency"]) != "null" {
		t.Fatalf("association latency is not explicit null: %s", Association["latency"])
	}
	var Setup map[string]json.RawMessage
	if Err = json.Unmarshal(Association["setup"], &Setup); Err != nil {
		t.Fatal(Err)
	}
	for _, Key := range []string{"started_utc", "ready_utc", "duration_ms", "error"} {
		if string(Setup[Key]) != "null" {
			t.Fatalf("association.setup.%s is not explicit null: %s", Key, Setup[Key])
		}
	}
	var FirstPayload map[string]json.RawMessage
	if Err = json.Unmarshal(Association["first_payload"], &FirstPayload); Err != nil {
		t.Fatal(Err)
	}
	for _, Key := range []string{"sent_utc", "verified_echo_utc", "rtt_ms", "error"} {
		if string(FirstPayload[Key]) != "null" {
			t.Fatalf("association.first_payload.%s is not explicit null: %s", Key, FirstPayload[Key])
		}
	}
}

func TestObserverOffKeepsWireAccountingWithoutLatencySamples(t *testing.T) {
	Association := NewDatagramAssociation(1, nil, nil)
	Association.ObservationClock = func() time.Time {
		t.Fatal("observer-off path read the observation clock")
		return time.Time{}
	}
	Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
	if !Ok {
		t.Fatal("reserve failed")
	}
	Association.CompleteWrite(Sequence, true)
	if !Association.Observe(Sequence) {
		t.Fatal("reply rejected")
	}
	if Association.Latency != nil || !Association.FirstPayloadSent.IsZero() ||
		Association.Verified.Load() != 1 {
		t.Fatalf("observer-off path changed wire accounting: latency=%v first=%v verified=%d",
			Association.Latency, Association.FirstPayloadSent, Association.Verified.Load())
	}
	Latency, FirstPayload := associationMeasurements(Association, false)
	if Latency != nil || FirstPayload.RTTMS != nil || FirstPayload.Status != "observer_disabled" {
		t.Fatalf("observer-off model emitted latency: latency=%+v first=%+v", Latency, FirstPayload)
	}
	if MergeDatagramLatencyObservers([]*DatagramLatencyObserver{nil, nil}) != nil {
		t.Fatal("observer-off run aggregate was not null")
	}
}

func TestObserverOffPerDatagramObservationDoesNotAllocate(t *testing.T) {
	Prepare := func() []*DatagramAssociation {
		Associations := make([]*DatagramAssociation, 64)
		for Index := range Associations {
			Association := NewDatagramAssociation(Index+1, nil, nil)
			Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
			if !Ok {
				t.Fatal("reserve failed")
			}
			Association.CompleteWrite(Sequence, true)
			Associations[Index] = Association
		}
		return Associations
	}
	Batches := [][]*DatagramAssociation{Prepare(), Prepare()}
	Call := 0
	Allocs := testing.AllocsPerRun(1, func() {
		for _, Association := range Batches[Call] {
			if !Association.Observe(0) {
				t.Fatal("reply rejected")
			}
		}
		Call++
	})
	if Allocs != 0 {
		t.Fatalf("observer-off per-datagram path allocated %.2f objects", Allocs)
	}
}

func TestFirstPayloadUsesVerifiedEchoTimestamp(t *testing.T) {
	Observer := NewDatagramLatencyObserver()
	Association := NewDatagramAssociation(1, nil, Observer)
	Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
	if !Ok || Sequence != 0 {
		t.Fatal("reserve failed")
	}
	Sent := Association.WindowEpoch.Add(time.Millisecond)
	Association.WindowMutex.Lock()
	Association.WindowEntries[Association.WindowBySequence[Sequence]].SentAt = Sent
	Association.FirstPayloadSent = Sent
	Association.WindowMutex.Unlock()
	Association.CompleteWrite(Sequence, true)
	Received := Sent.Add(2 * time.Millisecond)
	if !Association.ObserveAt(Sequence, Received) {
		t.Fatal("verified echo rejected")
	}
	Latency, FirstPayload := associationMeasurements(Association, true)
	if Latency == nil || Latency.SampleCount != 1 {
		t.Fatalf("verified RTT missing: %+v", Latency)
	}
	if FirstPayload.Status != "completed" || FirstPayload.RTTMS == nil ||
		math.Abs(*FirstPayload.RTTMS-2) > 0.000001 {
		t.Fatalf("first payload did not use verified echo: %+v", FirstPayload)
	}
}

func TestExpiredEchoIsInvalidLatencyNotSuccessfulUpperBound(t *testing.T) {
	Observer := NewDatagramLatencyObserver()
	Association := NewDatagramAssociation(1, nil, Observer)
	Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
	if !Ok || Sequence != 0 {
		t.Fatal("reserve failed")
	}
	Association.CompleteWrite(Sequence, true)
	Association.ReclaimExpired(Association.WindowEpoch.Add(2 * time.Second))
	if !Association.ObserveAt(Sequence, Association.WindowEpoch.Add(2500*time.Millisecond)) {
		t.Fatal("late reply rejected")
	}
	Latency, FirstPayload := associationMeasurements(Association, true)
	if Latency == nil || Latency.SampleCount != 0 || Latency.RTT != nil ||
		Latency.LateSamples != 1 {
		t.Fatalf("late echo entered successful latency: %+v", Latency)
	}
	if FirstPayload.Status != "late_rejected" || FirstPayload.RTTMS != nil {
		t.Fatalf("timeout became a successful first-payload sample: %+v", FirstPayload)
	}
}

func TestFailedSetupHasNullSuccessfulDuration(t *testing.T) {
	Start := time.Now()
	Setup := NewDatagramSetupResult(Start, time.Time{}, "failed", "setup_timeout")
	if Setup.StartedUTC == nil || Setup.ReadyUTC != nil || Setup.DurationMS != nil ||
		Setup.Error == nil || *Setup.Error != "setup_timeout" {
		t.Fatalf("unexpected failed setup sample: %+v", Setup)
	}
}
