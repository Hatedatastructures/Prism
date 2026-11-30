package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestEqualPatternAtAcrossBoundary(t *testing.T) {
	Pattern := NewDurationPattern(64)
	Data := append(append([]byte(nil), Pattern[60:]...), Pattern[:12]...)

	if !EqualPatternAt(Data, Pattern, 60) {
		t.Fatal("valid fragment was rejected across the pattern boundary")
	}
	Data[5] ^= 0xff
	if EqualPatternAt(Data, Pattern, 60) {
		t.Fatal("corrupt fragment was accepted across the pattern boundary")
	}
}

func TestDurationOptions(t *testing.T) {
	Bytes, Streams, Error := BytesAndStreams(Options{
		Workload: "single", SingleBytes: DefaultSingleBytes, DurationSeconds: 300,
	})
	if Error != nil || Bytes != 0 || Streams != 1 {
		t.Fatalf("duration bytes/streams = %d/%d, error = %v", Bytes, Streams, Error)
	}
	if Timeout := OperationTimeout(Options{DurationSeconds: 300}); Timeout != 330*time.Second {
		t.Fatalf("duration timeout = %s, want 5m30s", Timeout)
	}
}

func TestDurationOptionsRejectUpload(t *testing.T) {
	_, _, Error := BytesAndStreams(Options{Workload: "upload", DurationSeconds: 1})
	if Error == nil || !strings.Contains(Error.Error(), "duration") {
		t.Fatalf("duration upload error = %v", Error)
	}
}

func TestDurationPatternHasNoAllZeroPrefix(t *testing.T) {
	Pattern := NewDurationPattern(256)
	if bytes.Equal(Pattern[:64], make([]byte, 64)) {
		t.Fatal("duration pattern begins with an all-zero prefix")
	}
}
