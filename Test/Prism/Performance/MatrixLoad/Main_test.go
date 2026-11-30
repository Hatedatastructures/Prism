package main

import (
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestPreconnectedTargetStopsAcceptingAtWindowEnd(t *testing.T) {
	dir := t.TempDir()
	hz, now := clockFrequency(), clockNow()
	windowPath := filepath.Join(dir, "window.json")
	if err := writeJSON(windowPath, window{WarmupQpc: now, T0: now + hz/20, T1: now + hz/10, Frequency: hz}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- runTarget(options{mode: "down", listen: "127.0.0.1:0", ready: filepath.Join(dir, "ready.json"), window: windowPath, output: filepath.Join(dir, "out.json")})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("preconnected target did not stop after its window")
	}
}

func TestDownloadCountsOnlyVerifiedWindowBytes(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	hz := clockFrequency()
	now := clockNow()
	w := window{WarmupQpc: now, T0: now + hz/50, T1: now + hz/5, Frequency: hz}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- produce(writer, w)
		writer.Close()
	}()
	var verified int64
	if err := countRead(reader, w, &verified); err != nil {
		t.Fatal(err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&verified) == 0 {
		t.Fatal("no fully windowed verified bytes")
	}
}

func TestCorruptPayloadIsRejected(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	hz := clockFrequency()
	now := clockNow()
	w := window{WarmupQpc: now, T0: now, T1: now + hz, Frequency: hz}
	go func() {
		defer writer.Close()
		writer.Write([]byte{0, 1, 2})
	}()
	var verified int64
	if err := countRead(reader, w, &verified); err == nil {
		t.Fatal("corrupt data was accepted")
	}
}

func TestWindowRejectsClockMismatch(t *testing.T) {
	path := t.TempDir() + "/window.json"
	if err := writeJSON(path, window{WarmupQpc: 1, T0: 2, T1: 3, Frequency: clockFrequency() + 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := readWindow(path); err == nil {
		t.Fatal("mismatched QPC clock was accepted")
	}
}

func TestWaitUntilDoesNotRunEarly(t *testing.T) {
	hz := clockFrequency()
	deadline := clockNow() + hz/100
	waitUntil(deadline, hz)
	if clockNow() < deadline {
		t.Fatal("barrier released early")
	}
}
