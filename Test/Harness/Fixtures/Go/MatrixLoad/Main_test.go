package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestTargetProduceFailurePreservesClockAndWrappedOsError(t *testing.T) {
	w := window{T0: 100, T1: 400, Frequency: 10}
	err := &net.OpError{Op: "write", Err: &os.SyscallError{Syscall: "wsasend", Err: syscall.Errno(10054)}}
	message := targetProduceFailure(err, w, 175)
	for _, field := range []string{"qpc=175", "qpcFrequency=10", "sinceT0Ticks=75", "untilT1Ticks=225", "osError=10054", "wsasend"} {
		if !strings.Contains(message, field) {
			t.Fatalf("missing %q in %q", field, message)
		}
	}
	if !strings.Contains(targetProduceFailure(io.EOF, w, 175), "osError=unavailable") {
		t.Fatal("an error without an OS code must not invent one")
	}
}

func TestRuntimeTelemetryCapturesAndStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	var verified int64
	batch := &xhttpRuntimeMetrics{}
	stop, err := startRuntimeTelemetry(path, &verified, batch)
	if err != nil {
		t.Fatal(err)
	}
	atomic.StoreInt64(&verified, 123)
	batch.pendingBytes.Store(7)
	batch.flushes.Store(2)
	batch.timerArms.Store(3)
	if err = stop(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Schema    string          `json:"schema"`
		Frequency int64           `json:"frequency"`
		Samples   []runtimeSample `json:"samples"`
	}
	if err = json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Schema != "PrismGoRuntimeTelemetry/2" || got.Frequency <= 0 || len(got.Samples) < 2 || got.Samples[0].Goroutines < 1 || got.Samples[len(got.Samples)-1].Qpc < got.Samples[0].Qpc {
		t.Fatalf("invalid runtime samples: %+v", got)
	}
	last := got.Samples[len(got.Samples)-1]
	if last.WindowCountedBytes != 123 || last.BatchPendingBytes != 7 || last.BatchFlushes != 2 || last.BatchTimerArms != 3 {
		t.Fatalf("invalid diagnostic counters: %+v", last)
	}
	if _, err = startRuntimeTelemetry(path, &verified, batch); err == nil {
		t.Fatal("existing output accepted")
	}
}

func TestPayloadValidationAcrossPatternBoundaries(t *testing.T) {
	pattern := []byte{3, 4, 5, 6}
	for _, offset := range []int64{0, 1, 3, 4, 9} {
		data := make([]byte, 19)
		for i := range data {
			data[i] = pattern[(int(offset)+i)%len(pattern)]
		}
		if !validPayload(data, pattern, offset) {
			t.Fatalf("valid payload rejected at offset %d", offset)
		}
		for _, index := range []int{0, 3, len(data) - 1} {
			data[index] ^= 1
			if validPayload(data, pattern, offset) {
				t.Fatalf("corruption accepted at offset %d index %d", offset, index)
			}
			data[index] ^= 1
		}
	}
}

func TestSamplePayloadMakesItsCoverageExplicit(t *testing.T) {
	pattern := payload()
	data := append([]byte(nil), pattern[:1024]...)
	ok, checked := samplePayload(data, pattern, 0)
	if !ok || checked != 176 {
		t.Fatalf("unexpected sampled validation: ok=%v checked=%d", ok, checked)
	}
	for _, index := range []int{0, 256, 512, 768, 1023} {
		data[index] ^= 1
		if ok, _ = samplePayload(data, pattern, 0); ok {
			t.Fatalf("missed sampled corruption at %d", index)
		}
		data[index] ^= 1
	}
	data[100] ^= 1
	if ok, _ = samplePayload(data, pattern, 0); !ok {
		t.Fatal("unexpectedly checked an unsampled region")
	}
	if validPayload(data, pattern, 0) {
		t.Fatal("full validation failed to detect corruption")
	}
}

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
	var buckets [3]int64
	if err := countRead(reader, w, &verified, nil, false, &buckets); err != nil {
		t.Fatal(err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&verified) == 0 {
		t.Fatal("no fully windowed verified bytes")
	}
	if buckets[0]+buckets[1]+buckets[2] != verified {
		t.Fatalf("bucket totals do not match verified bytes: %v versus %d", buckets, verified)
	}
}

func TestWindowBucketBoundaries(t *testing.T) {
	w := window{T0: 10, T1: 40}
	for _, test := range []struct {
		qpc  int64
		want int
	}{{10, 0}, {19, 0}, {20, 1}, {29, 1}, {30, 2}, {40, 2}} {
		if got := windowBucketIndex(w, test.qpc); got != test.want {
			t.Fatalf("bucket for %d = %d, want %d", test.qpc, got, test.want)
		}
	}
}

func TestXhttpDownloadRejectsEarlyEof(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	hz, now := clockFrequency(), clockNow()
	w := window{WarmupQpc: now, T0: now, T1: now + hz, Frequency: hz}
	go func() {
		defer writer.Close()
		_, _ = writer.Write(payload()[:1])
	}()
	var verified int64
	var buckets [3]int64
	if err := countRead(reader, w, &verified, nil, false, &buckets); err == nil {
		t.Fatal("XHTTP stream ended before T1 without failing")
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
	if err := countRead(reader, w, &verified, nil, false, nil); err == nil {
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

// directSourceTestConn 包装连接并为来源地址测试提供指定本地地址。
type directSourceTestConn struct {
	net.Conn
	local net.Addr
}

func (c directSourceTestConn) LocalAddr() net.Addr { return c.local }

func TestDirectSourceRequiresActualLoopbackPort(t *testing.T) {
	good := directSourceTestConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22008}}
	if port, err := verifyDirectSource(good, 22008); err != nil || port != 22008 {
		t.Fatalf("actual bound source rejected: %d %v", port, err)
	}
	for _, test := range []struct {
		name string
		conn directSourceTestConn
	}{
		{"different port", directSourceTestConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22009}}},
		{"different address", directSourceTestConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 22008}}},
		{"wrong address type", directSourceTestConn{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22008}}},
	} {
		if _, err := verifyDirectSource(test.conn, 22008); err == nil {
			t.Fatalf("%s accepted", test.name)
		}
	}
}

func TestDirectMixedSetupFailureRetainsAbsoluteEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "failure.json")
	o := options{mode: "equal", transport: "trojan-direct", connections: 8, requests: 3000, output: path}
	var verified int64
	if err := runClient(o, &verified); err == nil {
		t.Fatal("missing source plan accepted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result summary
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "failed" || result.Failures != 1 || result.Connections != 0 || result.VerifiedBytes != 0 {
		t.Fatalf("incomplete failure evidence: %+v", result)
	}
}

func TestMixedTargetTreatsEarlyEofAsFailure(t *testing.T) {
	for _, early := range []bool{true, false} {
		t.Run(map[bool]string{true: "early", false: "after-window"}[early], func(t *testing.T) {
			hz, now := clockFrequency(), clockNow()
			t1 := now - 1
			if early {
				t1 = now + 10*hz
			}
			w := window{WarmupQpc: now - 2*hz, T0: now - hz, T1: t1, Frequency: hz}
			path := filepath.Join(t.TempDir(), "window.json")
			if err := writeJSON(path, w); err != nil {
				t.Fatal(err)
			}
			client, target := net.Pipe()
			var verified, failures int64
			var mixed mixedTargetState
			done := make(chan struct{})
			go func() { defer close(done); serveConn(target, path, &verified, &failures, &mixed) }()
			if err := handshakeMixed(client, 3); err != nil {
				client.Close()
				t.Fatal(err)
			}
			_ = client.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("target did not retire")
			}
			receipts := mixed.snapshot()
			if len(receipts) != 1 || receipts[0].User != 3 || receipts[0].EarlyEof != early ||
				(atomic.LoadInt64(&failures) != 0) != early {
				t.Fatalf("early EOF decision differs: failures=%d receipts=%+v", failures, receipts)
			}
		})
	}
}

func TestMixedClientReleaseReceiptsFollowT1(t *testing.T) {
	connections := make([]net.Conn, 8)
	peers := make([]net.Conn, 8)
	ports := make([]int, 8)
	for i := range connections {
		connections[i], peers[i] = net.Pipe()
		ports[i] = 22000 + i
		defer peers[i].Close()
	}
	hz := clockFrequency()
	w := window{T1: clockNow() + hz/50, Frequency: hz}
	receipts := releaseMixedConnections(connections, ports, w)
	if len(receipts) != 8 {
		t.Fatalf("got %d release receipts", len(receipts))
	}
	for i, receipt := range receipts {
		if receipt.User != i || receipt.SourcePort != ports[i] || receipt.ReleaseQpc < w.T1 ||
			receipt.CloseQpc < receipt.ReleaseQpc || receipt.Error != "" {
			t.Fatalf("invalid release receipt: %+v", receipt)
		}
	}
}
