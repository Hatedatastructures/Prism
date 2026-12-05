package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestXhttpStreamsShareOnlyTheirAssignedPhysicalConnection(t *testing.T) {
	var mu sync.Mutex
	active := map[string]int{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := make([]byte, 27)
		if r.ProtoMajor != 2 || r.URL.Path != "/xhttp/" || r.Header.Get("Referer") != "https://example.org/xhttp/?x_padding=X" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if _, err := io.ReadFull(r.Body, header); err != nil || header[18] != 1 || header[21] != 1 || header[26] != 'D' {
			http.Error(w, "bad VLESS header", http.StatusBadRequest)
			return
		}
		mu.Lock()
		active[r.RemoteAddr]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0x7f})
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	o := options{proxy: server.Listener.Addr().String(), target: "127.0.0.1:20000", connections: 2, connectionStart: 4, streamsPerConnection: 2}
	streams, evidence, err := openXhttp(o, 'D', &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}, "00112233-4455-6677-8899-aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, stream := range streams {
			_ = stream.Close()
		}
	}()
	if evidence.PhysicalConnections != 2 || evidence.ConnectionStart != 4 || evidence.TotalStreams != 4 || len(evidence.Connections) != 2 || evidence.Connections[0].Index != 4 || evidence.Connections[1].Index != 5 {
		t.Fatalf("unexpected evidence: %+v", evidence)
	}
	for _, connection := range evidence.Connections {
		if connection.DialAttempts != 1 || connection.ReadyStreams != 2 || connection.Alpn != "h2" || !connection.TlsVerified {
			t.Fatalf("unexpected connection evidence: %+v", connection)
		}
	}
	mu.Lock()
	counts := []int{}
	for _, count := range active {
		counts = append(counts, count)
	}
	mu.Unlock()
	sort.Ints(counts)
	if len(counts) != 2 || counts[0] != 2 || counts[1] != 2 {
		t.Fatalf("server observed streams per TCP connection: %v", counts)
	}
}

// recordingXhttpConn 包装连接并同步记录写入内容。
type recordingXhttpConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

// blockingXhttpConn 包装连接并通知测试写入已经开始。
type blockingXhttpConn struct {
	net.Conn
	started chan struct{}
}

func (c *blockingXhttpConn) Write(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Write(p)
}

func TestXhttpBatchCloseInterruptsBlockedFlush(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	raw := &blockingXhttpConn{Conn: left, started: make(chan struct{})}
	metrics := &xhttpRuntimeMetrics{}
	c := &xhttpBatchConn{Conn: raw, enabled: true, metrics: metrics}
	if _, err := c.Write([]byte("blocked")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-raw.started:
	case <-time.After(time.Second):
		t.Fatal("flush did not start")
	}
	if metrics.pendingBytes.Load() != 7 || metrics.flushes.Load() != 1 || metrics.timerArms.Load() != 1 {
		t.Fatal("diagnostic counters missed the blocked flush")
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("close did not interrupt flush")
	}
	if metrics.pendingBytes.Load() != 0 {
		t.Fatal("diagnostic counter retained bytes after close")
	}
	if _, err := c.Write([]byte("late")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

func (c *recordingXhttpConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestXhttpBatchCoalescesAndFlushes(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	raw := &recordingXhttpConn{Conn: left}
	c := &xhttpBatchConn{Conn: raw, enabled: true}
	defer c.Close()
	// Hold the timer callback behind mu while accumulating deterministic input.
	c.mu.Lock()
	c.pending = append(c.pending, []byte("one")...)
	c.pending = append(c.pending, []byte("two")...)
	if err := c.flushLocked(); err != nil {
		t.Fatal(err)
	}
	c.mu.Unlock()
	if len(raw.writes) != 1 || !bytes.Equal(raw.writes[0], []byte("onetwo")) {
		t.Fatalf("unexpected writes: %q", raw.writes)
	}
	if n, err := c.Write([]byte("timer")); err != nil || n != 5 {
		t.Fatalf("write %d: %v", n, err)
	}
	deadline := time.After(time.Second)
	for {
		raw.mu.Lock()
		done := len(raw.writes) == 2 && bytes.Equal(raw.writes[1], []byte("timer"))
		raw.mu.Unlock()
		if done {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timer did not flush")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestXhttpRejectsUnverifiedTls(t *testing.T) {
	o := options{target: "127.0.0.1:80", connections: 1, streamsPerConnection: 1}
	if _, _, err := openXhttp(o, 'D', &tls.Config{InsecureSkipVerify: true}, "00112233-4455-6677-8899-aabbccddeeff"); err == nil {
		t.Fatal("unverified TLS was accepted")
	}
}
