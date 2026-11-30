package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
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
	o := options{proxy: server.Listener.Addr().String(), target: "127.0.0.1:20000", connections: 2, streamsPerConnection: 2}
	streams, evidence, err := openXhttp(o, 'D', &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}, "00112233-4455-6677-8899-aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, stream := range streams {
			_ = stream.Close()
		}
	}()
	if evidence.PhysicalConnections != 2 || evidence.TotalStreams != 4 || len(evidence.Connections) != 2 {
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

func TestXhttpRejectsUnverifiedTls(t *testing.T) {
	o := options{target: "127.0.0.1:80", connections: 1, streamsPerConnection: 1}
	if _, _, err := openXhttp(o, 'D', &tls.Config{InsecureSkipVerify: true}, "00112233-4455-6677-8899-aabbccddeeff"); err == nil {
		t.Fatal("unverified TLS was accepted")
	}
}
