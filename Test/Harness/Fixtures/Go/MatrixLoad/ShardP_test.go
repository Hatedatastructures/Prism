package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestXhttpShardProcessHelper(t *testing.T) {
	if os.Getenv("PRISM_XHTTP_SHARD_HELPER") != "1" {
		return
	}
	start, err := strconv.Atoi(os.Getenv("PRISM_XHTTP_SHARD_START"))
	if err != nil {
		t.Fatal(err)
	}
	o := options{role: "client", mode: "down", proxy: os.Getenv("PRISM_XHTTP_TEST_PROXY"), target: "127.0.0.1:20000", ready: os.Getenv("PRISM_XHTTP_TEST_READY"), window: os.Getenv("PRISM_XHTTP_TEST_WINDOW"), output: os.Getenv("PRISM_XHTTP_TEST_OUTPUT"), connections: 8, connectionStart: start, streamsPerConnection: 1, totalStreams: 8, transport: "xhttp-direct"}
	var verified int64
	if err := runClient(o, &verified); err != nil {
		t.Fatal(err)
	}
}

func xhttpTestCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.org"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	pair, err := tls.X509KeyPair(certificate, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certificate
}

func TestXhttpEightProcessesValidateCompleteWindows(t *testing.T) {
	pair, certificate := xhttpTestCertificate(t)
	ready := make(chan struct{}, 64)
	begin := make(chan struct{})
	var w window
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
		var header [27]byte
		if req.ProtoMajor != 2 || req.URL.Path != "/xhttp/" {
			return
		}
		if _, err := io.ReadFull(req.Body, header[:]); err != nil || header[18] != 1 || header[26] != 'D' {
			return
		}
		out.WriteHeader(http.StatusOK)
		_, _ = out.Write([]byte{0, 0, 0x7f})
		out.(http.Flusher).Flush()
		ready <- struct{}{}
		select {
		case <-begin:
		case <-req.Context().Done():
			return
		}
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		data := payload()[:1024]
		for {
			select {
			case <-ticker.C:
				if clockNow() >= w.T1 {
					return
				}
				if _, err := out.Write(data); err != nil {
					return
				}
				out.(http.Flusher).Flush()
			case <-req.Context().Done():
				return
			}
		}
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, certificate, 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type childResult struct {
		index int
		err   error
		text  string
	}
	done := make(chan childResult, 8)
	paths := make([]string, 8)
	pids := make([]int, 8)
	windowPath := filepath.Join(dir, "window.json")
	for i := 0; i < 8; i++ {
		paths[i] = filepath.Join(dir, fmt.Sprintf("client-%d.json", i))
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestXhttpShardProcessHelper$")
		cmd.Env = append(os.Environ(), "PRISM_XHTTP_SHARD_HELPER=1", fmt.Sprintf("PRISM_XHTTP_SHARD_START=%d", i*8), "PRISM_XHTTP_TEST_PROXY="+server.Listener.Addr().String(), "PRISM_XHTTP_TEST_READY="+filepath.Join(dir, fmt.Sprintf("client-%d-ready.json", i)), "PRISM_XHTTP_TEST_WINDOW="+windowPath, "PRISM_XHTTP_TEST_OUTPUT="+paths[i], "PRISM_HARNESS_CA_PATH="+ca, "PRISM_HARNESS_UUID=00112233-4455-6677-8899-aabbccddeeff", "PRISM_HARNESS_SAMPLE_VALIDATE=0", "GOMAXPROCS=1")
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pids[i] = cmd.Process.Pid
		go func(index int) { done <- childResult{index: index, err: cmd.Wait(), text: output.String()} }(i)
	}
	for i := 0; i < 64; i++ {
		select {
		case <-ready:
		case result := <-done:
			t.Fatalf("client %d ended before readiness: %v %s", result.index, result.err, result.text)
		case <-ctx.Done():
			t.Fatal("clients did not establish 64 H2 streams")
		}
	}
	hz, now := clockFrequency(), clockNow()
	w = window{WarmupQpc: now + hz/10, T0: now + hz/5, T1: now + 11*hz/10, Frequency: hz}
	if err := writeJSON(windowPath, w); err != nil {
		t.Fatal(err)
	}
	close(begin)
	for i := 0; i < 8; i++ {
		select {
		case result := <-done:
			if result.err != nil {
				t.Fatalf("client %d failed: %v %s", result.index, result.err, result.text)
			}
		case <-ctx.Done():
			t.Fatal("clients did not finish")
		}
	}
	locals := map[string]bool{}
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var result summary
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		if result.Pid != pids[i] || result.Failures != 0 || result.VerifiedBytes <= 0 || result.CheckedBytes != result.VerifiedBytes || result.CompletedQpc < w.T1 || len(result.WindowBuckets) != 3 || result.WindowBuckets[0] <= 0 || result.WindowBuckets[1] <= 0 || result.WindowBuckets[2] <= 0 || result.WindowBuckets[0]+result.WindowBuckets[1]+result.WindowBuckets[2] != result.VerifiedBytes || result.Xhttp == nil || result.Xhttp.ConnectionStart != i*8 || result.Xhttp.PhysicalConnections != 8 || result.Xhttp.TotalStreams != 8 || len(result.Xhttp.Connections) != 8 {
			t.Fatalf("invalid result for shard %d: %+v", i, result)
		}
		for j, c := range result.Xhttp.Connections {
			if c.Index != i*8+j || !c.TlsVerified || c.Alpn != "h2" || c.DialAttempts != 1 || c.ReadyStreams != 1 || locals[c.Local] {
				t.Fatalf("invalid connection %d in shard %d: %+v", j, i, c)
			}
			locals[c.Local] = true
		}
	}
	if len(locals) != 64 {
		t.Fatalf("observed %d unique physical connections", len(locals))
	}
}
