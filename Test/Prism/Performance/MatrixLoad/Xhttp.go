package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"time"
)

// Each group has its own transport, a single allowed TCP dial and a set of
// simultaneously open HTTP/2 responses. This makes the physical connection
// and stream counts observable rather than inferred from SOCKS connections.
type xhttpConnectionEvidence struct {
	Index        int    `json:"index"`
	Local        string `json:"local"`
	Remote       string `json:"remote"`
	Alpn         string `json:"alpn"`
	TlsVerified  bool   `json:"tlsVerified"`
	DialAttempts int    `json:"dialAttempts"`
	ReadyStreams int    `json:"readyStreams"`
}

type xhttpEvidence struct {
	PhysicalConnections  int                       `json:"physicalConnections"`
	StreamsPerConnection int                       `json:"streamsPerConnection"`
	TotalStreams         int                       `json:"totalStreams"`
	Connections          []xhttpConnectionEvidence `json:"connections"`
}

type xhttpGroup struct {
	mu        sync.Mutex
	evidence  xhttpConnectionEvidence
	transport *http.Transport
}

type xhttpStream struct {
	reader io.ReadCloser
	writer *io.PipeWriter
	cancel context.CancelFunc
	local  net.Addr
	remote net.Addr
}

func (s *xhttpStream) Read(b []byte) (int, error)  { return s.reader.Read(b) }
func (s *xhttpStream) Write(b []byte) (int, error) { return s.writer.Write(b) }
func (s *xhttpStream) CloseWrite() error           { return s.writer.Close() }
func (s *xhttpStream) Close() error {
	s.cancel()
	_ = s.writer.Close()
	return s.reader.Close()
}
func (s *xhttpStream) LocalAddr() net.Addr  { return s.local }
func (s *xhttpStream) RemoteAddr() net.Addr { return s.remote }
func (s *xhttpStream) SetDeadline(time.Time) error {
	return errors.New("per-stream deadlines are unsupported")
}
func (s *xhttpStream) SetReadDeadline(time.Time) error {
	return errors.New("per-stream deadlines are unsupported")
}
func (s *xhttpStream) SetWriteDeadline(time.Time) error {
	return errors.New("per-stream deadlines are unsupported")
}

func xhttpHeader(uuid, target string, mode byte) ([]byte, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(id) != 16 {
		return nil, errors.New("invalid VLESS UUID")
	}
	address, err := net.ResolveTCPAddr("tcp4", target)
	if err != nil || address.IP.To4() == nil || address.Port < 1 || address.Port > 65535 {
		return nil, errors.New("XHTTP target must be an IPv4 endpoint")
	}
	header := make([]byte, 19, 27)
	copy(header[1:17], id)
	header[18] = 1 // VLESS TCP command.
	header = append(header, byte(address.Port>>8), byte(address.Port), 1)
	header = append(header, address.IP.To4()...)
	return append(header, mode), nil
}

func newXhttpGroup(index int, address string, config *tls.Config) *xhttpGroup {
	group := &xhttpGroup{evidence: xhttpConnectionEvidence{Index: index}}
	group.transport = &http.Transport{
		ForceAttemptHTTP2: true,
		MaxConnsPerHost:   1,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			group.mu.Lock()
			group.evidence.DialAttempts++
			attempt := group.evidence.DialAttempts
			group.mu.Unlock()
			if attempt != 1 {
				return nil, errors.New("XHTTP group attempted a second physical connection")
			}
			raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", address)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, config.Clone())
			if err = conn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			state := conn.ConnectionState()
			if state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 {
				conn.Close()
				return nil, errors.New("XHTTP requires verified TLS and ALPN h2")
			}
			group.mu.Lock()
			group.evidence.Local = conn.LocalAddr().String()
			group.evidence.Remote = conn.RemoteAddr().String()
			group.evidence.Alpn = state.NegotiatedProtocol
			group.evidence.TlsVerified = len(state.VerifiedChains) != 0
			group.mu.Unlock()
			return conn, nil
		},
	}
	return group
}

func (g *xhttpGroup) open(header []byte) (net.Conn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	got := make(chan httptrace.GotConnInfo, 1)
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { got <- info }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, "https://example.org/xhttp/", reader)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Referer", "https://example.org/xhttp/?x_padding=X")
	type result struct {
		stream net.Conn
		err    error
	}
	done := make(chan result, 1)
	go func() {
		writeDone := make(chan error, 1)
		go func() { writeDone <- writeAll(writer, header) }()
		resp, e := g.transport.RoundTrip(req)
		if e != nil {
			done <- result{err: e}
			return
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" || len(resp.TLS.VerifiedChains) == 0 {
			status, proto := resp.StatusCode, resp.Proto
			tlsVerified := resp.TLS != nil && resp.TLS.NegotiatedProtocol == "h2" && len(resp.TLS.VerifiedChains) != 0
			resp.Body.Close()
			done <- result{err: fmt.Errorf("XHTTP response rejected: status=%d proto=%s tlsVerified=%t", status, proto, tlsVerified)}
			return
		}
		info := <-got
		g.mu.Lock()
		same := info.Conn.LocalAddr().String() == g.evidence.Local && info.Conn.RemoteAddr().String() == g.evidence.Remote
		g.mu.Unlock()
		if !same {
			resp.Body.Close()
			done <- result{err: errors.New("XHTTP stream used an unexpected physical connection")}
			return
		}
		if e = <-writeDone; e != nil {
			resp.Body.Close()
			done <- result{err: e}
			return
		}
		var reply [2]byte
		if _, e = io.ReadFull(resp.Body, reply[:]); e == nil && (reply[0] != 0 || reply[1] != 0) {
			e = errors.New("unexpected VLESS response")
		}
		if e == nil {
			var ack [1]byte
			_, e = io.ReadFull(resp.Body, ack[:])
			if e == nil && ack[0] != 0x7f {
				e = errors.New("unexpected target readiness byte")
			}
		}
		if e != nil {
			resp.Body.Close()
			done <- result{err: e}
			return
		}
		done <- result{stream: &xhttpStream{reader: resp.Body, writer: writer, cancel: cancel, local: info.Conn.LocalAddr(), remote: info.Conn.RemoteAddr()}}
	}()
	select {
	case result := <-done:
		if result.err != nil {
			cancel()
			writer.CloseWithError(result.err)
			return nil, result.err
		}
		g.mu.Lock()
		g.evidence.ReadyStreams++
		g.mu.Unlock()
		return result.stream, nil
	case <-time.After(20 * time.Second):
		cancel()
		writer.CloseWithError(context.DeadlineExceeded)
		return nil, errors.New("XHTTP stream readiness timed out")
	}
}

func openXhttp(o options, mode byte, config *tls.Config, uuid string) ([]net.Conn, *xhttpEvidence, error) {
	header, err := xhttpHeader(uuid, o.target, mode)
	if err != nil {
		return nil, nil, err
	}
	if config.InsecureSkipVerify || config.RootCAs == nil || config.ServerName == "" {
		return nil, nil, errors.New("XHTTP requires certificate verification and SNI")
	}
	config = config.Clone()
	config.NextProtos = []string{"h2"}
	streams := make([]net.Conn, 0, o.connections*o.streamsPerConnection)
	groups := make([]*xhttpGroup, 0, o.connections)
	cleanup := func() {
		for _, stream := range streams {
			_ = stream.Close()
		}
		for _, group := range groups {
			group.transport.CloseIdleConnections()
		}
	}
	evidence := &xhttpEvidence{StreamsPerConnection: o.streamsPerConnection}
	seen := map[string]bool{}
	for i := 0; i < o.connections; i++ {
		group := newXhttpGroup(i, o.proxy, config)
		groups = append(groups, group)
		for j := 0; j < o.streamsPerConnection; j++ {
			stream, e := group.open(header)
			if e != nil {
				cleanup()
				return nil, nil, fmt.Errorf("XHTTP connection %d stream %d: %w", i, j, e)
			}
			streams = append(streams, stream)
		}
		item := group.evidence
		if item.DialAttempts != 1 || item.ReadyStreams != o.streamsPerConnection || seen[item.Local] {
			cleanup()
			return nil, nil, errors.New("XHTTP physical connection or stream count mismatch")
		}
		seen[item.Local] = true
		evidence.Connections = append(evidence.Connections, item)
	}
	evidence.PhysicalConnections = len(groups)
	evidence.TotalStreams = len(streams)
	return streams, evidence, nil
}

func openXhttpConnections(o options, mode byte) ([]net.Conn, *xhttpEvidence, error) {
	cert, err := os.ReadFile(os.Getenv("PRISM_HARNESS_CA_PATH"))
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return nil, nil, errors.New("invalid XHTTP test CA")
	}
	return openXhttp(o, mode, &tls.Config{RootCAs: roots, ServerName: "example.org", MinVersion: tls.VersionTLS12}, os.Getenv("PRISM_HARNESS_UUID"))
}
