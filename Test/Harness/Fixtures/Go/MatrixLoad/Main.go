// MatrixLoad generates real loopback traffic through a SOCKS5 front.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/pprof"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const blockSize = 64 * 1024

// runtimeSample 保存某个时刻的 Go 运行时指标采样。
type runtimeSample struct {
	Qpc                int64  `json:"qpc"`
	Goroutines         int    `json:"goroutines"`
	HeapAlloc          uint64 `json:"heapAlloc"`
	HeapInuse          uint64 `json:"heapInuse"`
	HeapObjects        uint64 `json:"heapObjects"`
	TotalAlloc         uint64 `json:"totalAlloc"`
	NumGC              uint32 `json:"numGC"`
	PauseTotalNs       uint64 `json:"pauseTotalNs"`
	WindowCountedBytes int64  `json:"windowCountedBytes"`
	BatchPendingBytes  int64  `json:"batchPendingBytes"`
	BatchFlushes       uint64 `json:"batchFlushes"`
	BatchTimerArms     uint64 `json:"batchTimerArms"`
}

func startRuntimeTelemetry(path string, verified *int64, batch *xhttpRuntimeMetrics) (func() error, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("runtime telemetry output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	stop, done := make(chan struct{}), make(chan struct{})
	var samples []runtimeSample
	capture := func() {
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		sample := runtimeSample{Qpc: clockNow(), Goroutines: runtime.NumGoroutine(), HeapAlloc: stats.HeapAlloc, HeapInuse: stats.HeapInuse, HeapObjects: stats.HeapObjects, TotalAlloc: stats.TotalAlloc, NumGC: stats.NumGC, PauseTotalNs: stats.PauseTotalNs, WindowCountedBytes: atomic.LoadInt64(verified)}
		if batch != nil {
			sample.BatchPendingBytes = batch.pendingBytes.Load()
			sample.BatchFlushes = batch.flushes.Load()
			sample.BatchTimerArms = batch.timerArms.Load()
		}
		samples = append(samples, sample)
	}
	go func() {
		defer close(done)
		capture()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				capture()
			case <-stop:
				capture()
				return
			}
		}
	}()
	return func() error {
		close(stop)
		<-done
		return writeJSON(path, map[string]any{"schema": "PrismGoRuntimeTelemetry/2", "frequency": clockFrequency(), "samples": samples})
	}, nil
}

// window 保存预热与测量窗口的 QPC 边界和频率。
type window struct {
	WarmupQpc int64 `json:"warmupQpc"`
	T0        int64 `json:"t0"`
	T1        int64 `json:"t1"`
	Frequency int64 `json:"qpcFrequency"`
}

// options 保存矩阵负载程序的启动和请求选项。
type options struct {
	role, mode, listen, proxy, target, ready, window, output string
	schedule                                                 string
	requestDeadline                                          time.Time
	connections, requests, rate, payload, slowReadBytes      int
	streamsPerConnection, totalStreams                       int
	connectionStart                                          int
	transport                                                string
	sourceStart                                              int
	replayPorts                                              []int
	directTLS                                                *tls.Config
	directAuth                                               string
	xhttpMetrics                                             *xhttpRuntimeMetrics
}

// request 记录一次请求的身份、阶段时间和结果。
type request struct {
	Index          int    `json:"index"`
	SourcePort     int    `json:"sourcePort,omitempty"`
	SourceVerified bool   `json:"sourceVerified,omitempty"`
	ScheduledQpc   int64  `json:"scheduledQpc"`
	StartQpc       int64  `json:"startQpc"`
	DialQpc        int64  `json:"dialQpc,omitempty"`
	TlsReadyQpc    int64  `json:"tlsReadyQpc,omitempty"`
	ProxyReadyQpc  int64  `json:"proxyReadyQpc,omitempty"`
	ReadyQpc       int64  `json:"readyQpc,omitempty"`
	FirstQpc       int64  `json:"firstByteQpc,omitempty"`
	CompleteQpc    int64  `json:"completeQpc,omitempty"`
	User           int    `json:"user"`
	Kind           string `json:"kind,omitempty"`
	PayloadBytes   int    `json:"payloadBytes,omitempty"`
	Close          string `json:"close,omitempty"`
	Error          string `json:"error,omitempty"`
}

// summary 汇总一次矩阵负载运行的配置和观察结果。
type summary struct {
	Role                 string               `json:"role"`
	Mode                 string               `json:"mode"`
	Pid                  int                  `json:"pid"`
	QpcFrequency         int64                `json:"qpcFrequency"`
	Window               window               `json:"window"`
	Connections          int                  `json:"connections"`
	TrojanSourcePorts    []int                `json:"trojanSourcePorts,omitempty"`
	PersistentReleases   []persistentRelease  `json:"persistentReleases,omitempty"`
	MixedTargetReceipts  []mixedTargetReceipt `json:"mixedTargetReceipts,omitempty"`
	FailedSourcePort     int                  `json:"failedSourcePort,omitempty"`
	FailedSourceVerified bool                 `json:"failedSourceVerified,omitempty"`
	Error                string               `json:"error,omitempty"`
	VerifiedBytes        int64                `json:"verifiedBytes"`
	Failures             int64                `json:"failures"`
	Requests             []request            `json:"requests,omitempty"`
	SlowGroups           []slowResult         `json:"slowGroups,omitempty"`
	ScheduleSha256       string               `json:"scheduleSha256,omitempty"`
	Xhttp                *xhttpEvidence       `json:"xhttp,omitempty"`
	Status               string               `json:"status"`
	ValidationMode       string               `json:"validationMode,omitempty"`
	CheckedBytes         int64                `json:"checkedBytes,omitempty"`
	WindowBuckets        []int64              `json:"windowBucketBytes,omitempty"`
	CompletedQpc         int64                `json:"completedQpc,omitempty"`
}

// persistentRelease 记录持久连接的释放及关闭时间。
type persistentRelease struct {
	User       int    `json:"user"`
	SourcePort int    `json:"sourcePort"`
	ReleaseQpc int64  `json:"releaseQpc"`
	CloseQpc   int64  `json:"closeQpc"`
	Error      string `json:"error,omitempty"`
}

// mixedTargetReceipt 记录混合目标一次操作的回显和结束情况。
type mixedTargetReceipt struct {
	User        int    `json:"user"`
	StartQpc    int64  `json:"startQpc"`
	EndQpc      int64  `json:"endQpc"`
	EchoedBytes int64  `json:"echoedBytes"`
	EarlyEof    bool   `json:"earlyEof"`
	Error       string `json:"error,omitempty"`
}

// mixedTargetState 同步保存混合目标的操作回执。
type mixedTargetState struct {
	mu       sync.Mutex
	receipts []mixedTargetReceipt
}

func (s *mixedTargetState) record(receipt mixedTargetReceipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receipts = append(s.receipts, receipt)
}

func (s *mixedTargetState) snapshot() []mixedTargetReceipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]mixedTargetReceipt(nil), s.receipts...)
}

// The QPC receipt is sampled immediately before each connection is released.
func releaseMixedConnections(connections []net.Conn, ports []int, w window) []persistentRelease {
	waitUntil(w.T1, w.Frequency)
	receipts := make([]persistentRelease, len(connections))
	var done sync.WaitGroup
	for user, conn := range connections {
		done.Add(1)
		go func(user int, conn net.Conn) {
			defer done.Done()
			receipt := persistentRelease{User: user, ReleaseQpc: clockNow()}
			if user < len(ports) {
				receipt.SourcePort = ports[user]
			}
			if conn == nil {
				receipt.Error = "persistent connection missing"
			} else if err := conn.Close(); err != nil {
				receipt.Error = err.Error()
			}
			receipt.CloseQpc = clockNow()
			receipts[user] = receipt
		}(user, conn)
	}
	done.Wait()
	return receipts
}

func writeJSON(path string, data any) error {
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err = os.WriteFile(temporary, encoded, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func readWindow(path string) (window, error) {
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			var w window
			if err = json.Unmarshal(data, &w); err != nil {
				return w, err
			}
			if w.Frequency != clockFrequency() || w.WarmupQpc > w.T0 || w.T0 >= w.T1 {
				return w, errors.New("invalid or mismatched QPC window")
			}
			return w, nil
		}
		if !windowFileTransient(err) {
			return window{}, err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return window{}, errors.New("window barrier timed out")
}

func waitUntil(qpc, hz int64) {
	for {
		remaining := qpc - clockNow()
		if remaining <= 0 {
			return
		}
		delay := time.Millisecond
		if remaining < hz/1000 {
			delay = time.Duration(float64(remaining) * float64(time.Second) / float64(hz))
		}
		time.Sleep(delay)
	}
}

func payload() []byte {
	data := make([]byte, blockSize)
	for i := range data {
		data[i] = byte((i*131 + 17) & 255)
	}
	return data
}

func validPayload(data, pattern []byte, offset int64) bool {
	position := int(offset % int64(len(pattern)))
	for len(data) > 0 {
		n := min(len(data), len(pattern)-position)
		if !bytes.Equal(data[:n], pattern[position:position+n]) {
			return false
		}
		data = data[n:]
		position = 0
	}
	return true
}

// Sampled validation is a diagnostic mode only. Small reads remain fully
// checked; larger reads check both ends and three interior regions.
func samplePayload(data, pattern []byte, offset int64) (bool, int) {
	if len(data) < 512 {
		return validPayload(data, pattern, offset), len(data)
	}
	regions := [][2]int{{0, 64}, {len(data) / 4, 16}, {len(data) / 2, 16}, {3 * len(data) / 4, 16}, {len(data) - 64, 64}}
	checked := 0
	for _, region := range regions {
		start, size := region[0], region[1]
		if !validPayload(data[start:start+size], pattern, offset+int64(start)) {
			return false, checked + size
		}
		checked += size
	}
	return true, checked
}

func writeAll(conn io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	return nil
}

func socks(proxy, target string, deadline time.Time) (net.Conn, int64, error) {
	var conn net.Conn
	var err error
	if deadline.IsZero() {
		conn, err = net.DialTimeout("tcp", proxy, 5*time.Second)
	} else {
		conn, err = (&net.Dialer{Timeout: 5 * time.Second, Deadline: deadline}).Dial("tcp", proxy)
	}
	dialQpc := clockNow()
	if err != nil {
		return nil, dialQpc, err
	}
	failed := true
	defer func() {
		if failed {
			conn.Close()
		}
	}()
	operationDeadline := time.Now().Add(10 * time.Second)
	if !deadline.IsZero() && deadline.Before(operationDeadline) {
		operationDeadline = deadline
	}
	_ = conn.SetDeadline(operationDeadline)
	if err = writeAll(conn, []byte{5, 1, 0}); err != nil {
		return nil, dialQpc, err
	}
	reply := make([]byte, 2)
	if _, err = io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, []byte{5, 0}) {
		return nil, dialQpc, errors.New("SOCKS negotiation failed")
	}
	address, err := net.ResolveTCPAddr("tcp4", target)
	if err != nil || address.IP.To4() == nil || address.Port < 1 {
		return nil, dialQpc, errors.New("target must be an IPv4 endpoint")
	}
	msg := append([]byte{5, 1, 0, 1}, address.IP.To4()...)
	msg = append(msg, byte(address.Port>>8), byte(address.Port))
	if err = writeAll(conn, msg); err != nil {
		return nil, dialQpc, err
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil || header[0] != 5 || header[1] != 0 {
		return nil, dialQpc, errors.New("SOCKS connect failed")
	}
	length := 0
	switch header[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		if _, err = io.ReadFull(conn, reply[:1]); err != nil {
			return nil, dialQpc, err
		}
		length = int(reply[0])
	default:
		return nil, dialQpc, errors.New("invalid SOCKS response")
	}
	if _, err = io.CopyN(io.Discard, conn, int64(length+2)); err != nil {
		return nil, dialQpc, err
	}
	_ = conn.SetDeadline(time.Time{})
	failed = false
	return conn, dialQpc, nil
}

// verifyDirectSource checks the actual kernel-selected local endpoint, not merely the requested port.
func verifyDirectSource(conn net.Conn, expected int) (int, error) {
	address, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || address.Port != expected || !address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return 0, errors.New("direct Trojan source endpoint mismatch")
	}
	return address.Port, nil
}

func trojanDirect(o options, sourcePort int) (net.Conn, int64, int64, bool, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sourcePort}}
	raw, err := dialer.Dial("tcp4", o.proxy)
	dialQpc := clockNow()
	if err != nil {
		return nil, dialQpc, 0, false, err
	}
	failed := true
	defer func() {
		if failed {
			raw.Close()
		}
	}()
	if _, err = verifyDirectSource(raw, sourcePort); err != nil {
		return nil, dialQpc, 0, false, err
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := tls.Client(raw, o.directTLS)
	if err = conn.Handshake(); err != nil {
		return nil, dialQpc, 0, true, err
	}
	tlsQpc := clockNow()
	target, err := net.ResolveTCPAddr("tcp4", o.target)
	if err != nil || target.IP.To4() == nil || target.Port < 1 {
		return nil, dialQpc, tlsQpc, true, errors.New("target must be IPv4")
	}
	header := append([]byte(o.directAuth+"\r\n"), []byte{1, 1}...)
	header = append(header, target.IP.To4()...)
	header = append(header, byte(target.Port>>8), byte(target.Port), '\r', '\n')
	if err = writeAll(conn, header); err != nil {
		return nil, dialQpc, tlsQpc, true, err
	}
	_ = conn.SetDeadline(time.Time{})
	failed = false
	return conn, dialQpc, tlsQpc, true, nil
}

func prepareDirect(o *options) error {
	if o.transport != "trojan-direct" {
		return nil
	}
	if o.sourceStart < 1 || (o.mode == "latency" && o.sourceStart+o.requests > 65536) ||
		(o.mode == "equal" && (o.connections != 8 || o.requests != 3000 || o.sourceStart > 65536-3008)) ||
		(o.mode != "latency" && o.mode != "equal") {
		return errors.New("invalid direct source-port plan")
	}
	password, certPath := os.Getenv("PRISM_HARNESS_PASSWORD"), os.Getenv("PRISM_HARNESS_CA_PATH")
	if password == "" || certPath == "" {
		return errors.New("direct Trojan credentials or CA missing")
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return errors.New("invalid test CA")
	}
	hash := sha256.Sum224([]byte(password))
	o.directAuth = hex.EncodeToString(hash[:])
	o.directTLS = &tls.Config{RootCAs: roots, ServerName: "example.org", MinVersion: tls.VersionTLS12}
	return nil
}

func handshake(conn net.Conn, mode byte) error {
	return handshakeBytes(conn, []byte{mode})
}

func handshakeMixed(conn net.Conn, user int) error {
	if user < 0 || user >= 8 {
		return errors.New("invalid mixed persistent user")
	}
	return handshakeBytes(conn, []byte{'M', byte(user)})
}

func handshakeBytes(conn net.Conn, header []byte) error {
	if err := writeAll(conn, header); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return fmt.Errorf("target readiness handshake read: %w", err)
	}
	if ack[0] != 0x7f {
		return fmt.Errorf("target readiness handshake returned unexpected byte: %02x", ack[0])
	}
	return nil
}

func windowBucketIndex(w window, qpc int64) int {
	index := int((qpc - w.T0) * 3 / (w.T1 - w.T0))
	return min(index, 2)
}

func countRead(conn net.Conn, w window, count, checked *int64, sampled bool, buckets *[3]int64) error {
	data, pattern := make([]byte, blockSize), payload()
	var offset int64
	var localBuckets [3]int64
	defer func() {
		if buckets != nil {
			for i, n := range localBuckets {
				atomic.AddInt64(&buckets[i], n)
			}
		}
	}()
	for {
		before := clockNow()
		n, err := conn.Read(data)
		now := clockNow()
		if n > 0 {
			ok, checkedNow := true, n
			if sampled {
				ok, checkedNow = samplePayload(data[:n], pattern, offset)
			} else {
				ok = validPayload(data[:n], pattern, offset)
			}
			if !ok {
				return errors.New("payload mismatch")
			}
			offset += int64(n)
			if before >= w.T0 && now <= w.T1 {
				atomic.AddInt64(count, int64(n))
				if buckets != nil {
					localBuckets[windowBucketIndex(w, now)] += int64(n)
				}
				if checked != nil {
					atomic.AddInt64(checked, int64(checkedNow))
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if buckets != nil && now < w.T1 {
					return errors.New("XHTTP download ended before the measurement window")
				}
				return nil
			}
			return err
		}
	}
}

func produce(conn net.Conn, w window) error {
	waitUntil(w.WarmupQpc, w.Frequency)
	data := payload()
	for clockNow() < w.T1 {
		if err := writeAll(conn, data); err != nil {
			return err
		}
	}
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return nil
}

func targetProduceFailure(err error, w window, qpc int64) string {
	errno := "unavailable"
	var code syscall.Errno
	if errors.As(err, &code) {
		errno = fmt.Sprintf("%d", code)
	}
	return fmt.Sprintf("target produce failed before T1: qpc=%d qpcFrequency=%d sinceT0Ticks=%d untilT1Ticks=%d osError=%s: %v", qpc, w.Frequency, qpc-w.T0, w.T1-qpc, errno, err)
}

func serveConn(conn net.Conn, windowPath string, verified, failures *int64, mixed *mixedTargetState) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	var mode [1]byte
	if _, err := io.ReadFull(conn, mode[:]); err != nil {
		atomic.AddInt64(failures, 1)
		return
	}
	var receipt mixedTargetReceipt
	if mode[0] == 'M' {
		var user [1]byte
		if _, err := io.ReadFull(conn, user[:]); err != nil || user[0] >= 8 {
			atomic.AddInt64(failures, 1)
			return
		}
		receipt.User, receipt.StartQpc = int(user[0]), clockNow()
	}
	if writeAll(conn, []byte{0x7f}) != nil {
		atomic.AddInt64(failures, 1)
		return
	}
	if mode[0] == 'L' {
		_, _ = io.Copy(conn, conn)
		return
	}
	w, err := readWindow(windowPath)
	if err != nil {
		atomic.AddInt64(failures, 1)
		if mode[0] == 'M' {
			receipt.EndQpc, receipt.Error = clockNow(), "mixed window unavailable"
			mixed.record(receipt)
		}
		return
	}
	if remaining := w.T1 - clockNow(); remaining > 80*w.Frequency {
		_ = conn.SetDeadline(time.Now().Add(remainingWindow(w) + 5*time.Second))
	}
	switch mode[0] {
	case 'D', 'S':
		// A slow receiver can close while this writer is blocked at the end.
		if err = produce(conn, w); err != nil {
			now := clockNow()
			if now < w.T1 {
				fmt.Fprintln(os.Stderr, targetProduceFailure(err, w, now))
				atomic.AddInt64(failures, 1)
			}
		}
	case 'U':
		if err = countRead(conn, w, verified, nil, false, nil); err != nil {
			atomic.AddInt64(failures, 1)
		}
	case 'E':
		_, err = io.Copy(conn, conn)
		if err != nil {
			atomic.AddInt64(failures, 1)
		}
	case 'M':
		receipt.EchoedBytes, err = io.Copy(conn, conn)
		receipt.EndQpc = clockNow()
		receipt.EarlyEof = receipt.EndQpc < w.T1
		if err != nil {
			receipt.Error = err.Error()
		} else if receipt.EarlyEof {
			receipt.Error = "persistent EOF before T1"
		}
		if receipt.Error != "" {
			atomic.AddInt64(failures, 1)
		}
		mixed.record(receipt)
	default:
		atomic.AddInt64(failures, 1)
	}
}

func runTarget(o options) error {
	listener, err := net.Listen("tcp4", o.listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = writeJSON(o.ready, map[string]any{"role": "target", "pid": os.Getpid(), "address": listener.Addr().String()}); err != nil {
		return err
	}
	var verified, failures int64
	var mixed mixedTargetState
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); serveConn(conn, o.window, &verified, &failures, &mixed) }()
		}
	}()
	w, err := readWindow(o.window)
	if err != nil {
		return err
	}
	grace := int64(5)
	if o.mode == "down" || o.mode == "up" || o.mode == "duplex" || o.mode == "slow" {
		// These clients are already handshaken before READY; stop accepting at T1.
		grace = 0
	}
	waitUntil(w.T1+grace*w.Frequency, w.Frequency)
	_ = listener.Close()
	<-acceptDone
	wg.Wait()
	return writeJSON(o.output, summary{Role: "target", Mode: o.mode, Pid: os.Getpid(), QpcFrequency: clockFrequency(), Window: w, VerifiedBytes: atomic.LoadInt64(&verified), Failures: atomic.LoadInt64(&failures), MixedTargetReceipts: mixed.snapshot(), Status: "complete"})
}

func oneRequest(index int, scheduled int64, o options, sourcePort int) request {
	r := request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow()}
	var conn net.Conn
	var dial int64
	var err error
	if o.transport == "trojan-direct" {
		r.SourcePort = sourcePort
		conn, dial, r.TlsReadyQpc, r.SourceVerified, err = trojanDirect(o, r.SourcePort)
	} else {
		conn, dial, err = socks(o.proxy, o.target, o.requestDeadline)
	}
	r.DialQpc = dial
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.ProxyReadyQpc = clockNow()
	defer conn.Close()
	operationDeadline := time.Now().Add(10 * time.Second)
	if !o.requestDeadline.IsZero() && o.requestDeadline.Before(operationDeadline) {
		operationDeadline = o.requestDeadline
	}
	_ = conn.SetDeadline(operationDeadline)
	if err = handshake(conn, 'L'); err != nil {
		r.Error = err.Error()
		return r
	}
	r.ReadyQpc = clockNow()
	data := payload()[:o.payload]
	if err = writeAll(conn, data); err != nil {
		r.Error = err.Error()
		return r
	}
	response := make([]byte, len(data))
	n, err := conn.Read(response)
	r.FirstQpc = clockNow()
	if err == nil && n < len(response) {
		_, err = io.ReadFull(conn, response[n:])
	}
	r.CompleteQpc = clockNow()
	if err != nil || !bytes.Equal(data, response) {
		r.Error = "response missing or mismatch"
	}
	return r
}

func runLatency(o options, w window) summary {
	results := make(chan request, o.requests)
	for i := 0; i < o.requests; i++ {
		scheduled := w.T0 + int64(i)*w.Frequency/int64(o.rate)
		if scheduled >= w.T1 {
			results <- request{Index: i, ScheduledQpc: scheduled, Error: "schedule outside window"}
			continue
		}
		waitUntil(scheduled, w.Frequency)
		go func(index int, at int64) { results <- oneRequest(index, at, o, o.sourceStart+index) }(i, scheduled)
	}
	out := summary{Role: "client", Mode: o.mode, Pid: os.Getpid(), QpcFrequency: clockFrequency(), Window: w, Status: "complete"}
	for i := 0; i < o.requests; i++ {
		r := <-results
		out.Requests = append(out.Requests, r)
		if r.Error != "" {
			out.Failures++
		} else {
			out.VerifiedBytes += int64(o.payload)
		}
	}
	sort.Slice(out.Requests, func(i, j int) bool { return out.Requests[i].Index < out.Requests[j].Index })
	return out
}

func runClient(o options, verified *int64) (failure error) {
	var connections []net.Conn
	var sourcePorts []int
	var failedSourcePort int
	var failedSourceVerified bool
	var fingerprint string
	defer func() {
		if failure == nil || o.transport != "trojan-direct" || o.mode != "equal" {
			return
		}
		if _, err := os.Stat(o.output); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			failure = fmt.Errorf("%w; failure evidence: %v", failure, err)
			return
		}
		result := summary{Role: "client", Mode: o.mode, Pid: os.Getpid(), QpcFrequency: clockFrequency(),
			Connections: len(connections), TrojanSourcePorts: append([]int(nil), sourcePorts...),
			FailedSourcePort: failedSourcePort, FailedSourceVerified: failedSourceVerified,
			ScheduleSha256: fingerprint, Failures: 1, Status: "failed", Error: "client did not complete; see stderr"}
		if err := writeJSON(o.output, result); err != nil {
			failure = fmt.Errorf("%w; failure evidence: %v", failure, err)
		}
	}()
	if err := prepareDirect(&o); err != nil {
		return err
	}
	mode := map[string]byte{"down": 'D', "up": 'U', "duplex": 'E', "equal": 'E', "slow": 'S'}[o.mode]
	var replay replaySchedule
	if o.mode == "equal" {
		var err error
		replay, fingerprint, err = readReplay(o.schedule, o.connections)
		if err != nil {
			return err
		}
		if o.transport == "trojan-direct" {
			o.replayPorts, err = directReplayPorts(replay, o.sourceStart)
			if err != nil {
				return err
			}
		}
	}
	connections = make([]net.Conn, 0, o.connections)
	var xhttp *xhttpEvidence
	var slow []slowConnection
	defer func() {
		for _, c := range connections {
			_ = c.Close()
		}
		for _, c := range slow {
			_ = c.conn.Close()
		}
	}()
	if o.mode != "latency" {
		if mode == 0 {
			return errors.New("invalid client mode")
		}
		if o.transport == "xhttp-direct" {
			var err error
			connections, xhttp, err = openXhttpConnections(o, mode)
			if err != nil {
				return err
			}
		} else {
			for i := 0; i < o.connections; i++ {
				var conn net.Conn
				var err error
				var sourceVerified bool
				if o.transport == "trojan-direct" {
					conn, _, _, sourceVerified, err = trojanDirect(o, o.sourceStart+i)
				} else {
					conn, _, err = socks(o.proxy, o.target, time.Time{})
				}
				if err != nil {
					if o.transport == "trojan-direct" {
						failedSourcePort, failedSourceVerified = o.sourceStart+i, sourceVerified
					}
					return err
				}
				connections = append(connections, conn)
				if o.transport == "trojan-direct" {
					port, err := verifyDirectSource(conn, o.sourceStart+i)
					if err != nil {
						failedSourcePort = o.sourceStart + i
						return err
					}
					sourcePorts = append(sourcePorts, port)
				}
				_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
				if o.transport == "trojan-direct" && o.mode == "equal" {
					err = handshakeMixed(conn, i)
				} else {
					err = handshake(conn, mode)
				}
				if err != nil {
					if o.transport == "trojan-direct" {
						failedSourcePort, failedSourceVerified = o.sourceStart+i, true
					}
					return err
				}
			}
		}
	}

	var slowReady []map[string]any
	if replay.Schema == "PrismOverloadReplay/1" {
		if o.transport != "socks" {
			return errors.New("overload slow groups require SOCKS transport")
		}
		var err error
		slow, err = openSlowConnections(o, replay.SlowGroups)
		if err != nil {
			return err
		}
		for _, spec := range replay.SlowGroups {
			slowReady = append(slowReady, map[string]any{"kind": spec.Kind, "connections": spec.Connections})
		}
	}

	ready := map[string]any{"role": "client", "pid": os.Getpid(), "connections": len(connections), "xhttp": xhttp}
	if o.transport == "trojan-direct" && o.mode == "equal" {
		ready["trojanSourcePorts"] = sourcePorts
	}
	if replay.Schema == "PrismOverloadReplay/1" {
		ready["slowGroups"] = slowReady
	}
	if err := writeJSON(o.ready, ready); err != nil {
		return err
	}
	w, err := readWindow(o.window)
	if err != nil {
		return err
	}
	if o.mode == "latency" {
		return writeJSON(o.output, runLatency(o, w))
	}
	if o.mode == "equal" {

		if replay.Schema == "PrismOverloadReplay/1" {
			last := replay.Phases[2]
			end := w.T0 + (last.StartMicros+int64(last.DurationSeconds)*1000000)*w.Frequency/1000000
			if end > w.T1 {
				return errors.New("overload phase plan exceeds measurement window")
			}
			done := startSlowReplay(w, replay.Phases, slow)
			result := runReplay(o, w, connections, replay, fingerprint)
			result.SlowGroups = <-done
			return writeJSON(o.output, result)
		}
		result := runReplay(o, w, connections, replay, fingerprint)
		if o.transport == "trojan-direct" {
			result.TrojanSourcePorts = sourcePorts
			result.PersistentReleases = releaseMixedConnections(connections, sourcePorts, w)
			for _, receipt := range result.PersistentReleases {
				if receipt.Error != "" {
					result.Failures++
				}
			}
			connections = nil
		}
		return writeJSON(o.output, result)
	}
	var failures, checked int64
	var buckets [3]int64
	var windowBuckets *[3]int64
	if o.transport == "xhttp-direct" && o.mode == "down" {
		windowBuckets = &buckets
	}
	sampled := os.Getenv("PRISM_HARNESS_SAMPLE_VALIDATE") == "1"
	var wg sync.WaitGroup
	for _, conn := range connections {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			switch o.mode {
			case "up":
				if produce(c, w) != nil {
					atomic.AddInt64(&failures, 1)
				}
			case "down":
				if countRead(c, w, verified, &checked, sampled, windowBuckets) != nil {
					atomic.AddInt64(&failures, 1)
				}
			case "duplex":
				writeDone := make(chan error, 1)
				go func() { writeDone <- produce(c, w) }()
				if countRead(c, w, verified, &checked, sampled, nil) != nil || <-writeDone != nil {
					atomic.AddInt64(&failures, 1)
				}
			case "slow":
				waitUntil(w.WarmupQpc, w.Frequency)
				buf := make([]byte, o.slowReadBytes)
				pattern := payload()
				var offset int64
				for clockNow() < w.T1 {
					before := clockNow()
					n, e := c.Read(buf)
					after := clockNow()
					if n > 0 && !validPayload(buf[:n], pattern, offset) {
						atomic.AddInt64(&failures, 1)
						return
					}
					offset += int64(n)
					if before >= w.T0 && after <= w.T1 {
						atomic.AddInt64(verified, int64(n))
					}
					if e != nil {
						atomic.AddInt64(&failures, 1)
						return
					}
					time.Sleep(time.Second)
				}
			}
		}(conn)
	}
	wg.Wait()
	validation := "full"
	if sampled {
		validation = "sampled-first-last-64-and-three-interior-16"
	}
	var bucketOutput []int64
	if windowBuckets != nil {
		bucketOutput = buckets[:]
	}
	return writeJSON(o.output, summary{Role: "client", Mode: o.mode, Pid: os.Getpid(), QpcFrequency: clockFrequency(), Window: w, Connections: len(connections), Xhttp: xhttp, VerifiedBytes: atomic.LoadInt64(verified), CheckedBytes: atomic.LoadInt64(&checked), ValidationMode: validation, Failures: atomic.LoadInt64(&failures), Status: "complete", WindowBuckets: bucketOutput, CompletedQpc: clockNow()})
}

func main() {
	var o options
	flag.StringVar(&o.role, "role", "", "target or client")
	flag.StringVar(&o.mode, "mode", "latency", "latency, down, up, duplex, equal or slow")
	flag.StringVar(&o.listen, "listen", "127.0.0.1:0", "target listening address")
	flag.StringVar(&o.proxy, "proxy", "", "SOCKS5 front")
	flag.StringVar(&o.target, "target", "", "target endpoint")
	flag.StringVar(&o.ready, "ready", "", "ready marker")
	flag.StringVar(&o.window, "window", "", "QPC barrier file")
	flag.StringVar(&o.output, "output", "", "result JSON")
	flag.StringVar(&o.schedule, "schedule", "", "equal-load replay schedule JSON")
	flag.IntVar(&o.connections, "connections", 1, "pre-established connections")
	flag.IntVar(&o.connectionStart, "connection-start", 0, "first globally unique XHTTP physical connection index")
	flag.IntVar(&o.streamsPerConnection, "streams-per-connection", 1, "XHTTP streams per physical H2 connection")
	flag.IntVar(&o.totalStreams, "total-streams", 0, "expected total XHTTP streams (0 means connections * streams-per-connection)")
	flag.IntVar(&o.requests, "requests", 100, "open-loop request count")
	flag.IntVar(&o.rate, "rate", 100, "open-loop requests per second")
	flag.IntVar(&o.payload, "payload", 4096, "request bytes")
	flag.IntVar(&o.slowReadBytes, "slow-read-bytes", 1024, "slow-read bytes per second")
	flag.StringVar(&o.transport, "transport", "socks", "socks, trojan-direct or xhttp-direct")
	flag.IntVar(&o.sourceStart, "source-start", 0, "first exclusive TCP source port for direct churn")
	flag.Parse()
	if o.ready == "" || o.window == "" || o.output == "" || o.connections < 1 || o.requests < 1 || o.rate < 1 || o.payload < 1 || o.payload > blockSize || o.slowReadBytes < 1 {
		fmt.Fprintln(os.Stderr, "invalid options")
		os.Exit(2)
	}
	if o.transport != "socks" && o.transport != "trojan-direct" && o.transport != "xhttp-direct" {
		fmt.Fprintln(os.Stderr, "invalid transport")
		os.Exit(2)
	}
	if o.transport == "xhttp-direct" && (o.role != "client" || (o.mode != "down" && o.mode != "up") || o.connectionStart < 0 || o.connectionStart+o.connections > 64 || o.streamsPerConnection < 1 || o.connections > 64 || o.streamsPerConnection > 64 || o.connections*o.streamsPerConnection > 256 || (o.totalStreams != 0 && o.totalStreams != o.connections*o.streamsPerConnection)) {
		fmt.Fprintln(os.Stderr, "invalid XHTTP physical connection / stream plan")
		os.Exit(2)
	}
	var err error
	var verified int64
	var profile *os.File
	var stopRuntimeTelemetry func() error
	if path := os.Getenv("PRISM_HARNESS_RUNTIME_TELEMETRY_PATH"); path != "" {
		if o.role != "client" {
			fmt.Fprintln(os.Stderr, "runtime telemetry is restricted to client diagnostics")
			os.Exit(2)
		}
		o.xhttpMetrics = &xhttpRuntimeMetrics{}
		stopRuntimeTelemetry, err = startRuntimeTelemetry(path, &verified, o.xhttpMetrics)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if path := os.Getenv("PRISM_HARNESS_CPU_PROFILE_PATH"); path != "" {
		if o.role != "client" {
			fmt.Fprintln(os.Stderr, "CPU profile is restricted to client diagnostics")
			os.Exit(2)
		}
		profile, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			err = pprof.StartCPUProfile(profile)
		}
		if err != nil {
			if profile != nil {
				_ = profile.Close()
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	switch o.role {
	case "target":
		err = runTarget(o)
	case "client":
		err = runClient(o, &verified)
	default:
		err = errors.New("role must be target or client")
	}
	if profile != nil {
		pprof.StopCPUProfile()
		if closeErr := profile.Close(); err == nil {
			err = closeErr
		}
	}
	if stopRuntimeTelemetry != nil {
		if telemetryErr := stopRuntimeTelemetry(); err == nil {
			err = telemetryErr
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
