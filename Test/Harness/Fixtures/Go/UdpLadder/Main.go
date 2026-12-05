// UdpLadder exercises independent SS2022 or VLESS XUDP associations with bounded in-flight packets.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/pprof"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/sing-shadowsocks"
	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	M "github.com/metacubex/sing/common/metadata"
)

// window 保存 UDP 负载预热与测量的 QPC 边界和频率。
type window struct {
	WarmupQpc int64 `json:"warmupQpc"`
	T0        int64 `json:"t0"`
	T1        int64 `json:"t1"`
	Frequency int64 `json:"qpcFrequency"`
}

// options 保存关联数量、目标和数据报负载选项。
type options struct {
	protocol, server, target, ready, windowFile, output string
	associations, associationStart, inFlight, size      int
	smoke                                               bool
	packets, warmup, timeoutMs                          int
}

// link 封装一个关联的发送、接收和关闭操作。
type link struct {
	send     func([]byte) error
	receive  func() ([]byte, error)
	close    func() error
	deadline func(time.Time) error
}

// queuePoint 记录一个时刻的待处理和已校验数据报数。
type queuePoint struct {
	Qpc      int64  `json:"qpc"`
	Pending  int    `json:"pending"`
	Verified uint64 `json:"verified"`
}

// associationResult 保存单个关联的数据报收发与校验统计。
type associationResult struct {
	Id            int          `json:"id"`
	Offered       uint64       `json:"offered"`
	Accepted      uint64       `json:"accepted"`
	Verified      uint64       `json:"verified"`
	Lost          uint64       `json:"lost"`
	TimedOut      uint64       `json:"timedOut"`
	Duplicates    uint64       `json:"duplicates"`
	LateOrUnknown uint64       `json:"lateOrUnknown"`
	Reordered     uint64       `json:"reordered"`
	Invalid       uint64       `json:"invalid"`
	SendErrors    uint64       `json:"sendErrors"`
	ReadErrors    uint64       `json:"readErrors"`
	MaxInFlight   int          `json:"maxInFlight"`
	Queue         []queuePoint `json:"queue"`
	RttQpc        []int64      `json:"rttQpc"`
	Error         string       `json:"error,omitempty"`
}

// result 汇总一次 UDP 负载运行的配置及各关联结果。
type result struct {
	Schema           string              `json:"schema"`
	Protocol         string              `json:"protocol"`
	Pid              int                 `json:"pid"`
	Window           window              `json:"window"`
	Associations     int                 `json:"associations"`
	AssociationStart int                 `json:"associationStart"`
	InFlight         int                 `json:"inFlightPerAssociation"`
	PayloadBytes     int                 `json:"payloadBytes"`
	DuplicateHistory int                 `json:"duplicateHistoryPerAssociation"`
	Results          []associationResult `json:"results"`
	Status           string              `json:"status"`
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	temp := path + ".tmp"
	if err = os.WriteFile(temp, data, 0600); err != nil {
		return err
	}
	return os.Rename(temp, path)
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
				return w, errors.New("invalid QPC window")
			}
			return w, nil
		}
		if !transientWindow(err) {
			return window{}, err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return window{}, errors.New("window barrier timed out")
}

func waitUntil(target, hz int64) {
	for {
		remaining := target - clockNow()
		if remaining <= 0 {
			return
		}
		delay := time.Duration(remaining * int64(time.Second) / hz)
		if delay > time.Millisecond {
			delay = time.Millisecond
		}
		time.Sleep(delay)
	}
}

func payload(id int, seq uint64, size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((seq*131 + uint64(id)*37 + uint64(i)*17) & 255)
	}
	binary.LittleEndian.PutUint64(data[:8], seq)
	binary.LittleEndian.PutUint64(data[8:16], uint64(id))
	return data
}

func identify(data []byte, id, size int) (uint64, error) {
	if len(data) != size || len(data) < 16 {
		return 0, errors.New("invalid payload length")
	}
	seq := binary.LittleEndian.Uint64(data[:8])
	if binary.LittleEndian.Uint64(data[8:16]) != uint64(id) {
		return 0, errors.New("association identity mismatch")
	}
	if !bytes.Equal(data, payload(id, seq, size)) {
		return 0, errors.New("payload mismatch")
	}
	return seq, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	return nil
}

func xudpSend(conn net.Conn, target *net.UDPAddr, data []byte, first bool) error {
	extra := 0
	if first {
		extra = 8
	}
	frame := make([]byte, 8+extra+len(data))
	binary.BigEndian.PutUint16(frame[:2], uint16(4+extra))
	binary.BigEndian.PutUint16(frame[2:4], 1)
	frame[4], frame[5] = 2, 1
	if first {
		frame[4], frame[6] = 1, 2
		binary.BigEndian.PutUint16(frame[7:9], uint16(target.Port))
		frame[9] = 1
		copy(frame[10:14], target.IP.To4())
	}
	binary.BigEndian.PutUint16(frame[6+extra:8+extra], uint16(len(data)))
	copy(frame[8+extra:], data)
	return writeAll(conn, frame)
}

func xudpReceive(conn io.Reader, target *net.UDPAddr) ([]byte, error) {
	var h [6]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:2]))
	if n < 4 || h[2] != 0 || h[3] != 1 || h[4] != 2 || h[5] != 1 {
		return nil, errors.New("invalid XUDP response header")
	}
	extra := make([]byte, n-4)
	if _, err := io.ReadFull(conn, extra); err != nil {
		return nil, err
	}
	if len(extra) != 0 && (len(extra) != 8 || extra[0] != 2 || extra[3] != 1 || int(binary.BigEndian.Uint16(extra[1:3])) != target.Port || !bytes.Equal(extra[4:8], target.IP.To4())) {
		return nil, errors.New("XUDP response source mismatch")
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	data := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

func makeXudp(server string, target *net.UDPAddr, uuid []byte, id, size int) (link, error) {
	conn, err := net.DialTimeout("tcp4", server, 5*time.Second)
	if err != nil {
		return link{}, err
	}
	fail := true
	defer func() {
		if fail {
			conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(conn, 64*1024)
	header := make([]byte, 19)
	copy(header[1:17], uuid)
	header[18] = 3
	if err = writeAll(conn, header); err != nil {
		return link{}, err
	}
	probe := payload(id, 0, size)
	if err = xudpSend(conn, target, probe, true); err != nil {
		return link{}, err
	}
	var handshake [2]byte
	if _, err = io.ReadFull(reader, handshake[:]); err != nil || handshake != [2]byte{0, 0} {
		return link{}, errors.New("VLESS readiness handshake failed")
	}
	reply, err := xudpReceive(reader, target)
	if err != nil || !bytes.Equal(reply, probe) {
		return link{}, errors.New("XUDP readiness echo failed")
	}
	_ = conn.SetDeadline(time.Time{})
	fail = false
	return link{send: func(data []byte) error {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		return xudpSend(conn, target, data, false)
	}, receive: func() ([]byte, error) { return xudpReceive(reader, target) }, close: conn.Close}, nil
}

func ss2022Target(target *net.UDPAddr) M.Socksaddr {
	return M.SocksaddrFromNet(target).Unwrap()
}

func makeSS2022(method shadowsocks.Method, server string, target *net.UDPAddr, id, size int, timeout time.Duration) (link, error) {
	raw, err := net.DialTimeout("udp4", server, 5*time.Second)
	if err != nil {
		return link{}, err
	}
	packet := method.DialPacketConn(raw)
	fail := true
	defer func() {
		if fail {
			packet.Close()
		}
	}()
	_ = packet.SetDeadline(time.Now().Add(timeout))
	destination := ss2022Target(target)
	probe := payload(id, 0, size)
	n, err := packet.WriteTo(probe, destination)
	if err != nil || n != len(probe) {
		return link{}, errors.New("SS2022 readiness send failed")
	}
	buffer := make([]byte, 65535)
	n, from, err := packet.ReadFrom(buffer)
	if err != nil {
		return link{}, fmt.Errorf("SS2022 readiness receive: %w", err)
	}
	if from.String() != destination.String() || !bytes.Equal(buffer[:n], probe) {
		return link{}, errors.New("SS2022 readiness echo source or content mismatch")
	}
	_ = packet.SetDeadline(time.Time{})
	fail = false
	return link{send: func(data []byte) error {
		n, e := packet.WriteTo(data, destination)
		if e != nil {
			return e
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		return nil
	},
		receive: func() ([]byte, error) {
			n, from, e := packet.ReadFrom(buffer)
			if e != nil {
				return nil, e
			}
			if from.String() != destination.String() {
				return nil, errors.New("SS2022 response source mismatch")
			}
			return append([]byte(nil), buffer[:n]...), nil
		}, close: packet.Close, deadline: packet.SetDeadline}, nil
}

// smokeResult 记录单在途互操作的完整载荷校验结果。
type smokeResult struct {
	Schema       string `json:"schema"`
	Status       string `json:"status"`
	Offered      int    `json:"offered"`
	Completed    int    `json:"completed"`
	Warmup       int    `json:"warmup"`
	PayloadBytes int    `json:"payloadBytes"`
}

// runSmoke 顺序发送并校验每个回包，失败立即返回。
func runSmoke(l link, packets, warmup, size int, timeout time.Duration) (smokeResult, error) {
	out := smokeResult{Schema: "PrismUdpSmoke/1", Warmup: warmup, PayloadBytes: size}
	if l.deadline == nil {
		return out, errors.New("smoke transport has no deadline")
	}
	for index := 0; index < warmup+packets; index++ {
		if err := l.deadline(time.Now().Add(timeout)); err != nil {
			return out, err
		}
		data := payload(0, uint64(index+1), size)
		if index >= warmup {
			out.Offered++
		}
		if err := l.send(data); err != nil {
			return out, fmt.Errorf("send packet %d: %w", index, err)
		}
		reply, err := l.receive()
		if err != nil {
			return out, fmt.Errorf("receive packet %d: %w", index, err)
		}
		if !bytes.Equal(reply, data) {
			return out, fmt.Errorf("packet %d payload mismatch", index)
		}
		if index >= warmup {
			out.Completed++
		}
	}
	out.Status = "complete"
	return out, nil
}

// runSSSmoke 使用独立 SS2022 客户端完成固定次数的互操作校验。
func runSSSmoke(o options, target *net.UDPAddr) (resultErr error) {
	method, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", os.Getenv("PRISM_HARNESS_PSK"), time.Now)
	if err != nil {
		return err
	}
	timeout := time.Duration(o.timeoutMs) * time.Millisecond
	l, err := makeSS2022(method, o.server, target, 0, o.size, timeout)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, l.close()) }()
	out, err := runSmoke(l, o.packets, o.warmup, o.size, timeout)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// pendingPacket 记录待确认数据报的发送时间和计量状态。
type pendingPacket struct {
	sent     int64
	measured bool
}

// receivedPacket 保存一次数据报接收的内容、时间和错误。
type receivedPacket struct {
	data []byte
	at   int64
	err  error
}

func runAssociation(id int, l link, o options, w window) associationResult {
	out := associationResult{Id: id}
	events := make(chan receivedPacket, o.inFlight*2+32)
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(done)
		for {
			data, err := l.receive()
			event := receivedPacket{data: data, at: clockNow(), err: err}
			select {
			case events <- event:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		close(stop)
		_ = l.close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}()
	waitUntil(w.WarmupQpc, w.Frequency)
	pending := make(map[uint64]pendingPacket)
	seen := make(map[uint64]struct{})
	ring := make([]uint64, 8192)
	var sequence, highest uint64
	var ringPos int
	nextQueue := w.T0
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	drainUntil := w.T1 + w.Frequency/5
	for {
		now := clockNow()
		if now >= drainUntil || (now >= w.T1 && len(pending) == 0) {
			break
		}
		if now < w.T1 && len(pending) < o.inFlight {
			sequence++
			measured := now >= w.T0
			if measured {
				out.Offered++
			}
			data := payload(id, sequence, o.size)
			sentAt := clockNow()
			err := l.send(data)
			if err != nil {
				if measured {
					out.SendErrors++
				}
				out.Error = err.Error()
				break
			}
			pending[sequence] = pendingPacket{sent: sentAt, measured: measured}
			if measured {
				out.Accepted++
			}
			if len(pending) > out.MaxInFlight {
				out.MaxInFlight = len(pending)
			}
			continue
		}
		select {
		case event := <-events:
			if event.err != nil {
				if event.at < w.T1 {
					out.ReadErrors++
					out.Error = event.err.Error()
				}
				return finishAssociation(out)
			}
			seq, err := identify(event.data, id, o.size)
			if err != nil {
				out.Invalid++
				out.Error = err.Error()
				return finishAssociation(out)
			}
			item, ok := pending[seq]
			if !ok {
				if seq > sequence {
					out.Invalid++
					out.Error = "response sequence was never sent"
					return finishAssociation(out)
				}
				if _, duplicate := seen[seq]; duplicate {
					out.Duplicates++
				} else {
					out.LateOrUnknown++
				}
				continue
			}
			delete(pending, seq)
			if item.measured && event.at <= w.T1 {
				if seq < highest {
					out.Reordered++
				} else {
					highest = seq
				}
			}
			if len(seen) == len(ring) {
				delete(seen, ring[ringPos])
			}
			ring[ringPos] = seq
			ringPos = (ringPos + 1) % len(ring)
			seen[seq] = struct{}{}
			if item.measured && event.at <= w.T1 {
				out.Verified++
				out.RttQpc = append(out.RttQpc, event.at-item.sent)
			} else if item.measured {
				out.LateOrUnknown++
			}
		case <-ticker.C:
			now = clockNow()
			for seq, item := range pending {
				if now-item.sent >= w.Frequency {
					delete(pending, seq)
					if item.measured {
						out.TimedOut++
					}
				}
			}
			if now >= nextQueue && now <= w.T1 {
				out.Queue = append(out.Queue, queuePoint{Qpc: now, Pending: len(pending), Verified: out.Verified})
				nextQueue += w.Frequency
			}
		}
	}
	return finishAssociation(out)
}

func finishAssociation(out associationResult) associationResult {
	if out.Accepted >= out.Verified {
		out.Lost = out.Accepted - out.Verified
	}
	return out
}

func main() {
	var o options
	flag.StringVar(&o.protocol, "protocol", "", "ss2022-udp or xudp")
	flag.StringVar(&o.server, "server", "", "server address")
	flag.StringVar(&o.target, "target", "", "UDP target address")
	flag.StringVar(&o.ready, "ready", "", "ready marker")
	flag.StringVar(&o.windowFile, "window", "", "QPC window")
	flag.StringVar(&o.output, "output", "", "result JSON")
	flag.IntVar(&o.associations, "associations", 1, "independent associations")
	flag.IntVar(&o.associationStart, "association-start", 0, "first globally unique association ID")
	flag.IntVar(&o.inFlight, "in-flight", 1, "in-flight per association")
	flag.IntVar(&o.size, "payload", 512, "payload bytes")
	flag.BoolVar(&o.smoke, "smoke", false, "run fixed-count SS2022 interoperability check")
	flag.IntVar(&o.packets, "packets", 64, "verified smoke packets")
	flag.IntVar(&o.warmup, "warmup", 4, "smoke warmup packets")
	flag.IntVar(&o.timeoutMs, "timeout-ms", 2000, "smoke packet timeout in milliseconds")
	flag.Parse()
	if profilePath := os.Getenv("PRISM_HARNESS_UDP_PROFILE_PATH"); profilePath != "" {
		file, err := os.Create(profilePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err = pprof.StartCPUProfile(file); err != nil {
			_ = file.Close()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer func() { pprof.StopCPUProfile(); _ = file.Close() }()
	}
	invalidBase := (o.protocol != "ss2022-udp" && o.protocol != "xudp") || o.server == "" || o.target == "" || o.associations < 1 || o.associations > 64 || o.associationStart < 0 || o.associationStart+o.associations > 64 || o.inFlight < 1 || o.inFlight > 64 || o.size < 64 || o.size > 1200
	invalidSmoke := o.smoke && (o.protocol != "ss2022-udp" || o.associations != 1 || o.associationStart != 0 || o.inFlight != 1 || o.packets < 1 || o.packets > 65536 || o.warmup < 0 || o.warmup > 4096 || o.timeoutMs < 1 || o.timeoutMs > 30000)
	missingWindow := !o.smoke && (o.ready == "" || o.windowFile == "" || o.output == "")
	if invalidBase || invalidSmoke || missingWindow {
		fmt.Fprintln(os.Stderr, "invalid options")
		os.Exit(2)
	}
	target, err := net.ResolveUDPAddr("udp4", o.target)
	if err != nil || target.IP.To4() == nil {
		fmt.Fprintln(os.Stderr, "invalid UDP target")
		os.Exit(2)
	}
	var uuid []byte
	if o.protocol == "ss2022-udp" {
		if os.Getenv("PRISM_HARNESS_PSK") == "" {
			err = errors.New("missing SS2022 key")
		}
	} else {
		uuid, err = hex.DecodeString(strings.ReplaceAll(os.Getenv("PRISM_HARNESS_UUID"), "-", ""))
		if err == nil && len(uuid) != 16 {
			err = errors.New("invalid UUID")
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if o.smoke {
		if err = runSSSmoke(o, target); err != nil {
			fmt.Fprintln(os.Stderr, "SS2022 smoke:", err)
			os.Exit(1)
		}
		return
	}
	links := make([]link, 0, o.associations)
	defer func() {
		for _, l := range links {
			_ = l.close()
		}
	}()
	for localID := 0; localID < o.associations; localID++ {
		id := o.associationStart + localID
		var l link
		if o.protocol == "ss2022-udp" {
			var method shadowsocks.Method
			method, err = shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", os.Getenv("PRISM_HARNESS_PSK"), time.Now)
			if err == nil {
				l, err = makeSS2022(method, o.server, target, id, o.size, 5*time.Second)
			}
		} else {
			l, err = makeXudp(o.server, target, uuid, id, o.size)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "association readiness:", id, err)
			os.Exit(1)
		}
		links = append(links, l)
	}
	if err = writeJSON(o.ready, map[string]any{"role": "client", "pid": os.Getpid(), "associations": len(links), "associationStart": o.associationStart}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w, err := readWindow(o.windowFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	results := make(chan associationResult, o.associations)
	var wg sync.WaitGroup
	for localID, l := range links {
		wg.Add(1)
		go func(id int, l link) { defer wg.Done(); results <- runAssociation(id, l, o, w) }(o.associationStart+localID, l)
	}
	wg.Wait()
	close(results)
	out := result{Schema: "PrismUdpLadder/1", Protocol: o.protocol, Pid: os.Getpid(), Window: w, Associations: o.associations, AssociationStart: o.associationStart, InFlight: o.inFlight, PayloadBytes: o.size, DuplicateHistory: 8192, Status: "complete"}
	for item := range results {
		out.Results = append(out.Results, item)
		if item.Invalid > 0 || item.ReadErrors > 0 || item.SendErrors > 0 {
			out.Status = "failed"
		}
	}
	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].Id < out.Results[j].Id })
	if err = writeJSON(o.output, out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
