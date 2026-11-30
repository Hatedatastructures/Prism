// Package main provides an independent SS2022 UDP echo benchmark using the
// frozen metacubex sing-shadowsocks stack used by mihomo.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	M "github.com/metacubex/sing/common/metadata"
)

const (
	benchmarkSchema = "PrismSs2022UdpBench/2"
	defaultPSK      = "5n5ESu953i/pjIp02oZvHA=="
)

type options struct {
	serverPort    uint
	targetPort    uint
	psk           string
	warmupPackets uint64
	packets       uint64
	payloadBytes  uint64
	peers         uint
	inFlight      uint
	offeredPPS    uint64
	timeout       time.Duration
	lateWindow    time.Duration
	traceStride   uint64
	traceFile     string
}

type batchResult struct {
	roundTrips     []int64
	sendIntervals  []int64
	completionGaps []int64
	elapsed        time.Duration
	offered        uint64
	accepted       uint64
	completed      uint64
	timeouts       uint64
	duplicates     uint64
	windowRejected uint64
	sendFailures   uint64
	maxInFlight    uint64
}

type measurement struct {
	batch        batchResult
	totalElapsed time.Duration
}

func parseOptions() (options, error) {
	var result options
	defaultPeers := uint64(1)
	if rawPeers, ok := os.LookupEnv("PRISM_SS2022_UDP_PEERS"); ok {
		parsedPeers, err := strconv.ParseUint(rawPeers, 10, 16)
		if err != nil {
			return options{}, fmt.Errorf("invalid PRISM_SS2022_UDP_PEERS: %w", err)
		}
		defaultPeers = parsedPeers
	}
	flag.UintVar(&result.serverPort, "server-port", 0, "SS2022 server UDP port")
	flag.UintVar(&result.targetPort, "target-port", 0, "echo target UDP port")
	flag.StringVar(&result.psk, "psk", defaultPSK, "base64 SS2022 PSK")
	flag.Uint64Var(&result.warmupPackets, "warmup-packets", 256, "warm-up packet count")
	flag.Uint64Var(&result.packets, "packets", 65536, "measured packet count")
	flag.Uint64Var(&result.payloadBytes, "payload-bytes", 512, "payload bytes per packet")
	flag.UintVar(&result.peers, "peers", uint(defaultPeers), "independent UDP source peers")
	flag.UintVar(&result.inFlight, "in-flight", 1, "maximum in-flight packets")
	flag.Uint64Var(&result.offeredPPS, "offered-pps", 0, "offered packets per second")
	timeoutMS := flag.Int64("timeout-ms", 30000, "per-packet receive deadline")
	lateWindowMS := flag.Int64("late-window-ms", 100, "accepted compatibility option")
	flag.Uint64Var(&result.traceStride, "trace-stride", 0, "accepted compatibility option")
	flag.StringVar(&result.traceFile, "trace-file", "", "accepted compatibility option")
	flag.Parse()

	if flag.NArg() != 0 {
		return options{}, errors.New("unexpected positional arguments")
	}
	if result.serverPort == 0 || result.serverPort > 65535 ||
		result.targetPort == 0 || result.targetPort > 65535 {
		return options{}, errors.New("server and target ports must be 1..65535")
	}
	if result.psk == "" || result.packets == 0 || result.payloadBytes == 0 ||
		result.payloadBytes > 65507 {
		return options{}, errors.New("invalid PSK, packet count or payload size")
	}
	if result.inFlight != 1 {
		return options{}, errors.New("independent UDP client currently requires in-flight=1")
	}
	if result.peers == 0 || result.peers > 256 {
		return options{}, errors.New("independent UDP client requires peers=1..256")
	}
	if result.offeredPPS != 0 {
		return options{}, errors.New("independent UDP client currently requires offered-pps=0")
	}
	if result.traceStride != 0 || result.traceFile != "" {
		return options{}, errors.New("independent UDP client does not emit the C++ trace format")
	}
	if *timeoutMS <= 0 || *lateWindowMS < 0 {
		return options{}, errors.New("invalid timeout or late-window value")
	}
	result.timeout = time.Duration(*timeoutMS) * time.Millisecond
	result.lateWindow = time.Duration(*lateWindowMS) * time.Millisecond
	return result, nil
}

func splitCount(total uint64, peers uint, index uint) uint64 {
	base := total / uint64(peers)
	if uint64(index) < total%uint64(peers) {
		return base + 1
	}
	return base
}

func mergeBatch(aggregate *batchResult, batch batchResult) {
	aggregate.roundTrips = append(aggregate.roundTrips, batch.roundTrips...)
	aggregate.sendIntervals = append(aggregate.sendIntervals, batch.sendIntervals...)
	aggregate.completionGaps = append(aggregate.completionGaps, batch.completionGaps...)
	aggregate.elapsed += batch.elapsed
	aggregate.offered += batch.offered
	aggregate.accepted += batch.accepted
	aggregate.completed += batch.completed
	aggregate.timeouts += batch.timeouts
	aggregate.duplicates += batch.duplicates
	aggregate.windowRejected += batch.windowRejected
	aggregate.sendFailures += batch.sendFailures
	if batch.maxInFlight > aggregate.maxInFlight {
		aggregate.maxInFlight = batch.maxInFlight
	}
}

func makePayload(sequence, size uint64) []byte {
	payload := make([]byte, size)
	for offset := range payload {
		payload[offset] = byte((sequence*131 + uint64(offset)*17 + (sequence >> 7)) & 0xff)
	}
	identityBytes := uint64(8)
	if size < identityBytes {
		identityBytes = size
	}
	for offset := uint64(0); offset < identityBytes; offset++ {
		payload[offset] = byte(sequence >> (offset * 8))
	}
	return payload
}

func readSequence(payload []byte) (uint64, bool) {
	if len(payload) < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(payload[:8]), true
}

func runBatch(packetConn net.PacketConn, target M.Socksaddr, opts options,
	firstSequence, count uint64, record bool) (batchResult, error) {
	result := batchResult{
		offered:     count,
		maxInFlight: 1,
	}
	known := make(map[uint64]struct{}, opts.warmupPackets+opts.packets)
	// The packet connection decodes SS2022 framing before returning payload,
	// but its underlying UDP read still needs room for the complete wire frame.
	buffer := make([]byte, 65535)
	clockFrequency := benchmarkClockFrequency()
	started := benchmarkClockNow()
	var lastSend int64
	var lastCompletion int64

	for index := uint64(0); index < count; index++ {
		sequence := firstSequence + index
		payload := makePayload(sequence, opts.payloadBytes)
		sendStarted := benchmarkClockNow()
		sendDeadline := time.Now()
		written, err := packetConn.WriteTo(payload, target)
		if err != nil {
			result.sendFailures++
			continue
		}
		if written != len(payload) {
			return batchResult{}, fmt.Errorf("short UDP write sequence=%d written=%d expected=%d",
				sequence, written, len(payload))
		}
		result.accepted++
		known[sequence] = struct{}{}
		if record && lastSend != 0 {
			result.sendIntervals = append(result.sendIntervals,
				ticksToNanoseconds(sendStarted-lastSend, clockFrequency))
		}
		lastSend = sendStarted

		deadline := sendDeadline.Add(opts.timeout)
		if err := packetConn.SetReadDeadline(deadline); err != nil {
			return batchResult{}, fmt.Errorf("set UDP receive deadline: %w", err)
		}
		completedAt := int64(0)
		for {
			readBytes, source, readErr := packetConn.ReadFrom(buffer)
			if readErr != nil {
				var netError net.Error
				if errors.As(readErr, &netError) && netError.Timeout() {
					result.timeouts++
					break
				}
				return batchResult{}, fmt.Errorf("SS2022 UDP receive sequence=%d: %w", sequence, readErr)
			}
			if source.String() != target.String() {
				return batchResult{}, fmt.Errorf("SS2022 UDP source mismatch expected=%s actual=%s",
					target.String(), source.String())
			}
			received := buffer[:readBytes]
			if !bytes.Equal(received, payload) {
				receivedSequence, ok := readSequence(received)
				if !ok {
					return batchResult{}, fmt.Errorf("SS2022 UDP short response sequence=%d bytes=%d",
						sequence, readBytes)
				}
				if _, duplicate := known[receivedSequence]; duplicate {
					result.duplicates++
					continue
				}
				return batchResult{}, fmt.Errorf(
					"SS2022 UDP payload mismatch sequence=%d received_sequence=%d",
					sequence, receivedSequence)
			}
			completedAt = benchmarkClockNow()
			result.completed++
			if record {
				result.roundTrips = append(result.roundTrips,
					ticksToNanoseconds(completedAt-sendStarted, clockFrequency))
				if lastCompletion != 0 {
					result.completionGaps = append(result.completionGaps,
						ticksToNanoseconds(completedAt-lastCompletion, clockFrequency))
				}
			}
			lastCompletion = completedAt
			break
		}
	}
	result.elapsed = time.Duration(ticksToNanoseconds(
		benchmarkClockNow()-started, clockFrequency))
	return result, nil
}

func measure(opts options) (measurement, error) {
	method, err := shadowaead_2022.NewWithPassword(
		"2022-blake3-aes-128-gcm", opts.psk, time.Now)
	if err != nil {
		return measurement{}, fmt.Errorf("create SS2022 method: %w", err)
	}
	server := net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", opts.serverPort))
	target := M.ParseSocksaddr(net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", opts.targetPort)))
	type peerConnection struct {
		raw    net.Conn
		packet net.PacketConn
	}
	connections := make([]peerConnection, 0, opts.peers)
	closeConnections := func() {
		for _, connection := range connections {
			_ = connection.packet.Close()
			_ = connection.raw.Close()
		}
	}
	for index := uint(0); index < opts.peers; index++ {
		raw, dialErr := net.DialTimeout("udp", server, 5*time.Second)
		if dialErr != nil {
			closeConnections()
			return measurement{}, fmt.Errorf("dial SS2022 server peer=%d: %w", index, dialErr)
		}
		connections = append(connections, peerConnection{
			raw:    raw,
			packet: method.DialPacketConn(raw),
		})
	}
	defer closeConnections()

	clockFrequency := benchmarkClockFrequency()
	started := benchmarkClockNow()
	var aggregate batchResult
	aggregate.maxInFlight = 1
	for index, connection := range connections {
		warmupCount := splitCount(opts.warmupPackets, opts.peers, uint(index))
		if warmupCount != 0 {
			if _, runErr := runBatch(connection.packet, target, opts, 1, warmupCount, false); runErr != nil {
				return measurement{}, runErr
			}
		}
		batch, runErr := runBatch(connection.packet, target, opts,
			warmupCount+1, splitCount(opts.packets, opts.peers, uint(index)), true)
		if runErr != nil {
			return measurement{}, runErr
		}
		mergeBatch(&aggregate, batch)
	}
	return measurement{
		batch: aggregate,
		totalElapsed: time.Duration(ticksToNanoseconds(
			benchmarkClockNow()-started, clockFrequency)),
	}, nil
}

func quantile(values []int64, percentile float64) int64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]int64(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(float64(len(sorted))*percentile+0.999999999) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

func perSecond(count uint64, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(count) / elapsed.Seconds()
}

func main() {
	runtime.GOMAXPROCS(1)
	opts, err := parseOptions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid SS2022 UDP benchmark arguments: %v\n", err)
		os.Exit(2)
	}
	result, err := measure(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "RESULT status=failed reason=%s\n", err)
		os.Exit(1)
	}
	batch := result.batch
	lost := batch.accepted - batch.completed
	status := "complete"
	if batch.completed != batch.offered {
		status = "complete_with_loss"
	}
	measuredPayloadBytes := opts.packets * opts.payloadBytes
	effectiveBytes := batch.completed * opts.payloadBytes * 2
	seconds := batch.elapsed.Seconds()
	mibPerSecond := float64(0)
	if seconds > 0 {
		mibPerSecond = float64(effectiveBytes) / seconds / 1048576
	}
	lossRatio := float64(0)
	if batch.accepted != 0 {
		lossRatio = float64(lost) / float64(batch.accepted)
	}
	fmt.Printf("RESULT status=%s packets=%d warmup=%d payload_bytes=%d "+
		"measured_payload_bytes=%d effective_bytes=%d elapsed_ns=%d "+
		"total_elapsed_ns=%d mib_per_second=%.9f rtt_p50_ns=%d "+
		"rtt_p95_ns=%d rtt_p99_ns=%d in_flight=%d max_in_flight=%d "+
		"schema=%s offered_pps=0 offered=%d accepted=%d completed=%d "+
		"lost=%d timeouts=%d duplicates=%d window_rejected=%d send_failures=%d "+
		"offered_schedule_ns=0 offered_attempt_pps=%.9f accepted_pps=%.9f "+
		"completed_pps=%.9f loss_ratio=%.9f send_interval_p95_ns=%d "+
		"send_interval_p99_ns=%d completion_interval_p95_ns=%d "+
		"completion_interval_p99_ns=%d payload_identity_mismatches=0 "+
		"target_identity_mismatches=0 late_window_ms=%d receive_mode=go-sing peers=%d\n",
		status, opts.packets, opts.warmupPackets, opts.payloadBytes,
		measuredPayloadBytes, effectiveBytes, batch.elapsed.Nanoseconds(),
		result.totalElapsed.Nanoseconds(), mibPerSecond,
		quantile(batch.roundTrips, 0.50), quantile(batch.roundTrips, 0.95),
		quantile(batch.roundTrips, 0.99), opts.inFlight, batch.maxInFlight,
		benchmarkSchema, batch.offered, batch.accepted, batch.completed,
		lost, batch.timeouts, batch.duplicates, batch.windowRejected,
		batch.sendFailures, perSecond(batch.offered, batch.elapsed),
		perSecond(batch.accepted, batch.elapsed), perSecond(batch.completed, batch.elapsed),
		lossRatio, quantile(batch.sendIntervals, 0.95), quantile(batch.sendIntervals, 0.99),
		quantile(batch.completionGaps, 0.95), quantile(batch.completionGaps, 0.99),
		opts.lateWindow.Milliseconds(), opts.peers)
}
