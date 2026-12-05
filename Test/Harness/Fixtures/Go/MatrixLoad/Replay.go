package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

// replayEvent 描述一次计划回放的用户操作。
type replayEvent struct {
	OffsetMicros int64  `json:"offsetMicros"`
	User         int    `json:"user"`
	Kind         string `json:"kind"`
	PayloadBytes int    `json:"payloadBytes"`
	Close        string `json:"close"`
}

// replayPhase 描述回放阶段的起点、时长和目标速率。
type replayPhase struct {
	Name            string `json:"name"`
	StartMicros     int64  `json:"startMicros"`
	DurationSeconds int    `json:"durationSeconds"`
	RatePerSecond   int    `json:"ratePerSecond"`
}

// slowGroupSpec 配置慢连接组的数量、写入量和间隔。
type slowGroupSpec struct {
	Kind           string `json:"kind"`
	Connections    int    `json:"connections"`
	BytesPerTick   int    `json:"bytesPerTick"`
	IntervalMillis int    `json:"intervalMillis"`
}

// replaySchedule 汇集用户、阶段、慢连接组和回放事件。
type replaySchedule struct {
	Schema     string          `json:"schema"`
	Users      int             `json:"users"`
	Phases     []replayPhase   `json:"phases,omitempty"`
	SlowGroups []slowGroupSpec `json:"slowGroups,omitempty"`
	Events     []replayEvent   `json:"events"`
}

func readReplay(path string, connections int) (replaySchedule, string, error) {
	var s replaySchedule
	data, err := os.ReadFile(path)
	if err != nil {
		return s, "", err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&s); err != nil {
		return s, "", err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return s, "", errors.New("trailing replay schedule data")
	}
	if s.Users != connections || s.Users != 8 || len(s.Events) == 0 {
		return s, "", errors.New("invalid replay schedule identity or user count")
	}
	limit := int64(120000000)
	switch s.Schema {
	case "PrismEqualLoadSchedule/1":
		if len(s.Phases) != 0 || len(s.SlowGroups) != 0 {
			return s, "", errors.New("legacy replay cannot contain phases or slow groups")
		}
	case "PrismOverloadReplay/1":
		limit = 600000000
		if err := validateOverload(s); err != nil {
			return s, "", err
		}
	default:
		return s, "", errors.New("invalid replay schedule schema")
	}
	var last int64 = -1
	for _, e := range s.Events {
		if e.OffsetMicros < last || e.OffsetMicros < 0 || e.OffsetMicros > limit || e.User < 0 || e.User >= s.Users || e.PayloadBytes < 1 || e.PayloadBytes > blockSize {
			return s, "", errors.New("invalid replay schedule event")
		}
		if (e.Kind != "persistent" || e.Close != "end-of-window") && (e.Kind != "churn" || e.Close != "after-response") {
			return s, "", errors.New("invalid replay connection or close action")
		}
		last = e.OffsetMicros
	}
	sum := sha256.Sum256(data)
	return s, hex.EncodeToString(sum[:]), nil
}

// directReplayPorts fixes persistent users first and assigns churn ports in replay order.
func directReplayPorts(s replaySchedule, start int) ([]int, error) {
	const users, churn = 8, 3000
	if s.Schema != "PrismEqualLoadSchedule/1" || s.Users != users || len(s.Events) != 2*churn ||
		start < 1 || start > 65536-(users+churn) {
		return nil, errors.New("invalid direct Trojan mixed source-port plan")
	}
	ports := make([]int, len(s.Events))
	short, persistent := 0, 0
	for i, event := range s.Events {
		if event.User < 0 || event.User >= users {
			return nil, errors.New("invalid direct Trojan replay user")
		}
		switch event.Kind {
		case "persistent":
			ports[i] = start + event.User
			persistent++
		case "churn":
			if short >= churn {
				return nil, errors.New("too many direct Trojan short requests")
			}
			ports[i] = start + users + short
			short++
		default:
			return nil, errors.New("invalid direct Trojan replay action")
		}
	}
	if short != churn || persistent != churn {
		return nil, errors.New("incomplete direct Trojan mixed plan")
	}
	return ports, nil
}

// validateOverload fixes the exact offered work and groups up to eight users at the same timestamp.
func validateOverload(s replaySchedule) error {
	if len(s.SlowGroups) != 2 {
		return errors.New("invalid slow group count")
	}
	for i, group := range s.SlowGroups {
		if group.Kind != []string{"read", "write"}[i] || group.Connections < 1 || group.Connections > 64 ||
			group.BytesPerTick < 1 || group.BytesPerTick > blockSize || group.IntervalMillis != 1000 {
			return errors.New("invalid slow group plan")
		}
	}
	if len(s.Phases) != 3 || len(s.Events) > 120000 || len(s.Events)%2 != 0 {
		return errors.New("invalid overload phase or event count")
	}
	var start, ordinal int64
	index := 0
	for phaseIndex, phase := range s.Phases {
		if phase.Name != []string{"steady", "burst", "recovery"}[phaseIndex] || phase.StartMicros != start ||
			phase.DurationSeconds < 1 || phase.DurationSeconds > 600 || phase.RatePerSecond < 1 || phase.RatePerSecond > 1000 {
			return errors.New("invalid overload phase")
		}
		if phaseIndex == 1 && phase.RatePerSecond <= s.Phases[0].RatePerSecond ||
			phaseIndex == 2 && phase.RatePerSecond != s.Phases[0].RatePerSecond {
			return errors.New("invalid overload rates")
		}
		start += int64(phase.DurationSeconds) * 1000000
		if start > 600000000 {
			return errors.New("overload window too long")
		}
		for second := 0; second < phase.DurationSeconds; second++ {
			for tick := 0; tick < phase.RatePerSecond; tick++ {
				if index+1 >= len(s.Events) {
					return errors.New("incomplete overload events")
				}
				offset := phase.StartMicros + int64(second)*1000000 + int64(tick/s.Users*s.Users)*1000000/int64(phase.RatePerSecond)
				user := int((ordinal + int64(tick)) % int64(s.Users))
				a, b := s.Events[index], s.Events[index+1]
				if a.OffsetMicros != offset || b.OffsetMicros != offset || a.User != user || b.User != user ||
					a.Kind != "churn" || a.Close != "after-response" || b.Kind != "persistent" ||
					b.Close != "end-of-window" || a.PayloadBytes != b.PayloadBytes || a.PayloadBytes != s.Events[0].PayloadBytes {
					return errors.New("overload events differ from phase plan")
				}
				index += 2
			}
			ordinal += int64(phase.RatePerSecond)
		}
	}
	if index != len(s.Events) {
		return errors.New("unexpected overload events")
	}
	return nil
}

func existingRequest(index int, scheduled int64, event replayEvent, conn net.Conn, lock *sync.Mutex) request {
	return replayRequest(index, scheduled, event, conn, lock, false, time.Time{})
}

func replayRequest(index int, scheduled int64, event replayEvent, conn net.Conn, lock *sync.Mutex, detailed bool, cutoff time.Time) request {
	lock.Lock()
	defer lock.Unlock()
	r := request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow()}
	deadline := time.Now().Add(10 * time.Second)
	if !cutoff.IsZero() && cutoff.Before(deadline) {
		deadline = cutoff
	}
	_ = conn.SetDeadline(deadline)
	data := payload()[:event.PayloadBytes]
	if err := writeAll(conn, data); err != nil {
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
		r.Error = "persistent response missing or mismatch"
		if detailed && err != nil {
			r.Error = "persistent response read: " + err.Error()
		}
	}
	return r
}

// remainingWindow avoids multiplying a long QPC interval by nanoseconds in int64.
func remainingWindow(w window) time.Duration {
	remaining := w.T1 - clockNow()
	if remaining <= 0 {
		return 0
	}
	seconds, fraction := remaining/w.Frequency, remaining%w.Frequency
	return time.Duration(seconds)*time.Second + time.Duration(float64(fraction)*float64(time.Second)/float64(w.Frequency))
}

// Queue waits are bounded only for overload; legacy Mixed retains its existing semantics.
func existingOverloadRequest(index int, scheduled int64, event replayEvent, conn net.Conn,
	lock *sync.Mutex, slot chan struct{}, broken *bool, w window) request {
	wait := remainingWindow(w)
	if wait <= 0 {
		return request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow(), Error: "client:persistent window ended"}
	}
	if wait > 10*time.Second {
		wait = 10 * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
		if clockNow() >= w.T1 {
			return request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow(), Error: "client:persistent window ended"}
		}
		if *broken {
			return request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow(), Error: "client:persistent stream previously failed"}
		}
		r := replayRequest(index, scheduled, event, conn, lock, true, time.Now().Add(remainingWindow(w)))
		if r.Error != "" {
			*broken = true
			_ = conn.Close()
		}
		return r
	case <-timer.C:
		return request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow(), Error: "client:persistent queue deadline"}
	}
}

func runReplay(o options, w window, connections []net.Conn, s replaySchedule, fingerprint string) summary {
	if o.transport == "trojan-direct" && len(o.replayPorts) != len(s.Events) {
		return summary{Role: "client", Mode: "equal", Pid: os.Getpid(), QpcFrequency: clockFrequency(),
			Window: w, Connections: len(connections), ScheduleSha256: fingerprint, Failures: 1,
			Status: "failed", Error: "missing direct Trojan replay source plan"}
	}
	results := make(chan request, len(s.Events))
	locks := make([]sync.Mutex, s.Users)
	var slots []chan struct{}
	var broken []bool
	if s.Schema == "PrismOverloadReplay/1" {
		slots = make([]chan struct{}, s.Users)
		broken = make([]bool, s.Users)
		for i := range slots {
			slots[i] = make(chan struct{}, 1)
		}
	}
	for index, event := range s.Events {
		sourcePort := 0
		if o.transport == "trojan-direct" {
			sourcePort = o.replayPorts[index]
		}
		scheduled := w.T0 + event.OffsetMicros*w.Frequency/1000000
		if scheduled >= w.T1 {
			r := request{Index: index, ScheduledQpc: scheduled, Error: "schedule outside window"}
			if o.transport == "trojan-direct" {
				r.SourcePort, r.User, r.Kind, r.PayloadBytes, r.Close = sourcePort, event.User, event.Kind, event.PayloadBytes, event.Close
			}
			results <- r
			continue
		}
		waitUntil(scheduled, w.Frequency)
		if s.Schema == "PrismOverloadReplay/1" && clockNow() >= w.T1 {
			results <- request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow(), Error: "client:schedule window ended"}
			continue
		}
		go func(index int, event replayEvent, scheduled int64, sourcePort int) {
			var r request
			if event.Kind == "persistent" {
				if s.Schema == "PrismOverloadReplay/1" {
					r = existingOverloadRequest(index, scheduled, event, connections[event.User], &locks[event.User], slots[event.User], &broken[event.User], w)
				} else {
					r = existingRequest(index, scheduled, event, connections[event.User], &locks[event.User])
				}
			} else {
				requestOptions := o
				requestOptions.payload = event.PayloadBytes
				if s.Schema == "PrismOverloadReplay/1" {
					requestOptions.requestDeadline = time.Now().Add(remainingWindow(w))
				}
				r = oneRequest(index, scheduled, requestOptions, sourcePort)
			}
			r.User, r.Kind, r.PayloadBytes, r.Close = event.User, event.Kind, event.PayloadBytes, event.Close
			if o.transport == "trojan-direct" && event.Kind == "persistent" {
				r.SourcePort, r.SourceVerified = sourcePort, true
			}
			results <- r
		}(index, event, scheduled, sourcePort)
	}
	out := summary{Role: "client", Mode: "equal", Pid: os.Getpid(), QpcFrequency: clockFrequency(), Window: w, Connections: len(connections), ScheduleSha256: fingerprint, Status: "complete"}
	for range s.Events {
		r := <-results
		out.Requests = append(out.Requests, r)
		if r.Error != "" {
			out.Failures++
		} else {
			out.VerifiedBytes += int64(r.PayloadBytes)
		}
	}
	sort.Slice(out.Requests, func(i, j int) bool { return out.Requests[i].Index < out.Requests[j].Index })
	return out
}

// Each group owns separate connections. Operation timestamps expose an in-flight
// boundary crossing instead of assuming the socket deadline stopped it in time.
type slowConnection struct {
	kind         string
	index        int
	bytesPerTick int
	conn         net.Conn
}

// slowOperation 记录慢连接单次操作的计划和实际阶段时间。
type slowOperation struct {
	Phase         string `json:"phase"`
	ScheduledQpc  int64  `json:"scheduledQpc"`
	StartQpc      int64  `json:"startQpc"`
	WriteStartQpc int64  `json:"writeStartQpc"`
	WriteEndQpc   int64  `json:"writeEndQpc"`
	ReadStartQpc  int64  `json:"readStartQpc"`
	EndQpc        int64  `json:"endQpc"`
	WrittenBytes  int    `json:"writtenBytes"`
	ReadBytes     int    `json:"readBytes"`
	VerifiedBytes int    `json:"verifiedBytes"`
	Error         string `json:"error,omitempty"`
}

// slowMiss 记录未按计划执行的慢连接操作及原因。
type slowMiss struct {
	Phase        string `json:"phase"`
	ScheduledQpc int64  `json:"scheduledQpc"`
	Reason       string `json:"reason"`
}

// slowResult 汇总一个慢连接的操作和暂停时间。
type slowResult struct {
	Kind            string          `json:"kind"`
	Index           int             `json:"index"`
	BytesPerTick    int             `json:"bytesPerTick"`
	PauseEnteredQpc int64           `json:"pauseEnteredQpc"`
	PauseExitedQpc  int64           `json:"pauseExitedQpc"`
	CompletedQpc    int64           `json:"completedQpc"`
	Operations      []slowOperation `json:"operations"`
	MissedTicks     []slowMiss      `json:"missedTicks"`
}

func openSlowConnections(o options, groups []slowGroupSpec) ([]slowConnection, error) {
	var result []slowConnection
	ok := false
	defer func() {
		if !ok {
			for _, item := range result {
				_ = item.conn.Close()
			}
		}
	}()
	for _, group := range groups {
		mode := byte('S')
		if group.Kind == "write" {
			mode = 'E'
		}
		for index := 0; index < group.Connections; index++ {
			conn, _, err := socks(o.proxy, o.target, time.Time{})
			if err != nil {
				return nil, err
			}
			result = append(result, slowConnection{group.Kind, index, group.BytesPerTick, conn})
			_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
			if err = handshake(conn, mode); err != nil {
				return nil, err
			}
		}
	}
	ok = true
	return result, nil
}

// A slow operation ends by its phase deadline, or records the crossing/failure.
// Partial bytes are retained, and an uncertain stream is never reused.
func runSlowOperation(item slowConnection, w window, phase string, scheduled, end int64, offset *int64, pattern []byte) (out slowOperation) {
	out.Phase, out.ScheduledQpc, out.StartQpc = phase, scheduled, clockNow()
	defer func() { out.EndQpc = clockNow() }()
	if out.StartQpc >= end {
		out.Error = "phase ended before operation"
		return
	}
	remaining := window{T1: end, Frequency: w.Frequency}
	if err := item.conn.SetDeadline(time.Now().Add(remainingWindow(remaining))); err != nil {
		out.Error = err.Error()
		return
	}
	data := pattern[:item.bytesPerTick]
	if item.kind == "write" {
		out.WriteStartQpc = clockNow()
		for out.WrittenBytes < len(data) {
			if clockNow() >= end {
				out.Error = "phase ended during write"
				out.WriteEndQpc = clockNow()
				return
			}
			n, err := item.conn.Write(data[out.WrittenBytes:])
			out.WrittenBytes += n
			out.WriteEndQpc = clockNow()
			if err != nil {
				out.Error = err.Error()
				return
			}
			if n == 0 {
				out.Error = "write made no progress"
				return
			}
		}
		if clockNow() >= end {
			out.Error = "write crossed phase boundary"
			return
		}
	}
	buffer := make([]byte, len(data))
	out.ReadStartQpc = clockNow()
	for out.ReadBytes < len(buffer) {
		if clockNow() >= end {
			out.Error = "phase ended during read"
			break
		}
		n, err := item.conn.Read(buffer[out.ReadBytes:])
		out.ReadBytes += n
		if err != nil {
			out.Error = err.Error()
			break
		}
		if n == 0 {
			out.Error = "read made no progress"
			break
		}
		if item.kind == "read" {
			break
		}
	}
	if item.kind == "read" {
		if !validPayload(buffer[:out.ReadBytes], pattern, *offset) {
			out.Error = "slow read payload mismatch"
			return
		}
		*offset += int64(out.ReadBytes)
	} else if !bytes.Equal(buffer[:out.ReadBytes], data[:out.ReadBytes]) {
		out.Error = "slow write echo mismatch"
		return
	}
	out.VerifiedBytes = out.ReadBytes
	return
}

func runSlowConnection(item slowConnection, w window, phases []replayPhase) slowResult {
	result := slowResult{Kind: item.kind, Index: item.index, BytesPerTick: item.bytesPerTick, Operations: []slowOperation{}, MissedTicks: []slowMiss{}}
	var offset int64
	pattern := payload()
	broken := false
	for _, phase := range phases {
		start := w.T0 + phase.StartMicros*w.Frequency/1000000
		end := start + int64(phase.DurationSeconds)*w.Frequency
		waitUntil(start, w.Frequency)
		if phase.Name == "burst" {
			result.PauseEnteredQpc = clockNow()
			waitUntil(end, w.Frequency)
			result.PauseExitedQpc = clockNow()
			continue
		}

		for second := 0; second < phase.DurationSeconds; second++ {
			scheduled := start + int64(second)*w.Frequency
			if broken {
				result.MissedTicks = append(result.MissedTicks, slowMiss{phase.Name, scheduled, "stream previously failed"})
				continue
			}
			waitUntil(scheduled, w.Frequency)

			tickEnd := scheduled + w.Frequency
			if tickEnd > end {
				tickEnd = end
			}

			if clockNow() >= tickEnd {
				result.MissedTicks = append(result.MissedTicks, slowMiss{phase.Name, scheduled, "scheduled tick missed"})
				continue
			}
			operation := runSlowOperation(item, w, phase.Name, scheduled, tickEnd, &offset, pattern)
			if operation.EndQpc >= tickEnd && operation.Error == "" {
				operation.Error = "slow tick deadline crossed"
			}
			result.Operations = append(result.Operations, operation)
			broken = operation.Error != ""
		}
	}
	// Target S may still be blocked writing. Keep the connection open through T1.
	waitUntil(w.T1, w.Frequency)
	result.CompletedQpc = clockNow()
	return result
}

func startSlowReplay(w window, phases []replayPhase, connections []slowConnection) <-chan []slowResult {
	done := make(chan []slowResult, 1)
	go func() {
		results := make([]slowResult, len(connections))
		var wg sync.WaitGroup
		for i, item := range connections {
			wg.Add(1)
			go func(index int, c slowConnection) {
				defer wg.Done()
				results[index] = runSlowConnection(c, w, phases)
			}(i, item)
		}
		wg.Wait()
		done <- results
	}()
	return done
}
