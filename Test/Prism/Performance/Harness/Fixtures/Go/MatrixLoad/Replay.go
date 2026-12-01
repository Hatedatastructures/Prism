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

type replayEvent struct {
	OffsetMicros int64  `json:"offsetMicros"`
	User         int    `json:"user"`
	Kind         string `json:"kind"`
	PayloadBytes int    `json:"payloadBytes"`
	Close        string `json:"close"`
}

type replaySchedule struct {
	Schema string        `json:"schema"`
	Users  int           `json:"users"`
	Events []replayEvent `json:"events"`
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
	if s.Schema != "PrismEqualLoadSchedule/1" || s.Users != connections || s.Users != 8 || len(s.Events) == 0 {
		return s, "", errors.New("invalid replay schedule identity or user count")
	}
	var last int64 = -1
	for _, e := range s.Events {
		if e.OffsetMicros < last || e.OffsetMicros < 0 || e.OffsetMicros > 120000000 || e.User < 0 || e.User >= s.Users || e.PayloadBytes < 1 || e.PayloadBytes > blockSize {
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

func existingRequest(index int, scheduled int64, event replayEvent, conn net.Conn, lock *sync.Mutex) request {
	lock.Lock()
	defer lock.Unlock()
	r := request{Index: index, ScheduledQpc: scheduled, StartQpc: clockNow()}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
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
	}
	return r
}

func runReplay(o options, w window, connections []net.Conn, s replaySchedule, fingerprint string) summary {
	results := make(chan request, len(s.Events))
	locks := make([]sync.Mutex, s.Users)
	for index, event := range s.Events {
		scheduled := w.T0 + event.OffsetMicros*w.Frequency/1000000
		if scheduled >= w.T1 {
			results <- request{Index: index, ScheduledQpc: scheduled, Error: "schedule outside window"}
			continue
		}
		waitUntil(scheduled, w.Frequency)
		go func(index int, event replayEvent, scheduled int64) {
			var r request
			if event.Kind == "persistent" {
				r = existingRequest(index, scheduled, event, connections[event.User], &locks[event.User])
			} else {
				requestOptions := o
				requestOptions.payload = event.PayloadBytes
				r = oneRequest(index, scheduled, requestOptions)
			}
			r.User, r.Kind, r.PayloadBytes, r.Close = event.User, event.Kind, event.PayloadBytes, event.Close
			results <- r
		}(index, event, scheduled)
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
