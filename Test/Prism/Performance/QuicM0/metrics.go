package main

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
)

// Measurements are from the client, not a capture at a network interface.
type Counters struct {
	Connections      atomic.Uint64
	QuicSent         atomic.Uint64
	QuicReceived     atomic.Uint64
	QuicDropped      atomic.Uint64
	SentReset        atomic.Uint64
	ReceivedReset    atomic.Uint64
	SentStop         atomic.Uint64
	ReceivedStop     atomic.Uint64
	UDPSent          atomic.Uint64
	UDPReceived      atomic.Uint64
	UDPSentBytes     atomic.Uint64
	UDPReceivedBytes atomic.Uint64
	UDPSendErrors    atomic.Uint64
	UDPReceiveErrors atomic.Uint64
}

type Counts struct {
	Connections      uint64 `json:"connections"`
	QuicSent         uint64 `json:"quic_sent_events"`
	QuicReceived     uint64 `json:"quic_received_events"`
	QuicDropped      uint64 `json:"quic_dropped_events"`
	SentReset        uint64 `json:"sent_reset_stream_frames"`
	ReceivedReset    uint64 `json:"received_reset_stream_frames"`
	SentStop         uint64 `json:"sent_stop_sending_frames"`
	ReceivedStop     uint64 `json:"received_stop_sending_frames"`
	UDPSent          uint64 `json:"udp_successful_send_calls"`
	UDPReceived      uint64 `json:"udp_successful_receive_calls"`
	UDPSentBytes     uint64 `json:"udp_sent_payload_bytes"`
	UDPReceivedBytes uint64 `json:"udp_received_payload_bytes"`
	UDPSendErrors    uint64 `json:"udp_send_errors"`
	UDPReceiveErrors uint64 `json:"udp_receive_errors"`
}

func (C *Counters) Snapshot() Counts {
	return Counts{C.Connections.Load(), C.QuicSent.Load(), C.QuicReceived.Load(),
		C.QuicDropped.Load(), C.SentReset.Load(), C.ReceivedReset.Load(),
		C.SentStop.Load(), C.ReceivedStop.Load(), C.UDPSent.Load(), C.UDPReceived.Load(),
		C.UDPSentBytes.Load(), C.UDPReceivedBytes.Load(), C.UDPSendErrors.Load(), C.UDPReceiveErrors.Load()}
}

func (C Counts) Minus(B Counts) Counts {
	return Counts{C.Connections - B.Connections, C.QuicSent - B.QuicSent,
		C.QuicReceived - B.QuicReceived, C.QuicDropped - B.QuicDropped,
		C.SentReset - B.SentReset, C.ReceivedReset - B.ReceivedReset,
		C.SentStop - B.SentStop, C.ReceivedStop - B.ReceivedStop, C.UDPSent - B.UDPSent,
		C.UDPReceived - B.UDPReceived, C.UDPSentBytes - B.UDPSentBytes,
		C.UDPReceivedBytes - B.UDPReceivedBytes, C.UDPSendErrors - B.UDPSendErrors,
		C.UDPReceiveErrors - B.UDPReceiveErrors}
}

func (C *Counters) Trace(_ context.Context, _ bool, _ quic.ConnectionID) qlogwriter.Trace {
	C.Connections.Add(1)
	return &PacketTrace{Counters: C}
}

type PacketTrace struct{ Counters *Counters }

func (T *PacketTrace) SupportsSchemas(Schema string) bool { return Schema == qlog.EventSchema }
func (T *PacketTrace) AddProducer() qlogwriter.Recorder   { return &PacketRecorder{Counters: T.Counters} }

type PacketRecorder struct{ Counters *Counters }

func (R *PacketRecorder) RecordEvent(Event qlogwriter.Event) {
	switch E := Event.(type) {
	case qlog.PacketSent:
		R.Counters.QuicSent.Add(1)
		R.CountFrames(E.Frames, true)
	case qlog.PacketReceived:
		R.Counters.QuicReceived.Add(1)
		R.CountFrames(E.Frames, false)
	case qlog.PacketDropped:
		R.Counters.QuicDropped.Add(1)
	}
}

func (R *PacketRecorder) CountFrames(Frames []qlog.Frame, Sent bool) {
	for _, Frame := range Frames {
		switch Frame.Frame.(type) {
		case *qlog.ResetStreamFrame:
			if Sent {
				R.Counters.SentReset.Add(1)
			} else {
				R.Counters.ReceivedReset.Add(1)
			}
		case *qlog.StopSendingFrame:
			if Sent {
				R.Counters.SentStop.Add(1)
			} else {
				R.Counters.ReceivedStop.Add(1)
			}
		}
	}
}

func (R *PacketRecorder) Close() error { return nil }

// Exposing only net.PacketConn forces the library's basic, non-GSO UDP path.
type CountedPacketConn struct {
	net.PacketConn
	Counters *Counters
}

func (C *CountedPacketConn) WriteTo(P []byte, Addr net.Addr) (int, error) {
	N, Err := C.PacketConn.WriteTo(P, Addr)
	if Err != nil || N != len(P) {
		C.Counters.UDPSendErrors.Add(1)
	} else {
		C.Counters.UDPSent.Add(1)
		C.Counters.UDPSentBytes.Add(uint64(N))
	}
	return N, Err
}

func (C *CountedPacketConn) ReadFrom(P []byte) (int, net.Addr, error) {
	N, Addr, Err := C.PacketConn.ReadFrom(P)
	if Err != nil {
		C.Counters.UDPReceiveErrors.Add(1)
	} else {
		C.Counters.UDPReceived.Add(1)
		C.Counters.UDPReceivedBytes.Add(uint64(N))
	}
	return N, Addr, Err
}
