package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
)

// countingReader 包装读取器并统计读取调用次数。
type countingReader struct {
	reader io.Reader
	reads  int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads++
	return c.reader.Read(p)
}

func TestXudpBufferedFramesPreserveBoundaries(t *testing.T) {
	frame := []byte{0, 4, 0, 1, 2, 1, 0, 3, 'a', 'b', 'c'}
	stream := &countingReader{reader: bytes.NewReader(append(append([]byte(nil), frame...), frame...))}
	buffered := bufio.NewReaderSize(stream, 64*1024)
	for i := 0; i < 2; i++ {
		got, err := xudpReceive(buffered, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234})
		if err != nil || !bytes.Equal(got, []byte("abc")) {
			t.Fatalf("frame %d: %q %v", i, got, err)
		}
	}
	if stream.reads != 1 {
		t.Fatalf("expected one underlying read, got %d", stream.reads)
	}
}

func TestSS2022IPv4TargetWireEncoding(t *testing.T) {
	target, err := net.ResolveUDPAddr("udp4", "127.0.0.1:20000")
	if err != nil {
		t.Fatal(err)
	}
	converted := M.SocksaddrFromNet(target)
	if !converted.Addr.Is4In6() {
		t.Fatal("fixture must exercise the IPv4-mapped representation")
	}
	var before, after bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&before, converted); err != nil {
		t.Fatal(err)
	}
	if err := M.SocksaddrSerializer.WriteAddrPort(&after, ss2022Target(target)); err != nil {
		t.Fatal(err)
	}
	if before.Bytes()[0] != 4 || !bytes.Equal(after.Bytes(), []byte{1, 127, 0, 0, 1, 0x4e, 0x20}) {
		t.Fatalf("unexpected destination encoding: IPv6 type=%d, IPv4 bytes=%x", before.Bytes()[0], after.Bytes())
	}
	if !ss2022Target(&net.UDPAddr{IP: net.ParseIP("::1"), Port: 20000}).Addr.Is6() {
		t.Fatal("native IPv6 must remain IPv6")
	}
}

func TestPayloadIdentityAndCorruption(t *testing.T) {
	data := payload(7, 42, 64)
	if seq, err := identify(data, 7, 64); err != nil || seq != 42 {
		t.Fatalf("valid packet rejected: %d %v", seq, err)
	}
	if _, err := identify(data, 8, 64); err == nil {
		t.Fatal("wrong association accepted")
	}
	data[30] ^= 1
	if _, err := identify(data, 7, 64); err == nil {
		t.Fatal("corrupted payload accepted")
	}
}

func TestSmokeVerifiesWarmupAndEveryReply(t *testing.T) {
	var sent []byte
	deadlines := 0
	l := link{
		send:     func(data []byte) error { sent = append(sent[:0], data...); return nil },
		receive:  func() ([]byte, error) { return append([]byte(nil), sent...), nil },
		deadline: func(time.Time) error { deadlines++; return nil },
	}
	out, err := runSmoke(l, 3, 2, 64, time.Second)
	if err != nil || out.Status != "complete" || out.Offered != 3 || out.Completed != 3 || deadlines != 5 {
		t.Fatalf("unexpected smoke result: %+v, deadlines=%d, error=%v", out, deadlines, err)
	}
}

func TestSmokeRejectsCorruptedReply(t *testing.T) {
	var sent []byte
	l := link{
		send:     func(data []byte) error { sent = append(sent[:0], data...); return nil },
		receive:  func() ([]byte, error) { sent[0] ^= 1; return sent, nil },
		deadline: func(time.Time) error { return nil },
	}
	out, err := runSmoke(l, 1, 0, 64, time.Second)
	if err == nil || out.Status == "complete" || out.Offered != 1 || out.Completed != 0 {
		t.Fatalf("corruption accepted: %+v, error=%v", out, err)
	}
}

func TestAssociationRespectsInflightAndChecksResponses(t *testing.T) {
	packets := make(chan []byte, 32)
	var closeOnce sync.Once
	l := link{
		send: func(data []byte) error { packets <- append([]byte(nil), data...); return nil },
		receive: func() ([]byte, error) {
			data, ok := <-packets
			if !ok {
				return nil, io.EOF
			}
			return data, nil
		},
		close: func() error { closeOnce.Do(func() { close(packets) }); return nil },
	}
	hz := clockFrequency()
	now := clockNow()
	w := window{WarmupQpc: now, T0: now + hz/20, T1: now + hz/4, Frequency: hz}
	out := runAssociation(1, l, options{inFlight: 8, size: 64}, w)
	if out.Accepted == 0 || out.Verified == 0 || out.MaxInFlight > 8 || out.Invalid != 0 || out.SendErrors != 0 || out.ReadErrors != 0 {
		t.Fatalf("unexpected association result: %+v", out)
	}
	if out.Lost != out.Accepted-out.Verified {
		t.Fatalf("bad loss accounting: %+v", out)
	}
	if len(out.RttQpc) != int(out.Verified) {
		t.Fatalf("RTT samples do not match verified replies: %+v", out)
	}
	for _, rtt := range out.RttQpc {
		if rtt < 0 {
			t.Fatalf("negative RTT: %d", rtt)
		}
	}
}

func TestNeverSentResponseIsRejected(t *testing.T) {
	packets := make(chan []byte, 2)
	var closeOnce sync.Once
	l := link{
		send: func([]byte) error { packets <- payload(0, 999999, 64); return nil },
		receive: func() ([]byte, error) {
			data, ok := <-packets
			if !ok {
				return nil, io.EOF
			}
			return data, nil
		},
		close: func() error { closeOnce.Do(func() { close(packets) }); return nil },
	}
	hz := clockFrequency()
	now := clockNow()
	w := window{WarmupQpc: now, T0: now, T1: now + hz, Frequency: hz}
	out := runAssociation(0, l, options{inFlight: 1, size: 64}, w)
	if out.Invalid == 0 || !bytes.Contains([]byte(out.Error), []byte("never sent")) {
		t.Fatalf("unexpected result: %+v", out)
	}
}
