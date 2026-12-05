package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// shortWriter 每次最多接受三个字节，用于测试写入循环。
type shortWriter struct{ bytes.Buffer }

// Write 将输入截断到最多三个字节后交给缓冲区。
func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 3 {
		b = b[:3]
	}
	return w.Buffer.Write(b)
}

// TestFramesAndShortWrites 核对首帧、后续帧和短写处理。
func TestFramesAndShortWrites(t *testing.T) {
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	var w shortWriter
	if err := writePacket(&w, target, []byte{4, 5, 6}, true); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 12, 0, 1, 1, 1, 2, 4, 210, 1, 127, 0, 0, 1, 0, 3, 4, 5, 6}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("new frame: %x", w.Bytes())
	}
	w.Reset()
	if err := writePacket(&w, target, []byte{4, 5, 6}, false); err != nil {
		t.Fatal(err)
	}
	want = []byte{0, 4, 0, 1, 2, 1, 0, 3, 4, 5, 6}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("keep frame: %x", w.Bytes())
	}
}

// TestReplyValidatesPayloadAndSource 核对响应来源、载荷和截断错误。
func TestReplyValidatesPayloadAndSource(t *testing.T) {
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	frame := []byte{0, 12, 0, 1, 2, 1, 2, 4, 210, 1, 127, 0, 0, 1, 0, 3, 4, 5, 6}
	if err := readResponse(bytes.NewReader(frame), target, []byte{4, 5, 6}); err != nil {
		t.Fatal(err)
	}
	frame[13] = 2
	if err := readResponse(bytes.NewReader(frame), target, []byte{4, 5, 6}); err == nil {
		t.Fatal("accepted wrong source")
	}
	frame[13] = 1
	frame[len(frame)-1] = 7
	if err := readResponse(bytes.NewReader(frame), target, []byte{4, 5, 6}); err == nil {
		t.Fatal("accepted corrupt payload")
	}
	if err := readResponse(bytes.NewReader(frame[:8]), target, []byte{4, 5, 6}); err == nil {
		t.Fatal("accepted truncated frame")
	}
}

// TestClientConsumesDelayedVlessResponse 核对延后响应、预热屏障和测量结果。
func TestClientConsumesDelayedVlessResponse(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	done := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		request := make([]byte, 19)
		if _, err = io.ReadFull(c, request); err != nil {
			done <- err
			return
		}
		for i := 0; i < 4; i++ {
			header := make([]byte, 6)
			if _, err = io.ReadFull(c, header); err != nil {
				done <- err
				return
			}
			body := make([]byte, int(binary.BigEndian.Uint16(header[:2]))-4+2)
			if _, err = io.ReadFull(c, body); err != nil {
				done <- err
				return
			}
			payload := make([]byte, int(binary.BigEndian.Uint16(body[len(body)-2:])))
			if _, err = io.ReadFull(c, payload); err != nil {
				done <- err
				return
			}
			if i == 0 {
				if err = writeAll(c, []byte{0, 0}); err != nil {
					done <- err
					return
				}
			}
			response := append([]byte{0, 4, 0, 1, 2, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
			if err = writeAll(c, response); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	barriers := 0
	got, err := runClient(listener.Addr().String(), target, make([]byte, 16), 1, 3, 32, func() error {
		barriers++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Packets != 3 || got.PayloadBytes != 192 || got.P50NS <= 0 || barriers != 1 {
		t.Fatalf("bad result: %+v", got)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
