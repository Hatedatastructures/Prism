package main

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// frame 按 HTTP/2 帧头格式编码给定类型、标志、流号和载荷。
func frame(kind byte, flags byte, stream uint32, payload []byte) []byte {
	wire := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), kind, flags,
		byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream)}
	return append(wire, payload...)
}

// checkVector 用独立的 HTTP/2 帧读取器核对手工编码的帧和 HPACK 字段。
func checkVector(stream uint32, path string) error {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: path},
		{Name: "content-type", Value: "text/event-stream"},
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range fields {
		if err := encoder.WriteField(field); err != nil {
			return err
		}
	}
	wire := append([]byte(preface), frame(0x04, 0x00, 0, nil)...)
	wire = append(wire, frame(0x01, 0x04, stream, block.Bytes())...)
	body, ok := bytes.CutPrefix(wire, []byte(http2.ClientPreface))
	if !ok {
		return fmt.Errorf("connection preface")
	}
	reader := bytes.NewReader(body)
	framer := http2.NewFramer(nil, reader)
	first, err := framer.ReadFrame()
	if err != nil {
		return err
	}
	settings, ok := first.(*http2.SettingsFrame)
	if !ok || settings.Flags != 0 || settings.StreamID != 0 || settings.NumSettings() != 0 {
		return fmt.Errorf("expected initial empty SETTINGS")
	}
	second, err := framer.ReadFrame()
	if err != nil {
		return err
	}
	headers, ok := second.(*http2.HeadersFrame)
	if !ok || headers.Flags != http2.FlagHeadersEndHeaders || headers.StreamID != stream ||
		int(headers.Length) != block.Len() || reader.Len() != 0 {
		return fmt.Errorf("unexpected HEADERS frame or trailing bytes")
	}
	decoded, err := hpack.NewDecoder(4096, nil).DecodeFull(headers.HeaderBlockFragment())
	if err != nil {
		return err
	}
	if !slices.Equal(decoded, fields) {
		return fmt.Errorf("HPACK fields did not round-trip")
	}
	return nil
}

func main() {
	for _, stream := range []uint32{1, 255, 257, 65537, 0x01020305, 0x7fffffff} {
		for _, size := range []int{0, 1, 127, 255, 512, 4096} {
			if err := checkVector(stream, "/"+strings.Repeat("p", size)); err != nil {
				fmt.Fprintf(os.Stderr, "FAIL: XHTTP stream %d path length %d: %v\n", stream, size+1, err)
				os.Exit(1)
			}
		}
	}
	fmt.Println("PASS: XHTTP HTTP/2 reference vectors ok")
}
