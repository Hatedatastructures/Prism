// XudpProbe measures authenticated VLESS XUDP round trips to a real UDP echo target.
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
	"sort"
	"strings"
	"time"
)

type result struct {
	Packets      int   `json:"packets"`
	PayloadBytes int64 `json:"payloadBytes"`
	ElapsedNS    int64 `json:"elapsedNs"`
	P50NS        int64 `json:"p50Ns"`
	P95NS        int64 `json:"p95Ns"`
	P99NS        int64 `json:"p99Ns"`
	StartTick    int64 `json:"startTick"`
	EndTick      int64 `json:"endTick"`
	Frequency    int64 `json:"frequency"`
}

func uuidBytes(value string) ([]byte, error) {
	compact := strings.ReplaceAll(value, "-", "")
	b, err := hex.DecodeString(compact)
	if err != nil || len(b) != 16 {
		return nil, errors.New("invalid VLESS UUID")
	}
	return b, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func writeRequest(w io.Writer, uuid []byte) error {
	request := make([]byte, 19)
	copy(request[1:17], uuid)
	request[18] = 3 // CommandMux, no destination in VLESS header.
	return writeAll(w, request)
}

func writePacket(w io.Writer, target *net.UDPAddr, payload []byte, first bool) error {
	ip := target.IP.To4()
	if ip == nil || target.Port <= 0 || target.Port > 65535 || len(payload) > 65507 {
		return errors.New("target must be IPv4 with a valid port; payload must fit UDP")
	}
	body := 0
	if first {
		body = 8
	}
	frame := make([]byte, 8+body+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(4+body))
	binary.BigEndian.PutUint16(frame[2:4], 1)
	frame[4], frame[5] = 2, 1
	if first {
		frame[4], frame[6] = 1, 2
		binary.BigEndian.PutUint16(frame[7:9], uint16(target.Port))
		frame[9] = 1
		copy(frame[10:14], ip)
	}
	binary.BigEndian.PutUint16(frame[6+body:8+body], uint16(len(payload)))
	copy(frame[8+body:], payload)
	return writeAll(w, frame)
}

func readResponse(r io.Reader, target *net.UDPAddr, payload []byte) error {
	var header [6]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	length := int(binary.BigEndian.Uint16(header[:2]))
	if length < 4 || header[2] != 0 || header[3] != 1 || header[4] != 2 || header[5] != 1 {
		return fmt.Errorf("unexpected XUDP response header %x", header)
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	if len(body) != 0 {
		if len(body) != 8 || body[0] != 2 || body[3] != 1 ||
			int(binary.BigEndian.Uint16(body[1:3])) != target.Port || !bytes.Equal(body[4:8], target.IP.To4()) {
			return errors.New("incorrect reply source")
		}
	}
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	if int(binary.BigEndian.Uint16(size[:])) != len(payload) {
		return errors.New("incorrect payload length")
	}
	received := make([]byte, len(payload))
	if _, err := io.ReadFull(r, received); err != nil {
		return err
	}
	if !bytes.Equal(received, payload) {
		return errors.New("incorrect payload")
	}
	return nil
}

func runClient(address string, target *net.UDPAddr, uuid []byte, warmup, count, size int, barrier func() error) (result, error) {
	var output result
	if count <= 0 || warmup < 0 || size < 8 || size > 65507 {
		return output, errors.New("invalid workload")
	}
	conn, err := net.DialTimeout("tcp4", address, 10*time.Second)
	if err != nil {
		return output, err
	}
	defer conn.Close()
	if err = conn.(*net.TCPConn).SetNoDelay(true); err != nil {
		return output, err
	}
	if err = writeRequest(conn, uuid); err != nil {
		return output, err
	}
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	latencies := make([]int64, 0, count)
	var start int64
	for i := 0; i < warmup+count; i++ {
		if i == warmup {
			if barrier != nil {
				if err = barrier(); err != nil {
					return output, err
				}
			}
			start = benchmarkClockNow()
		}
		binary.BigEndian.PutUint64(payload[:8], uint64(i))
		if err = conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return output, err
		}
		begin := benchmarkClockNow()
		if err = writePacket(conn, target, payload, i == 0); err != nil {
			return output, err
		}
		if i == 0 {
			var handshake [2]byte
			if _, err = io.ReadFull(conn, handshake[:]); err != nil {
				return output, err
			}
			if handshake != [2]byte{0, 0} {
				return output, errors.New("unexpected VLESS response")
			}
		}
		if err = readResponse(conn, target, payload); err != nil {
			return output, err
		}
		if i >= warmup {
			latencies = append(latencies, ticksToNanoseconds(benchmarkClockNow()-begin, benchmarkClockFrequency()))
		}
	}
	end := benchmarkClockNow()
	output = result{Packets: count, PayloadBytes: int64(count) * int64(size) * 2,
		ElapsedNS: ticksToNanoseconds(end-start, benchmarkClockFrequency()),
		StartTick: start, EndTick: end, Frequency: benchmarkClockFrequency()}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	percentile := func(p int) int64 { return latencies[(len(latencies)*p+99)/100-1] }
	output.P50NS, output.P95NS, output.P99NS = percentile(50), percentile(95), percentile(99)
	return output, nil
}

func runEcho(address string) error {
	socket, err := net.ListenPacket("udp4", address)
	if err != nil {
		return err
	}
	defer socket.Close()
	fmt.Printf("READY %s\n", socket.LocalAddr())
	buffer := make([]byte, 65535)
	for {
		n, peer, err := socket.ReadFrom(buffer)
		if err != nil {
			return err
		}
		written, err := socket.WriteTo(buffer[:n], peer)
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
	}
}

func main() {
	mode := flag.String("mode", "client", "client or echo")
	address := flag.String("address", "127.0.0.1:0", "server or echo listen address")
	target := flag.String("target", "", "UDP echo target")
	warmup := flag.Int("warmup", 256, "unmeasured exchanges")
	count := flag.Int("count", 1024, "measured exchanges")
	size := flag.Int("size", 512, "payload bytes")
	synchronize := flag.Bool("barrier", false, "wait for GO after warmup")
	flag.Parse()
	var err error
	if *mode == "echo" {
		err = runEcho(*address)
	} else if *mode == "client" {
		var id []byte
		var destination *net.UDPAddr
		id, err = uuidBytes(os.Getenv("PRISM_XUDP_PROBE_UUID"))
		if err == nil {
			destination, err = net.ResolveUDPAddr("udp4", *target)
		}
		if err == nil {
			var output result
			var barrier func() error
			if *synchronize {
				barrier = func() error {
					fmt.Println("READY")
					line, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
					if readErr != nil {
						return readErr
					}
					if strings.TrimSpace(line) != "GO" {
						return errors.New("invalid barrier release")
					}
					return nil
				}
			}
			output, err = runClient(*address, destination, id, *warmup, *count, *size, barrier)
			if err == nil {
				err = json.NewEncoder(os.Stdout).Encode(output)
			}
		}
	} else {
		err = errors.New("unknown mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
