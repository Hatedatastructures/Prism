//go:build ignore

// PlaintextPipelinedM1 exercises pipelined payload and TCP half-close through
// a running Prism listener. It is a wire regression, not a throughput client.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const Timeout = 10 * time.Second

var Payload = bytes.Repeat([]byte("Prism pipelined half-close\x00\xff"), 257)

func WriteAll(Conn *net.TCPConn, Buffer []byte) error {
	for len(Buffer) != 0 {
		Count, Error := Conn.Write(Buffer)
		if Error != nil {
			return Error
		}
		if Count == 0 {
			return io.ErrNoProgress
		}
		Buffer = Buffer[Count:]
	}
	return nil
}

func Target(Listener *net.TCPListener, Done chan<- error) {
	Conn, Error := Listener.AcceptTCP()
	if Error != nil {
		Done <- Error
		return
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(Timeout)); Error != nil {
		Done <- Error
		return
	}
	Data, Error := io.ReadAll(io.LimitReader(Conn, int64(len(Payload)+1)))
	if Error == nil && !bytes.Equal(Data, Payload) {
		Error = errors.New("target received different or extra payload")
	}
	if Error == nil {
		Error = WriteAll(Conn, Data)
	}
	if Error == nil {
		Error = Conn.CloseWrite()
	}
	Done <- Error
}

func SocksAuth(Conn *net.TCPConn) error {
	User, Password := os.Getenv("PRISM_M0_USER"), os.Getenv("PRISM_M0_PASSWORD")
	if len(User) == 0 || len(User) > 255 || len(Password) == 0 || len(Password) > 255 {
		return errors.New("SOCKS credentials unavailable or invalid")
	}
	if Error := WriteAll(Conn, []byte{5, 1, 2}); Error != nil {
		return Error
	}
	var Reply [2]byte
	if _, Error := io.ReadFull(Conn, Reply[:]); Error != nil {
		return Error
	}
	if Reply != [2]byte{5, 2} {
		return errors.New("SOCKS method rejected")
	}
	Auth := append([]byte{1, byte(len(User))}, []byte(User)...)
	Auth = append(Auth, byte(len(Password)))
	Auth = append(Auth, []byte(Password)...)
	if Error := WriteAll(Conn, Auth); Error != nil {
		return Error
	}
	if _, Error := io.ReadFull(Conn, Reply[:]); Error != nil {
		return Error
	}
	if Reply != [2]byte{1, 0} {
		return errors.New("SOCKS authentication rejected")
	}
	return nil
}

func Request(Protocol string, Port int) ([]byte, error) {
	switch Protocol {
	case "socks5":
		return []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(Port >> 8), byte(Port)}, nil
	case "vless":
		Uuid, Error := hex.DecodeString(strings.ReplaceAll(os.Getenv("PRISM_M0_UUID"), "-", ""))
		if Error != nil || len(Uuid) != 16 {
			return nil, errors.New("VLESS UUID unavailable or invalid")
		}
		Header := append([]byte{0}, Uuid...)
		return append(Header, 0, 1, byte(Port>>8), byte(Port), 1, 127, 0, 0, 1), nil
	case "http":
		User, Password := os.Getenv("PRISM_M0_USER"), os.Getenv("PRISM_M0_PASSWORD")
		if User == "" || Password == "" {
			return nil, errors.New("HTTP credentials unavailable")
		}
		Authority := fmt.Sprintf("127.0.0.1:%d", Port)
		Credential := base64.StdEncoding.EncodeToString([]byte(User + ":" + Password))
		Header := "CONNECT " + Authority + " HTTP/1.1\r\nHost: " + Authority +
			"\r\nProxy-Authorization: Basic " + Credential + "\r\n\r\n"
		return []byte(Header), nil
	default:
		return nil, errors.New("protocol must be socks5, http, or vless")
	}
}

func SocksReply(Reader *bufio.Reader) error {
	var Header [4]byte
	if _, Error := io.ReadFull(Reader, Header[:]); Error != nil {
		return Error
	}
	if Header[0] != 5 || Header[1] != 0 || Header[2] != 0 {
		return errors.New("SOCKS CONNECT rejected or malformed")
	}
	var AddressSize int
	switch Header[3] {
	case 1:
		AddressSize = 4
	case 3:
		Length, Error := Reader.ReadByte()
		if Error != nil {
			return Error
		}
		AddressSize = int(Length)
	case 4:
		AddressSize = 16
	default:
		return errors.New("SOCKS reply address type invalid")
	}
	_, Error := io.ReadFull(Reader, make([]byte, AddressSize+2))
	return Error
}

func HttpReply(Reader *bufio.Reader) error {
	Size := 0
	for Index := 0; ; Index++ {
		Line, Error := Reader.ReadString('\n')
		if Error != nil {
			return Error
		}
		Size += len(Line)
		if Size > 16384 {
			return errors.New("HTTP CONNECT response headers too large")
		}
		if Index == 0 && !strings.HasPrefix(Line, "HTTP/1.1 200 ") && Line != "HTTP/1.1 200\r\n" {
			return errors.New("HTTP CONNECT rejected or malformed")
		}
		if Line == "\r\n" {
			return nil
		}
	}
}

func ReadReply(Protocol string, Reader *bufio.Reader) error {
	switch Protocol {
	case "socks5":
		return SocksReply(Reader)
	case "http":
		return HttpReply(Reader)
	case "vless":
		var Header [2]byte
		if _, Error := io.ReadFull(Reader, Header[:]); Error != nil {
			return Error
		}
		if Header[0] != 0 {
			return errors.New("VLESS response version invalid")
		}
		_, Error := io.ReadFull(Reader, make([]byte, int(Header[1])))
		return Error
	default:
		return errors.New("protocol invalid")
	}
}

func Exchange(Proxy string, Protocol string, Port int) error {
	Address, Error := net.ResolveTCPAddr("tcp4", Proxy)
	if Error != nil {
		return Error
	}
	Conn, Error := net.DialTCP("tcp4", nil, Address)
	if Error != nil {
		return Error
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(Timeout)); Error != nil {
		return Error
	}
	if Protocol == "socks5" {
		if Error = SocksAuth(Conn); Error != nil {
			return Error
		}
	}
	Header, Error := Request(Protocol, Port)
	if Error != nil {
		return Error
	}
	Wire := append(Header, Payload...)
	if Error = WriteAll(Conn, Wire); Error != nil {
		return Error
	}
	if Error = Conn.CloseWrite(); Error != nil {
		return Error
	}
	Reader := bufio.NewReader(Conn)
	if Error = ReadReply(Protocol, Reader); Error != nil {
		return Error
	}
	Data, Error := io.ReadAll(io.LimitReader(Reader, int64(len(Payload)+1)))
	if Error != nil {
		return Error
	}
	if !bytes.Equal(Data, Payload) {
		return errors.New("client received different or extra payload")
	}
	return nil
}

func Run(Proxy string, Protocol string) error {
	Listener, Error := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if Error != nil {
		return Error
	}
	Done := make(chan error, 1)
	go Target(Listener, Done)
	Error = Exchange(Proxy, Protocol, Listener.Addr().(*net.TCPAddr).Port)
	_ = Listener.Close()
	TargetError := <-Done
	if Error != nil {
		return fmt.Errorf("client: %w; target: %v", Error, TargetError)
	}
	if TargetError != nil {
		return fmt.Errorf("target: %w", TargetError)
	}
	return nil
}

func main() {
	Proxy := flag.String("proxy", "", "running Prism TCP listener, host:port")
	Protocol := flag.String("protocol", "", "socks5, http, or vless")
	flag.Parse()
	if Error := Run(*Proxy, *Protocol); Error != nil {
		fmt.Fprintln(os.Stderr, Error)
		os.Exit(1)
	}
	fmt.Printf("PASS protocol=%s pipelined_bytes=%d half_close=true\n", *Protocol, len(Payload))
}
