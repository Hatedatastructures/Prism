package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type HttpConnectCase struct {
	Name      string
	Response  string
	Payload   string
	WantError bool
}

func ServeHttpConnectProbe(Listener net.Listener, Response string, Done chan<- error) {
	Conn, Error := Listener.Accept()
	if Error != nil {
		Done <- Error
		return
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		Done <- Error
		return
	}
	Request, Error := http.ReadRequest(bufio.NewReader(Conn))
	if Error != nil {
		Done <- Error
		return
	}
	ExpectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("native-user:native-password"))
	if Request.Method != http.MethodConnect || Request.Host != "127.0.0.1:24680" ||
		Request.Header.Get("Proxy-Authorization") != ExpectedAuth {
		Done <- errors.New("CONNECT request or authorization mismatch")
		return
	}
	Done <- WriteFull(Conn, []byte(Response))
}

func RunHttpConnectCase(t *testing.T, Case HttpConnectCase) {
	Listener, Error := net.Listen("tcp4", "127.0.0.1:0")
	if Error != nil {
		t.Fatal(Error)
	}
	defer Listener.Close()
	Done := make(chan error, 1)
	go ServeHttpConnectProbe(Listener, Case.Response+Case.Payload, Done)
	Conn, Error := net.DialTimeout("tcp4", Listener.Addr().String(), 5*time.Second)
	if Error != nil {
		t.Fatal(Error)
	}
	defer Conn.Close()
	if Error = Conn.SetDeadline(time.Now().Add(5 * time.Second)); Error != nil {
		t.Fatal(Error)
	}
	Error = HttpConnectHandshake(Conn, 24680)
	if (Error != nil) != Case.WantError {
		t.Fatalf("unexpected CONNECT result: %v", Error)
	}
	if !Case.WantError {
		Payload := make([]byte, len(Case.Payload))
		if _, Error = io.ReadFull(Conn, Payload); Error != nil {
			t.Fatal(Error)
		}
		if string(Payload) != Case.Payload {
			t.Fatal("tunnel payload changed or consumed during handshake")
		}
	}
	if Error = <-Done; Error != nil {
		t.Fatal(fmt.Errorf("probe server: %w", Error))
	}
}

func TestHttpConnectHandshake(t *testing.T) {
	t.Setenv("PRISM_M0_USER", "native-user")
	t.Setenv("PRISM_M0_PASSWORD", "native-password")
	Cases := []HttpConnectCase{
		{Name: "success-preserves-tunnel-bytes", Response: "HTTP/1.1 200 Connection Established\r\nX-Test: 1\r\n\r\n", Payload: "first-tunnel-bytes"},
		{Name: "rejects-authentication-failure", Response: "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", WantError: true},
		{Name: "rejects-oversized-header", Response: "HTTP/1.1 200 OK\r\nX-Test: " + strings.Repeat("a", MaxConnectHeaderBytes), WantError: true},
	}
	for _, Case := range Cases {
		t.Run(Case.Name, func(t *testing.T) { RunHttpConnectCase(t, Case) })
	}
}
