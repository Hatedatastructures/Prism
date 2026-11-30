//go:build ignore

package main

import (
	"encoding/json"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// T87DirectUploadRecord 记录客户端观察；目标身份和结果由外层独立核对。
type T87DirectUploadRecord struct {
	Schema            string  `json:"schema"`
	Pid               int     `json:"pid"`
	TargetPort        int     `json:"targetPort"`
	ExpectedBytes     int64   `json:"expectedBytes"`
	TimeoutSeconds    int     `json:"timeoutSeconds"`
	Stage             string  `json:"stage"`
	Connected         bool    `json:"connected"`
	OperationStarted  bool    `json:"operationStarted"`
	OperationReturned bool    `json:"operationReturned"`
	Completed         bool    `json:"completed"`
	Error             string  `json:"error"`
	CloseError        string  `json:"closeError"`
	UploadResult      *Result `json:"uploadResult,omitempty"`
}

// TestT87DirectUploadBaseline 仅在显式指定端口时连接已启动的本机 upload 目标。
func TestT87DirectUploadBaseline(t *testing.T) {
	const DefaultBytes int64 = 16 << 20
	const DefaultTimeoutSeconds = 120

	Record := T87DirectUploadRecord{
		Schema:         "prism-t87-direct-upload/1",
		Pid:            os.Getpid(),
		ExpectedBytes:  DefaultBytes,
		TimeoutSeconds: DefaultTimeoutSeconds,
		Stage:          "configuration",
	}
	defer func() {
		Encoded, Error := json.Marshal(Record)
		if Error != nil {
			t.Errorf("encode T87 result: %v", Error)
			return
		}
		t.Logf("T87_DIRECT_UPLOAD_RESULT %s", Encoded)
	}()

	PortText, Enabled := os.LookupEnv("PRISM_T87_DIRECT_TARGET_PORT")
	if !Enabled {
		Record.Stage = "disabled"
		t.Skip("set PRISM_T87_DIRECT_TARGET_PORT to enable the localhost diagnostic")
	}
	Port, Error := strconv.ParseUint(PortText, 10, 16)
	if Error != nil || Port == 0 {
		Record.Error = "target port must be an integer from 1 through 65535"
		t.Fatal(Record.Error)
	}
	Record.TargetPort = int(Port)

	if BytesText, Present := os.LookupEnv("PRISM_T87_DIRECT_BYTES"); Present {
		Bytes, ParseError := strconv.ParseInt(BytesText, 10, 64)
		if ParseError != nil || Bytes < BufferBytes || Bytes > MaxSingleBytes || Bytes%BufferBytes != 0 {
			Record.Error = "payload size must be a 64 KiB multiple from 64 KiB through 64 GiB"
			t.Fatal(Record.Error)
		}
		Record.ExpectedBytes = Bytes
	}
	if TimeoutText, Present := os.LookupEnv("PRISM_T87_DIRECT_TIMEOUT_SECONDS"); Present {
		Seconds, ParseError := strconv.Atoi(TimeoutText)
		if ParseError != nil || Seconds < 1 || Seconds > DefaultTimeoutSeconds {
			Record.Error = "timeout must be an integer from 1 through 120 seconds"
			t.Fatal(Record.Error)
		}
		Record.TimeoutSeconds = Seconds
	}

	Deadline := time.Now().Add(time.Duration(Record.TimeoutSeconds) * time.Second)
	Address := net.JoinHostPort("127.0.0.1", strconv.Itoa(Record.TargetPort))
	Record.Stage = "dial"
	Dialer := net.Dialer{Deadline: Deadline}
	Connection, Error := Dialer.Dial("tcp4", Address)
	if Error != nil {
		Record.Error = Error.Error()
		t.Fatalf("direct target dial: %v", Error)
	}
	Record.Connected = true
	defer func() {
		if CloseError := Connection.Close(); CloseError != nil {
			Record.CloseError = CloseError.Error()
			Record.Completed = false
			t.Errorf("close direct target connection: %v", CloseError)
		}
	}()

	Record.Stage = "deadline"
	if Error = Connection.SetDeadline(Deadline); Error != nil {
		Record.Error = Error.Error()
		t.Fatalf("set direct target deadline: %v", Error)
	}

	Output := Result{}
	Record.UploadResult = &Output
	Record.Stage = "upload"
	Record.OperationStarted = true
	Error = (UploadOperation{Now: time.Now}).Run(Connection, Record.ExpectedBytes, &Output)
	Record.OperationReturned = true
	if Error != nil {
		Record.Error = Error.Error()
		t.Fatalf("direct upload: %v", Error)
	}
	if Output.Workload != "upload" || Output.BytesPerStream != Record.ExpectedBytes ||
		Output.UploadBytes != Record.ExpectedBytes || Output.ControlBytesSent != 1 ||
		Output.Upload == nil || Output.Upload.AckBytesReceived != 1 || !Output.Upload.AckVerified ||
		Output.Upload.TargetAcknowledgedBytes != Record.ExpectedBytes || !Output.RemoteEndObserved {
		Record.Error = "upload result did not satisfy the client-side completion contract"
		t.Fatal(Record.Error)
	}
	Record.Stage = "complete"
	Record.Completed = true
}
