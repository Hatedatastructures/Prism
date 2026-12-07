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
	// @brief 结果记录的格式标识。
	Schema            string  `json:"schema"`
	// @brief 运行客户端的进程标识。
	Pid               int     `json:"pid"`
	// @brief 配置的本机目标端口。
	TargetPort        int     `json:"targetPort"`
	// @brief 计划上传的字节数。
	ExpectedBytes     int64   `json:"expectedBytes"`
	// @brief 操作截止时间的秒数。
	TimeoutSeconds    int     `json:"timeoutSeconds"`
	// @brief 最后记录的执行阶段。
	Stage             string  `json:"stage"`
	// @brief 是否已建立目标连接。
	Connected         bool    `json:"connected"`
	// @brief 是否已进入上传操作。
	OperationStarted  bool    `json:"operationStarted"`
	// @brief 上传操作是否已返回。
	OperationReturned bool    `json:"operationReturned"`
	// @brief 上传和结果检查是否完成；关闭失败时会清除。
	Completed         bool    `json:"completed"`
	// @brief 配置、连接或上传失败信息。
	Error             string  `json:"error"`
	// @brief 连接关闭失败信息。
	CloseError        string  `json:"closeError"`
	// @brief 上传操作写入的结果；未开始时可为空。
	UploadResult      *Result `json:"uploadResult,omitempty"`
}

// TestT87DirectUploadBaseline @brief 按显式端口测量本机目标的直接上传并记录结果。
// @param t 控制跳过、失败和输出结果的测试控制器。
// @note 未设置端口时跳过；测试结束时记录 JSON，连接关闭失败会使结果无效。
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
