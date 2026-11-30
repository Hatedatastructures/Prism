package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"time"
)

const StreamCount = 4
const PayloadSize = 64 * 1024
const MinimumPerStream = uint64(1 << 30)

type Options struct {
	Role, Protocol, ServerName, CA, ALPN    string
	Observer                                string
	Traffic, Workload                       string
	Proxy, Target                           netip.AddrPort
	IOTimeout, MaxDuration, MeasureDuration time.Duration
}

func ParseOptions() (Options, error) {
	var Value Options
	var Proxy, Target string
	flag.StringVar(&Value.Role, "role", "", "client or target")
	flag.StringVar(&Value.Protocol, "protocol", "", "hysteria2 or tuic")
	flag.StringVar(&Value.Traffic, "traffic", "stream", "stream or datagram")
	flag.StringVar(&Value.Workload, "workload", "performance", "performance or soak")
	flag.StringVar(&Proxy, "proxy", "", "proxy IP:UDP-port")
	flag.StringVar(&Target, "target", "", "echo target IP:port")
	flag.StringVar(&Value.ServerName, "server-name", "", "certificate DNS name / SNI")
	flag.StringVar(&Value.CA, "ca", "", "PEM CA file; empty uses system trust")
	flag.StringVar(&Value.ALPN, "alpn", "h3", "TLS ALPN")
	flag.StringVar(&Value.Observer, "observer", "on", "per-datagram timing: on or off")
	flag.DurationVar(&Value.IOTimeout, "io-timeout", 30*time.Second, "per-operation deadline")
	flag.DurationVar(&Value.MaxDuration, "max-duration", 20*time.Minute, "whole run deadline")
	flag.DurationVar(&Value.MeasureDuration, "measure-duration", DatagramMeasureDuration,
		"diagnostic duration for the measured common interval")
	flag.Parse()
	if flag.NArg() != 0 || (Value.Role != "client" && Value.Role != "target") ||
		(Value.Traffic != "stream" && Value.Traffic != "datagram") ||
		(Value.Workload != "performance" && Value.Workload != "soak") ||
		(Value.Observer != "on" && Value.Observer != "off") {
		return Value, errors.New("invalid_arguments")
	}
	var Err error
	Value.Target, Err = netip.ParseAddrPort(Target)
	if Err != nil || !Value.Target.IsValid() || Value.Target.Port() == 0 {
		return Value, errors.New("invalid_target")
	}
	if Value.IOTimeout <= 0 || Value.MaxDuration < Value.MeasureDuration ||
		Value.MeasureDuration < time.Minute {
		return Value, errors.New("invalid_timeouts")
	}
	if Value.Role == "target" {
		return Value, nil
	}
	Value.Proxy, Err = netip.ParseAddrPort(Proxy)
	if Err != nil || !Value.Proxy.IsValid() || Value.Proxy.Port() == 0 {
		return Value, errors.New("invalid_proxy")
	}
	if Value.ServerName == "" || Value.ALPN == "" {
		return Value, errors.New("missing_tls_name_or_alpn")
	}
	if Value.Protocol != "hysteria2" && Value.Protocol != "tuic" {
		return Value, errors.New("invalid_protocol")
	}
	if Value.Protocol == "hysteria2" && Value.ALPN != "h3" {
		return Value, errors.New("hysteria2_requires_h3")
	}
	return Value, nil
}

func PrintJSON(Value any) { _ = json.NewEncoder(os.Stdout).Encode(Value) }

func ExecutableHash() (string, error) {
	Path, Err := os.Executable()
	if Err != nil {
		return "", Err
	}
	File, Err := os.Open(Path)
	if Err != nil {
		return "", Err
	}
	defer File.Close()
	Hash := sha256.New()
	if _, Err := io.Copy(Hash, File); Err != nil {
		return "", Err
	}
	return hex.EncodeToString(Hash.Sum(nil)), nil
}

func main() {
	Value, Err := ParseOptions()
	if Err != nil {
		PrintJSON(map[string]string{"status": "failed", "error": Err.Error()})
		os.Exit(2)
	}
	if Value.Role == "target" {
		if Value.Traffic == "datagram" {
			Result := RunDatagramTarget(Value)
			PrintJSON(Result)
			if Result.Status != "completed" {
				os.Exit(1)
			}
			return
		}
		Result := RunTarget(Value)
		PrintJSON(Result)
		if Result.Status != "completed" {
			os.Exit(1)
		}
		return
	}
	if Value.Traffic == "datagram" {
		Result := RunDatagramClient(Value)
		PrintJSON(Result)
		if Result.Status != "completed" {
			os.Exit(1)
		}
		return
	}
	Result := RunClient(Value)
	PrintJSON(Result)
	if Result.Status != "completed" {
		os.Exit(1)
	}
}
