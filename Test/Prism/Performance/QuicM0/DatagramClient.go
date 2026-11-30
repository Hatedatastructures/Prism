package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic/types"
	tuic "github.com/metacubex/mihomo/transport/tuic/v5"
	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	tls "github.com/metacubex/tls"
)

// DatagramDial 只允许一次拨号，并将原生 UDPConn 直接交给 quic.Transport。
type DatagramDial struct {
	Proxy     netip.AddrPort
	TLS       *tls.Config
	Config    *quic.Config
	Calls     atomic.Uint32
	CloseOnce sync.Once
	Mutex     sync.Mutex
	Closed    bool
	DialStart time.Time
	DialReady time.Time
	DialError string
	Socket    *net.UDPConn
	Transport *quic.Transport
	Conn      *quic.Conn
}

func (Dial *DatagramDial) Dial(Ctx context.Context) (*quic.Conn, error) {
	if Dial.Calls.Add(1) != 1 {
		return nil, errors.New("multiple_quic_connections")
	}
	Dial.Mutex.Lock()
	Dial.DialStart = time.Now()
	Dial.Mutex.Unlock()
	Network, Local := "udp4", &net.UDPAddr{IP: net.IPv4zero}
	if Dial.Proxy.Addr().Is6() {
		Network, Local = "udp6", &net.UDPAddr{IP: net.IPv6unspecified}
	}
	Socket, Err := net.ListenUDP(Network, Local)
	if Err != nil {
		Dial.recordDialError(Err)
		return nil, Err
	}
	Transport := &quic.Transport{Conn: Socket}
	Dial.Mutex.Lock()
	if Dial.Closed {
		Dial.Mutex.Unlock()
		_ = Transport.Close()
		_ = Socket.Close()
		return nil, context.Canceled
	}
	Dial.Socket, Dial.Transport = Socket, Transport
	Dial.Mutex.Unlock()
	Conn, Err := Transport.Dial(Ctx, net.UDPAddrFromAddrPort(Dial.Proxy), Dial.TLS, Dial.Config)
	if Err != nil {
		Dial.recordDialError(Err)
		Dial.Close()
		return nil, Err
	}
	Dial.Mutex.Lock()
	if Dial.Closed {
		Dial.Mutex.Unlock()
		_ = Conn.CloseWithError(0, "client_cancelled")
		return nil, context.Canceled
	}
	Dial.Conn = Conn
	Dial.DialReady = time.Now()
	Dial.Mutex.Unlock()
	return Conn, nil
}

func (Dial *DatagramDial) recordDialError(Err error) {
	Dial.Mutex.Lock()
	Dial.DialError = DatagramError(Err)
	Dial.Mutex.Unlock()
}

func (Dial *DatagramDial) Current() (*quic.Conn, *net.UDPConn) {
	Dial.Mutex.Lock()
	defer Dial.Mutex.Unlock()
	return Dial.Conn, Dial.Socket
}

func (Dial *DatagramDial) SetupSnapshot() (time.Time, time.Time, string) {
	Dial.Mutex.Lock()
	defer Dial.Mutex.Unlock()
	return Dial.DialStart, Dial.DialReady, Dial.DialError
}

func (Dial *DatagramDial) Close() {
	Dial.CloseOnce.Do(func() {
		Dial.Mutex.Lock()
		Dial.Closed = true
		Conn, Transport, Socket := Dial.Conn, Dial.Transport, Dial.Socket
		Dial.Mutex.Unlock()
		if Conn != nil {
			_ = Conn.CloseWithError(0, "client_finished")
		}
		if Transport != nil {
			_ = Transport.Close()
		}
		if Socket != nil {
			_ = Socket.Close()
		}
	})
}

type DatagramOpener interface {
	Listen(context.Context) (net.PacketConn, error)
	Close()
}

type HyDatagramOpener struct{ Client *hysteria2.Client }

func (Opener *HyDatagramOpener) Listen(Ctx context.Context) (net.PacketConn, error) {
	return Opener.Client.ListenPacket(Ctx)
}

func (Opener *HyDatagramOpener) Close() { _ = Opener.Client.CloseWithError(nil) }

type TuicDatagramOpener struct {
	Client *tuic.Client
	Target *C.Metadata
}

func (Opener *TuicDatagramOpener) Listen(Ctx context.Context) (net.PacketConn, error) {
	return Opener.Client.ListenPacket(Ctx, Opener.Target)
}

func (Opener *TuicDatagramOpener) Close() { Opener.Client.Close() }

func NewDatagramOpener(Ctx context.Context, Value Options, Dial *DatagramDial) (DatagramOpener, error) {
	Password := os.Getenv("PRISM_QUIC_M0_PASSWORD")
	if Password == "" {
		return nil, errors.New("password_environment_missing")
	}
	if Value.Protocol == "hysteria2" {
		Client, Err := hysteria2.NewClient(hysteria2.ClientOptions{
			Context: Ctx, Logger: logger.NOP(), ServerAddress: M.SocksaddrFromNetIP(Value.Proxy),
			Password: Password, TLSConfig: Dial.TLS, QUICConfig: Dial.Config, UdpMTU: 1197,
			PacketListener: qtls.PacketDialerFunc(func(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
				return nil, errors.New("unexpected_packet_listener")
			}),
			QuicDialer: qtls.QuicDialerFunc(func(Ctx context.Context, _ string, _ qtls.PacketDialer, _ *tls.Config, _ *quic.Config, _ bool) (net.PacketConn, *quic.Conn, error) {
				Conn, Err := Dial.Dial(Ctx)
				if Err != nil {
					return nil, nil, Err
				}
				_, Socket := Dial.Current()
				return Socket, Conn, nil
			}),
		})
		if Err != nil {
			return nil, Err
		}
		return &HyDatagramOpener{Client: Client}, nil
	}
	UUID, Err := ParseUUID(os.Getenv("PRISM_QUIC_M0_UUID"))
	if Err != nil {
		return nil, Err
	}
	Client := tuic.NewClient(&tuic.ClientOption{Uuid: UUID, Password: Password,
		UdpRelayMode: types.NATIVE, MaxUdpRelayPacketSize: tuic.MaxFragSize, MaxOpenStreams: 16}, true, Dial.Dial)
	return &TuicDatagramOpener{Client: Client, Target: &C.Metadata{DstIP: Value.Target.Addr(), DstPort: Value.Target.Port()}}, nil
}

func RunDatagramClient(Value Options) (Result DatagramClientResult) {
	Result = DatagramClientResult{Status: "failed", G7: "not_evaluated_requires_comparison",
		ResetEvidence: "not_proven_without_independent_observation", Protocol: Value.Protocol,
		Observer:        Value.Observer,
		Accounting:      "accepted_write_to_minus_unique_full_echoes_at_receive_end",
		Instrumentation: "application_counters_no_quic_tracer",
		Traffic:         "datagram", Workload: Value.Workload, PID: os.Getpid(), ALPN: Value.ALPN,
		RequestedAssociations: StreamCount,
		PayloadBytes:          DatagramPayloadBytes, GoalBytes: DatagramGoalBytes,
		WindowPerAssociation: DatagramWindow, DrainTimeoutSeconds: DatagramDrainTimeout.Seconds(),
		WindowExpirySeconds: DatagramWindowExpiry.Seconds(), WindowSweepSeconds: DatagramMonitorInterval.Seconds(),
		WindowTracking:           "monotonic_issue_before_write; late_at_locked_observation_after_full_validation; periodic_sweep",
		NoProgressTimeoutSeconds: Value.IOTimeout.Seconds(), MaxDurationSeconds: Value.MaxDuration.Seconds(),
		MeasureDurationSeconds: Value.MeasureDuration.Seconds(),
		GoVersion:              runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0), Associations: make([]DatagramAssociationResult, StreamCount),
		Measurement: NewDatagramMeasurementResult(), MinuteSamples: make([]DatagramMinuteSample, 0)}
	Hash, Err := ExecutableHash()
	if Err != nil {
		Result.Error = "binary_hash_failed"
		return Result
	}
	Result.ExecutableSHA256 = Hash
	var Random [8]byte
	if _, Err = rand.Read(Random[:]); Err != nil {
		Result.Error = "run_id_generation_failed"
		return Result
	}
	Result.RunID = binary.BigEndian.Uint64(Random[:])
	Limit, StopLimit := context.WithTimeout(context.Background(), Value.MaxDuration)
	defer StopLimit()
	Ctx, Cancel := context.WithCancelCause(Limit)
	defer Cancel(nil)
	var Verified atomic.Bool
	TLS, Err := TLSConfig(Value, &Verified)
	if Err != nil {
		Result.Error = "tls_configuration_failure"
		return Result
	}
	Dial := &DatagramDial{Proxy: Value.Proxy, TLS: TLS, Config: &quic.Config{EnableDatagrams: true,
		HandshakeIdleTimeout: 15 * time.Second, MaxIdleTimeout: Value.IOTimeout * 2}}
	defer Dial.Close()
	defer func() {
		DialStart, DialReady, DialError := Dial.SetupSnapshot()
		Result.DialStartedUTC = UTCTimestampPointer(DialStart)
		Result.DialReadyUTC = UTCTimestampPointer(DialReady)
		Result.DialDurationMS = DurationBetweenMillisecondsPointer(DialStart, DialReady)
		Result.DialError = StringPointer(DialError)
	}()
	Opener, Err := NewDatagramOpener(Ctx, Value, Dial)
	if Err != nil {
		Result.Error = DatagramError(Err)
		return Result
	}
	defer Opener.Close()
	Setup, StopSetup := context.WithTimeout(Ctx, Value.IOTimeout)
	defer StopSetup()
	StopSetupClose := context.AfterFunc(Setup, Dial.Close)
	defer StopSetupClose()
	Transfer := &DatagramTransfer{Context: Ctx, Cancel: Cancel, Dial: Dial, Options: Value,
		RunID: Result.RunID, Result: &Result, Observer: Value.Observer == "on"}
	defer func() { Transfer.PopulateMeasurements(); Dial.Close(); Transfer.CloseAssociations() }()
	if Err = Transfer.Prepare(Setup, Opener); Err != nil {
		Transfer.PopulateMeasurements()
		Result.Error = DatagramError(Err)
		return Result
	}
	if !StopSetupClose() || Setup.Err() != nil {
		Result.Error = "setup_timeout"
		return Result
	}
	StopSetup()
	Conn, Socket := Dial.Current()
	Result.TLSVerified = Verified.Load()
	Result.QUICDialCalls = Dial.Calls.Load()
	Result.NativeUDPSocket = Socket != nil
	if Conn == nil || Socket == nil || !Result.TLSVerified || Result.QUICDialCalls != 1 {
		Result.Error = "connection_or_tls_unverified"
		return Result
	}
	State := Conn.ConnectionState()
	if !State.SupportsDatagrams.Local || !State.SupportsDatagrams.Remote {
		Result.Error = "quic_datagrams_not_negotiated"
		return Result
	}
	Result.UDPLocalSocket, Result.UDPRemoteSocket = Conn.LocalAddr().String(), Conn.RemoteAddr().String()
	Transfer.Measure()
	Transfer.Finalize()
	return Result
}
