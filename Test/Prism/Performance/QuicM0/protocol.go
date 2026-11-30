package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	tuic "github.com/metacubex/mihomo/transport/tuic/v5"
	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	tls "github.com/metacubex/tls"
)

type Opener interface {
	Open(context.Context) (net.Conn, error)
	Close()
}

type QuicDial struct {
	Proxy     netip.AddrPort
	Counters  *Counters
	TLS       *tls.Config
	Config    *quic.Config
	Calls     atomic.Uint32
	Conn      *quic.Conn
	Transport *quic.Transport
}

func (D *QuicDial) Dial(Ctx context.Context) (*quic.Conn, error) {
	if D.Calls.Add(1) != 1 {
		return nil, errors.New("multiple_quic_connections")
	}
	Network, Local := "udp4", &net.UDPAddr{IP: net.IPv4zero}
	if D.Proxy.Addr().Is6() {
		Network, Local = "udp6", &net.UDPAddr{IP: net.IPv6unspecified}
	}
	Pc, Err := net.ListenUDP(Network, Local)
	if Err != nil {
		return nil, Err
	}
	Wrapped := &CountedPacketConn{PacketConn: Pc, Counters: D.Counters}
	Transport := &quic.Transport{Conn: Wrapped}
	D.Transport = Transport
	Conn, Err := Transport.Dial(Ctx, net.UDPAddrFromAddrPort(D.Proxy), D.TLS, D.Config)
	if Err != nil {
		_ = Transport.Close()
		_ = Pc.Close()
		return nil, Err
	}
	D.Conn = Conn
	return Conn, nil
}

func (D *QuicDial) Close() {
	if D.Conn != nil {
		_ = D.Conn.CloseWithError(0, "")
	}
	if D.Transport != nil {
		_ = D.Transport.Close()
		_ = D.Transport.Conn.Close()
	}
}

type HyOpener struct {
	Client *hysteria2.Client
	Target M.Socksaddr
}

func (H *HyOpener) Open(Ctx context.Context) (net.Conn, error) {
	return H.Client.DialConn(Ctx, H.Target)
}
func (H *HyOpener) Close() { _ = H.Client.CloseWithError(nil) }

type TuicOpener struct {
	Client *tuic.Client
	Target *C.Metadata
}

func (T *TuicOpener) Open(Ctx context.Context) (net.Conn, error) {
	return T.Client.DialContext(Ctx, T.Target)
}
func (T *TuicOpener) Close() { T.Client.Close() }

func ParseUUID(Value string) ([16]byte, error) {
	var Result [16]byte
	if len(Value) != 36 || Value[8] != '-' || Value[13] != '-' || Value[18] != '-' || Value[23] != '-' {
		return Result, errors.New("invalid_uuid")
	}
	Decoded, Err := hex.DecodeString(strings.ReplaceAll(Value, "-", ""))
	if Err != nil || len(Decoded) != len(Result) {
		return Result, errors.New("invalid_uuid")
	}
	copy(Result[:], Decoded)
	return Result, nil
}

func TLSConfig(Value Options, Verified *atomic.Bool) (*tls.Config, error) {
	var Roots *x509.CertPool
	if Value.CA != "" {
		Pem, Err := os.ReadFile(Value.CA)
		if Err != nil {
			return nil, errors.New("ca_read_failed")
		}
		Roots = x509.NewCertPool()
		if !Roots.AppendCertsFromPEM(Pem) {
			return nil, errors.New("ca_invalid")
		}
	}
	Config := &tls.Config{ServerName: Value.ServerName, RootCAs: Roots,
		MinVersion: tls.VersionTLS13, NextProtos: []string{Value.ALPN}}
	Config.VerifyConnection = func(State tls.ConnectionState) error {
		if len(State.VerifiedChains) == 0 || State.NegotiatedProtocol != Value.ALPN {
			return errors.New("tls_chain_or_alpn_not_verified")
		}
		Verified.Store(true)
		return nil
	}
	return Config, nil
}

func NewOpener(Ctx context.Context, Value Options, Dial *QuicDial) (Opener, error) {
	Password := os.Getenv("PRISM_QUIC_M0_PASSWORD")
	if Password == "" {
		return nil, errors.New("password_environment_missing")
	}
	if Value.Protocol == "hysteria2" {
		Client, Err := hysteria2.NewClient(hysteria2.ClientOptions{
			Context: Ctx, Logger: logger.NOP(), ServerAddress: M.SocksaddrFromNetIP(Value.Proxy),
			Password: Password, TLSConfig: Dial.TLS, QUICConfig: Dial.Config, UDPDisabled: true,
			PacketListener: qtls.PacketDialerFunc(func(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
				return nil, errors.New("unexpected_packet_listener")
			}),
			QuicDialer: qtls.QuicDialerFunc(func(Ctx context.Context, _ string, _ qtls.PacketDialer, _ *tls.Config, _ *quic.Config, _ bool) (net.PacketConn, *quic.Conn, error) {
				Conn, Err := Dial.Dial(Ctx)
				if Err != nil {
					return nil, nil, Err
				}
				return Dial.Transport.Conn, Conn, nil
			}),
		})
		if Err != nil {
			return nil, Err
		}
		return &HyOpener{Client: Client, Target: M.SocksaddrFromNetIP(Value.Target)}, nil
	}
	Uuid, Err := ParseUUID(os.Getenv("PRISM_QUIC_M0_UUID"))
	if Err != nil {
		return nil, Err
	}
	Client := tuic.NewClient(&tuic.ClientOption{Uuid: Uuid, Password: Password, MaxOpenStreams: 16}, false, Dial.Dial)
	return &TuicOpener{Client: Client, Target: &C.Metadata{DstIP: Value.Target.Addr(), DstPort: Value.Target.Port()}}, nil
}

func NewDial(Value Options, Counters *Counters, Verified *atomic.Bool) (*QuicDial, error) {
	Config, Err := TLSConfig(Value, Verified)
	if Err != nil {
		return nil, Err
	}
	return &QuicDial{Proxy: Value.Proxy, Counters: Counters, TLS: Config,
		Config: &quic.Config{Tracer: Counters.Trace, EnableDatagrams: true,
			HandshakeIdleTimeout: 15 * time.Second, MaxIdleTimeout: Value.IOTimeout * 2}}, nil
}
