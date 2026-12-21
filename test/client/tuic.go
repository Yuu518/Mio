package testclient

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	tuic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

func parseUUIDBytes(raw string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(clean) != 32 {
		return out, errors.New("expected 32 hex digits")
	}
	_, err := hex.Decode(out[:], []byte(clean))
	return out, err
}

type tuicTLS struct {
	cfg     *tls.Config
	timeout time.Duration
}

func (t *tuicTLS) ServerName() string                   { return t.cfg.ServerName }
func (t *tuicTLS) SetServerName(s string)               { t.cfg.ServerName = s }
func (t *tuicTLS) NextProtos() []string                 { return t.cfg.NextProtos }
func (t *tuicTLS) SetNextProtos(v []string)             { t.cfg.NextProtos = v }
func (t *tuicTLS) HandshakeTimeout() time.Duration      { return t.timeout }
func (t *tuicTLS) SetHandshakeTimeout(d time.Duration)  { t.timeout = d }
func (t *tuicTLS) STDConfig() (*tls.Config, error)      { return t.cfg, nil }
func (t *tuicTLS) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, t.cfg), nil }
func (t *tuicTLS) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, t.cfg), nil }
func (t *tuicTLS) Clone() aTLS.Config                   { return &tuicTLS{t.cfg.Clone(), t.timeout} }
func (t *tuicTLS) Start() error                         { return nil }
func (t *tuicTLS) Close() error                         { return nil }

type loopbackSingDialer struct {
	local   netip.Addr
	timeout time.Duration
}

func (d loopbackSingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ip := destination.Addr.Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return nil, errors.New("loopback dialer rejected non-loopback target")
	}
	switch N.NetworkName(network) {
	case N.NetworkUDP:
		netName := "udp4"
		if d.local.Is6() {
			netName = "udp6"
		}
		return net.DialUDP(netName, &net.UDPAddr{IP: d.local.AsSlice()}, destination.UDPAddr())
	default:
		netName := "tcp4"
		if d.local.Is6() {
			netName = "tcp6"
		}
		nd := net.Dialer{Timeout: d.timeout, LocalAddr: &net.TCPAddr{IP: d.local.AsSlice()}}
		return nd.DialContext(ctx, netName, destination.String())
	}
}

func (d loopbackSingDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	netName := "udp4"
	if d.local.Is6() {
		netName = "udp6"
	}
	return net.ListenUDP(netName, &net.UDPAddr{IP: d.local.AsSlice()})
}

type tuicPacketWrap struct {
	net.PacketConn
}

func (w tuicPacketWrap) SetDeadline(t time.Time) error      { return w.PacketConn.SetReadDeadline(t) }
func (w tuicPacketWrap) SetWriteDeadline(_ time.Time) error { return nil }

func (e *Endpoint) newTUICClient(ctx context.Context) (*tuic.Client, error) {
	uuid, err := parseUUIDBytes(e.opts.UUID)
	if err != nil {
		return nil, err
	}
	tc := e.tlsConfig([]string{"h3"})
	tc.MinVersion = tls.VersionTLS13
	return tuic.NewClient(tuic.ClientOptions{
		Context:           ctx,
		Dialer:            loopbackSingDialer{local: e.resolved.LocalIP, timeout: e.timeout},
		ServerAddress:     M.SocksaddrFromNetIP(e.opts.Proxy),
		TLSConfig:         &tuicTLS{cfg: tc, timeout: e.timeout},
		UUID:              uuid,
		Password:          e.opts.Password,
		CongestionControl: strings.ToLower(e.opts.Congestion),
		UDPStream:         e.resolved.UDPEncoding == "quic-stream",
		Heartbeat:         10 * time.Second,
	})
}
