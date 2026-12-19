package hysteria2

import (
	"errors"
	"net"
	"time"

	hy "github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	c, err := protocol.ReadUsers(in, func(u config.User) string { return u.Password })
	if err == nil && in.ObfsPassword != "" {
		c.Obfs, err = protocol.ReadSecret(in.ObfsPassword)
	}
	return c, err
}

func (Adapter) New(in config.Inbound, c protocol.Credentials, _ protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil || in.Version != 0 && in.Version != 2 || in.Mode != "" || in.Method != "" || in.Authentication != "" || c.ServerKey != "" {
		return nil, errors.New("Hysteria 2 needs TLS and password authentication")
	}
	if in.Obfs != "" && in.Obfs != "none" && in.Obfs != "salamander" || (in.Obfs == "salamander") != (c.Obfs != "") || c.Obfs != "" && len(c.Obfs) < 4 {
		return nil, errors.New("invalid Hysteria 2 salamander configuration")
	}
	q := in.QUIC
	if q.Streams == 0 {
		q.Streams = 128
	}
	if q.Idle == 0 {
		q.Idle = 30 * time.Second
	}
	if q.StreamWindow == 0 {
		q.StreamWindow = 4 << 20
	}
	if q.ConnWindow == 0 {
		q.ConnWindow = 10 << 20
	}
	if q.Streams < 8 || q.Streams > 1<<20 || q.Idle < 4*time.Second || q.Idle > 120*time.Second || q.StreamWindow < 16384 || q.ConnWindow < q.StreamWindow || q.ConnWindow > 1<<34 || in.UpMbps < 0 || in.DownMbps < 0 || in.UpMbps > 1e9 || in.DownMbps > 1e9 {
		return nil, errors.New("invalid QUIC limits")
	}
	obfsKey := c.Obfs
	in.Users = nil
	return protocol.Passwords(c, func(key string) string { return key }, func(auth func(string) int64) *protocol.Server {
		return &protocol.Server{Authenticate: auth, Listen: func(conn net.PacketConn, h protocol.Host) (protocol.Listener, error) {
			conn = wrapSocket(conn)
			if obfsKey != "" {
				wrapped, err := obfs.WrapPacketConnSalamander(conn, []byte(obfsKey))
				if err != nil {
					return nil, err
				}
				conn = wrapped
			}
			bridge := endpoint{h}
			return hy.NewServer(&hy.Config{
				Conn: conn, Authenticator: bridge, Outbound: bridge, DisableUDP: !in.Allows("udp"), UDPIdleTimeout: max(2*time.Second, min(600*time.Second, h.Idle)),
				TLSConfig:       hy.TLSConfig{GetCertificate: h.Certificate, GetECHKeys: h.ECH},
				QUICConfig:      hy.QUICConfig{MaxIncomingStreams: q.Streams, MaxIdleTimeout: q.Idle, InitialStreamReceiveWindow: uint64(q.StreamWindow), MaxStreamReceiveWindow: uint64(q.StreamWindow), InitialConnectionReceiveWindow: uint64(q.ConnWindow), MaxConnectionReceiveWindow: uint64(q.ConnWindow)},
				BandwidthConfig: hy.BandwidthConfig{MaxTx: uint64(in.DownMbps) * 125000, MaxRx: uint64(in.UpMbps) * 125000},
			})
		}}
	})
}

type endpoint struct{ host protocol.Host }

func (e endpoint) Authenticate(_ net.Addr, key string, _ uint64) (bool, string) {
	id := e.host.Authenticate(key)
	return id != "", id
}
func (e endpoint) TCP(info *hy.RequestInfo, addr string) (net.Conn, error) {
	return e.host.TCP(info.AuthID, config.Host(info.ClientAddr), addr)
}
func (e endpoint) UDP(info *hy.RequestInfo, _ string) (hy.UDPConn, error) {
	return e.host.UDP(info.AuthID, config.Host(info.ClientAddr))
}
func (e endpoint) CheckUDP(_ *hy.RequestInfo, _ string) error { return nil }
