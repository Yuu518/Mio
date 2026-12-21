package hysteria2

import (
	"errors"
	"net"
	"time"

	qtls "github.com/sagernet/sing-quic"
	hy "github.com/sagernet/sing-quic/hysteria2"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	c, err := protocol.ReadUsers(in)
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
	opts := hy.ServiceOptions{
		SendBPS: uint64(in.DownMbps) * 125000, ReceiveBPS: uint64(in.UpMbps) * 125000,
		UDPDisabled: !in.Allows("udp"), SalamanderPassword: c.Obfs,
		QUICOptions: qtls.QUICOptions{MaxConcurrentStreams: int(q.Streams), IdleTimeout: q.Idle, StreamReceiveWindow: uint64(q.StreamWindow), ConnectionReceiveWindow: uint64(q.ConnWindow)},
	}
	return protocol.Passwords(c, func(key protocol.Credential) string { return key.Key }, func(auth func(string) int64) *protocol.Server {
		return &protocol.Server{Authenticate: auth, Listen: func(conn net.PacketConn, h protocol.Host) (protocol.Listener, error) {
			return listen(conn, h, opts)
		}}
	})
}
