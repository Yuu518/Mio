package tuic

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	qtls "github.com/sagernet/sing-quic"
	tuic "github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"

	"mio/adapter/identifier"
	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in, func(u config.User) string { return u.UUID })
}

func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil || in.Version != 5 || in.ZeroRTT || in.Heartbeat < 0 || in.AuthTimeout < 0 {
		return nil, errors.New("TUIC requires TLS, version 5 and disabled 0-RTT")
	}
	ids, keys, err := c.List(identifier.Normalize)
	if err != nil {
		return nil, err
	}
	uuids := make([][16]byte, len(ids))
	passwords := make([]string, len(ids))
	for i, id := range ids {
		_, err := hex.Decode(uuids[i][:], []byte(strings.ReplaceAll(keys[i], "-", "")))
		if err != nil {
			return nil, err
		}
		passwords[i] = c.Key(id)
	}
	alpn := in.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	if in.QUIC.Streams == 0 {
		in.QUIC.Streams = 128
	}
	if in.QUIC.Streams < 1 || in.QUIC.StreamWindow < 0 || in.QUIC.ConnWindow < 0 || in.QUIC.Idle < 0 {
		return nil, errors.New("invalid TUIC limits")
	}
	opts := tuic.ServiceOptions{Logger: logger.NOP(), AuthTimeout: in.AuthTimeout, Heartbeat: in.Heartbeat, CongestionControl: in.Congestion, QUICOptions: qtls.QUICOptions{MaxConcurrentStreams: int(in.QUIC.Streams), IdleTimeout: in.QUIC.Idle, StreamReceiveWindow: uint64(in.QUIC.StreamWindow), ConnectionReceiveWindow: uint64(in.QUIC.ConnWindow)}}
	if _, err := tuic.NewService[int64](opts); err != nil {
		return nil, err
	}
	return &protocol.Server{Managed: func(host protocol.Host) (protocol.Listener, error) {
		ctx, cancel := context.WithCancel(host.Context)
		o := opts
		o.Context = ctx
		o.UDPTimeout = host.Idle
		o.TLSConfig = &tlsConfig{cfg: &tls.Config{GetCertificate: host.Certificate, GetEncryptedClientHelloKeys: host.ECH, NextProtos: alpn, MinVersion: tls.VersionTLS13}}
		o.Handler = singbridge.Handler{Handle: h, Native: host.Stream}
		svc, err := tuic.NewService[int64](o)
		if err != nil {
			cancel()
			return nil, err
		}
		svc.UpdateUsers(ids, uuids, passwords)
		pc, err := net.ListenPacket("udp", in.Listen)
		if err != nil {
			cancel()
			return nil, err
		}
		if err = svc.Start(pc); err != nil {
			cancel()
			pc.Close()
			return nil, err
		}
		return &listener{ctx, cancel, svc, pc}, nil
	}}, nil
}

type listener struct {
	ctx    context.Context
	cancel context.CancelFunc
	svc    *tuic.Service[int64]
	pc     net.PacketConn
}

func (l *listener) Serve() error { <-l.ctx.Done(); return nil }
func (l *listener) Close() error { l.cancel(); return errors.Join(l.svc.Close(), l.pc.Close()) }
