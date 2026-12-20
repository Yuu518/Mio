package shadowsocks

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

type handshakeConn struct {
	net.Conn
	started bool
}

func (c *handshakeConn) Read(b []byte) (int, error) {
	if c.started {
		return c.Conn.Read(b)
	}
	c.started = true
	return io.ReadFull(c.Conn, b)
}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}

func (Adapter) New(in config.Inbound, cred protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	if in.TLS != nil && in.Transport != "ws" || in.Mode != "" || in.Obfs != "" || in.Authentication != "" || in.Version != 0 {
		return nil, errors.New("unexpected Shadowsocks options")
	}
	_, size := protocol.SS2022Method(in.Method)

	ids, values, err := cred.List(nil)
	if err != nil {
		return nil, err
	}
	d := new(dispatcher)
	handler := d.handler(handle)
	if size == 0 {
		if cred.ServerKey != "" {
			return nil, errors.New("unexpected Shadowsocks server key")
		}
		service, err := shadowaead.NewMultiService[int64](in.Method, 120, handler)
		if err != nil {
			return nil, err
		}
		if err = service.UpdateUsersWithPasswords(ids, values); err != nil {
			return nil, err
		}
		d.service = service
		return &protocol.Server{TCP: func(ctx context.Context, c net.Conn) error {
			return service.NewConnection(ctx, c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
		}, TCPFrameSize: shadowaead.MaxPacketSize, Packet: d.packet}, nil
	}
	if cred.ServerKey == "" && (len(in.Users) != 1 || len(ids) != 1) {
		return nil, errors.New("SS2022 requires a server key unless there is exactly one local user")
	}
	udp, err := newUDP2022(size, cred.ServerKey, ids, values, handle)
	if err != nil {
		return nil, err
	}
	if cred.ServerKey == "" {
		service, err := ss.NewServiceWithPassword(in.Method, values[0], 120, handler, nil)
		if err != nil {
			return nil, err
		}
		id := ids[0]
		return &protocol.Server{TCP: func(ctx context.Context, c net.Conn) error {
			return service.NewConnection(auth.ContextWithUser(ctx, id), &handshakeConn{Conn: c}, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
		}, TCPFrameSize: ss.MaxPacketSize, Packet: udp.packet, Retire: udp.retire}, nil
	}
	service, err := ss.NewMultiServiceWithPassword[int64](in.Method, cred.ServerKey, 120, handler, nil)
	if err != nil {
		return nil, err
	}
	if err = service.UpdateUsersWithPasswords(ids, values); err != nil {
		return nil, err
	}
	return &protocol.Server{TCP: func(ctx context.Context, c net.Conn) error {
		return service.NewConnection0(ctx, c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())}, c, func() {})
	}, TCPFrameSize: ss.MaxPacketSize, Packet: udp.packet, Retire: udp.retire}, nil
}
