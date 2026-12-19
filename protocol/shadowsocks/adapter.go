package shadowsocks

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in, func(u config.User) string { return u.Key })
}

func (Adapter) New(in config.Inbound, cred protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	if in.TLS != nil && in.Transport != "ws" || in.Mode != "" || in.Obfs != "" || in.Authentication != "" || in.Version != 0 {
		return nil, errors.New("unexpected Shadowsocks options")
	}
	size := map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32}[in.Method]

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
		}, Packet: d.packet}, nil
	}
	udp, err := newUDP2022(size, cred.ServerKey, ids, values, handle)
	if err != nil {
		return nil, err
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
	}, Packet: udp.packet, Retire: udp.retire}, nil
}
