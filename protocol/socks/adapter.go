package socks

import (
	"bufio"
	"context"
	"errors"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	proxy "github.com/sagernet/sing/protocol/socks"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	auth, handler, err := singbridge.PasswordAuth(in, c, h)
	if err != nil {
		return nil, err
	}
	return &protocol.Server{Connected: singbridge.Connected, TCP: func(ctx context.Context, conn net.Conn) error {
		r := bufio.NewReader(conn)
		v, err := r.Peek(1)
		if err != nil || v[0] != 5 {
			return errors.New("SOCKS5 required")
		}
		return proxy.HandleConnectionEx(ctx, conn, r, auth, handler, nil, 15*time.Second, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	}}, nil
}
