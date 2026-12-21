package socks

import (
	"bufio"
	"context"
	"errors"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	proxy "github.com/sagernet/sing/protocol/socks"

	"mio/adapter"
	"mio/option"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in option.Inbound) (adapter.Credentials, error) {
	return adapter.ReadUsers(in)
}
func (Adapter) New(in option.Inbound, c adapter.Credentials, h adapter.Handle) (*adapter.Server, error) {
	auth, handler, err := singbridge.PasswordAuth(in, c, h)
	if err != nil {
		return nil, err
	}
	return &adapter.Server{Connected: singbridge.Connected, TCP: func(ctx context.Context, conn net.Conn) error {
		r := bufio.NewReader(conn)
		v, err := r.Peek(1)
		if err != nil || v[0] != 5 {
			return errors.New("SOCKS5 required")
		}
		return proxy.HandleConnectionEx(ctx, conn, r, auth, handler, nil, 15*time.Second, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	}}, nil
}
