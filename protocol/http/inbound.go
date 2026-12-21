package http

import (
	"context"
	"net"

	M "github.com/sagernet/sing/common/metadata"
	proxy "github.com/sagernet/sing/protocol/http"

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
		return proxy.HandleConnectionEx(ctx, conn, proxy.NewReader(conn), auth, handler, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	}}, nil
}
