package http

import (
	"context"
	"net"

	M "github.com/sagernet/sing/common/metadata"
	proxy "github.com/sagernet/sing/protocol/http"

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
		return proxy.HandleConnectionEx(ctx, conn, proxy.NewReader(conn), auth, handler, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	}}, nil
}
