package mixed

import (
	"context"
	"errors"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"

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
		r := http.NewReader(conn)
		first, err := r.Peek(1)
		if err != nil {
			return err
		}
		src := M.SocksaddrFromNet(conn.RemoteAddr())
		if first[0] == socks5.Version {
			return socks.HandleConnectionEx(ctx, conn, r.Reader, auth, handler, nil, 15*time.Second, src, nil)
		}
		if first[0] < '!' || first[0] > '~' {
			return errors.New("HTTP or SOCKS5 required")
		}
		return http.HandleConnectionEx(ctx, conn, r, auth, handler, src, nil)
	}}, nil
}
