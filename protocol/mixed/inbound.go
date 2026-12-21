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
