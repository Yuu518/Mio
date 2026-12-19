package singbridge

import (
	"context"
	"errors"
	"net"

	mux "github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

type sessionContext struct{}

func Multiplex(opt config.Multiplex, h protocol.Handle) (protocol.Handle, error) {
	if !opt.Enabled {
		return h, nil
	}
	b := opt.Brutal
	if b.Enabled && (b.Up == 0 || b.Down == 0 || b.Up > 1e9 || b.Down > 1e9) {
		return h, errors.New("invalid Brutal rate")
	}
	service, err := mux.NewService(mux.ServiceOptions{
		NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context {
			stream, ok := ctx.Value(sessionContext{}).(context.Context)
			if ok {
				return stream
			}
			return ctx
		},
		Logger: logger.NOP(), HandlerEx: Handler{Handle: h}, Padding: opt.Padding,
		Brutal: mux.BrutalOptions{Enabled: b.Enabled, SendBPS: b.Down * 125000, ReceiveBPS: b.Up * 125000},
	})
	if err != nil {
		return h, err
	}
	direct := h.Stream
	h.Stream = func(ctx context.Context, id int64, conn net.Conn, dst protocol.Destination) error {
		if dst.Domain != mux.Destination.Fqdn || dst.Port != mux.Destination.Port {
			return direct(ctx, id, conn, dst)
		}
		stream := auth.ContextWithUser(ctx, id)
		session := context.WithValue(context.WithoutCancel(stream), sessionContext{}, stream)
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		return service.NewConnection(session, conn, M.Metadata{Source: M.SocksaddrFromNet(conn.RemoteAddr()), Destination: mux.Destination})
	}
	return h, nil
}
