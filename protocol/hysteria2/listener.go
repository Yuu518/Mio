package hysteria2

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	hy "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"mio/adapter"
	"mio/protocol/singbridge"
)

type listener struct {
	host    adapter.Host
	pc      net.PacketConn
	cancel  context.CancelFunc
	options hy.ServiceOptions
	quic    qtls.Listener
	active  *generation
}

type generation struct {
	*singbridge.TLSConfig
	parent  *listener
	conns   chan *quic.Conn
	service *hy.Service[string]
}

func listen(pc net.PacketConn, host adapter.Host, opts hy.ServiceOptions) (*listener, error) {
	ctx, cancel := context.WithCancel(host.Context)
	opts.Context = ctx
	opts.Logger = logger.NOP()
	opts.Handler = handler{host}
	opts.UDPTimeout = max(2*time.Second, min(600*time.Second, host.Idle))
	l := &listener{host: host, pc: wrapSocket(pc), cancel: cancel, options: opts}
	if err := l.start(); err != nil {
		cancel()
		return nil, err
	}
	return l, nil
}

func (l *listener) start() error {
	g := &generation{
		TLSConfig: &singbridge.TLSConfig{Config: &tls.Config{GetCertificate: l.host.Certificate, GetEncryptedClientHelloKeys: l.host.ECH, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}},
		parent:    l,
		conns:     make(chan *quic.Conn),
	}
	opts := l.options
	opts.TLSConfig = g
	if opts.UDPDisabled {
		opts.Context = context.WithoutCancel(opts.Context)
	}
	svc, err := hy.NewService[string](opts)
	if err != nil {
		return err
	}
	g.service = svc
	if err = svc.Start(l.pc); err != nil {
		return err
	}
	if l.active != nil {
		l.active.Close()
	}
	l.active = g
	return nil
}

func (g *generation) loadUsers(current *adapter.Server) {
	var identities, keys []string
	for key := range current.Passwords {
		if id := g.parent.host.Authenticate(key); id != "" {
			identities = append(identities, id)
			keys = append(keys, key)
		}
	}
	g.service.UpdateUsers(identities, keys)
}

func (g *generation) ConfigureHTTP3() {
	qtls.ConfigureHTTP3(g.TLSConfig)
}

func (g *generation) Listen(pc net.PacketConn, cfg *quic.Config) (qtls.Listener, error) {
	l := g.parent
	if l.quic == nil {
		obfs := l.options.SalamanderPassword != ""
		ln, err := qtls.ListenWithOptions(pc, g.TLSConfig, cfg, qtls.ListenOptions{DisableVersionNegotiationPackets: obfs, StatelessReset: !obfs})
		if err != nil {
			return nil, err
		}
		l.quic = ln
	}
	return g, nil
}

func (g *generation) ListenEarly(net.PacketConn, *quic.Config) (qtls.EarlyListener, error) {
	return nil, net.ErrClosed
}
func (g *generation) Addr() net.Addr { return g.parent.pc.LocalAddr() }
func (g *generation) Close() error   { close(g.conns); return nil }
func (g *generation) Accept(ctx context.Context) (*quic.Conn, error) {
	select {
	case c, ok := <-g.conns:
		if !ok {
			return nil, net.ErrClosed
		}
		if g.parent.options.UDPDisabled {
			stop := context.AfterFunc(g.parent.options.Context, func() { c.CloseWithError(0, "") })
			context.AfterFunc(c.Context(), func() { stop() })
		}
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-g.parent.options.Context.Done():
		return nil, net.ErrClosed
	}
}

func (l *listener) Serve() error {
	var current *adapter.Server
	defer func() { l.active.Close() }()
	for {
		c, err := l.quic.Accept(l.options.Context)
		if err != nil {
			return err
		}
		next := l.host.Current()
		if next == nil || next.Passwords == nil {
			c.CloseWithError(0, "")
			continue
		}
		if current != next {
			if current != nil {
				if err := l.start(); err != nil {
					c.CloseWithError(0, "")
					return err
				}
			}
			l.active.loadUsers(next)
			current = next
			if l.host.Current() != current {
				c.CloseWithError(0, "")
				continue
			}
		}
		select {
		case l.active.conns <- c:
		case <-l.options.Context.Done():
			c.CloseWithError(0, "")
			return l.options.Context.Err()
		}
	}
}

func (l *listener) Close() error {
	l.cancel()
	return errors.Join(l.quic.Close(), l.pc.Close())
}

type handler struct{ host adapter.Host }

func (h handler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
	defer c.Close()
	id, _ := auth.UserFromContext[string](ctx)
	remote, err := h.host.TCP(id, src.Addr.Unmap(), dst.String())
	if err != nil {
		N.ReportHandshakeFailure(c, err)
	} else {
		defer remote.Close()
		if err = N.ReportConnHandshakeSuccess(c, remote); err == nil {
			err = bufio.CopyConn(ctx, c, remote)
		}
	}
	if done != nil {
		done(err)
	}
}

func (h handler) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, _ M.Socksaddr, done N.CloseHandlerFunc) {
	defer c.Close()
	id, _ := auth.UserFromContext[string](ctx)
	err := h.host.UDP(id, src.Addr.Unmap(), singbridge.Datagrams(c))
	if done != nil {
		done(err)
	}
}
