package singbridge

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/protocol/socks"

	"mio/adapter"
	"mio/option"
)

type Service interface {
	NewConnection(context.Context, net.Conn, M.Socksaddr, N.CloseHandlerFunc) error
}

func Wrap(s Service) *adapter.Server {
	return WrapUser(s, 0)
}
func WrapUser(s Service, id int64) *adapter.Server {
	return &adapter.Server{TCP: func(ctx context.Context, c net.Conn) error {
		if id > 0 {
			ctx = auth.ContextWithUser(ctx, id)
		}
		return s.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
	}}
}

type Handler struct {
	Native func(context.Context, int64, netip.Addr, net.Conn, adapter.Destination) error
	adapter.Handle
	Names     map[string]int64
	anonymous int64
}

func (h Handler) user(ctx context.Context) (int64, bool) {
	if h.anonymous > 0 {
		return h.anonymous, true
	}
	if h.Names != nil {
		user, _ := auth.UserFromContext[string](ctx)
		id, ok := h.Names[user]
		return id, ok
	}
	return auth.UserFromContext[int64](ctx)
}
func PasswordAuth(in option.Inbound, c adapter.Credentials, h adapter.Handle) (*auth.Authenticator, Handler, error) {
	if in.Authentication == "none" {
		if len(in.Users) != 1 || in.Users[0].ID <= 0 {
			return nil, Handler{}, errors.New("anonymous inbound requires one user ID")
		}
		return nil, Handler{Handle: h, anonymous: in.Users[0].ID}, nil
	}
	ids, values, err := c.List(nil)
	if err != nil {
		return nil, Handler{}, err
	}
	names := map[string]int64{}
	users := make([]auth.User, len(ids))
	for i, id := range ids {
		names[values[i]] = id
		users[i] = auth.User{Username: values[i], Password: c.Entry(id).Secret}
	}
	return auth.NewAuthenticator(users), Handler{Handle: h, Names: names}, nil
}

func Target(d M.Socksaddr) adapter.Destination {
	return adapter.Destination{IP: d.Addr.Unmap(), Domain: d.Fqdn, Port: d.Port}
}

func Connected(local, remote net.Conn) (net.Conn, error) {
	if err := N.ReportConnHandshakeSuccess(local, remote); err != nil {
		return nil, err
	}
	if c, ok := local.(*socks.LazyConn); ok {
		return c.Conn, nil
	}
	if cached, ok := local.(*bufio.CachedConn); ok {
		if tcp, ok := cached.Conn.(*net.TCPConn); ok {
			b := cached.ReadCached()
			if b == nil || b.IsEmpty() {
				if b != nil {
					b.Release()
				}
				return tcp, nil
			}
			return &cachedStream{Conn: tcp, buf: b}, nil
		}
	}
	return local, nil
}

func isUOT(dst M.Socksaddr) bool {
	return dst.Fqdn == uot.MagicAddress || dst.Fqdn == uot.LegacyMagicAddress
}

func (h Handler) AuthenticatedStream(ctx context.Context, id int64, c net.Conn, dst M.Socksaddr) error {
	if id <= 0 || isUOT(dst) || h.Native != nil {
		return h.tcp(auth.ContextWithUser(ctx, id), c, M.SocksaddrFromNet(c.RemoteAddr()), dst)
	}
	defer c.Close()
	return h.Stream(ctx, id, c, Target(dst))
}

func (h Handler) tcp(ctx context.Context, c net.Conn, src, dst M.Socksaddr) error {
	defer c.Close()
	id, ok := h.user(ctx)
	if !ok || id <= 0 {
		return errors.New("missing authenticated identity")
	}
	if isUOT(dst) {
		req := new(uot.Request)
		if dst.Fqdn == uot.MagicAddress {
			var err error
			req, err = uot.ReadRequest(c)
			if err != nil {
				return err
			}
		}
		return h.udp(ctx, uot.NewConn(c, *req), src)
	}
	if h.Native != nil {
		return h.Native(adapter.WithSourcePort(ctx, src.Port), id, src.Addr.Unmap(), c, Target(dst))
	}
	return h.Stream(ctx, id, c, Target(dst))
}

func (h Handler) NewConnectionEx(ctx context.Context, c net.Conn, src M.Socksaddr, dst M.Socksaddr, done N.CloseHandlerFunc) {
	err := h.tcp(ctx, c, src, dst)
	if done != nil {
		done(err)
	}
}

func (h Handler) NewConnection(ctx context.Context, c net.Conn, m M.Metadata) error {
	return h.tcp(ctx, c, m.Source, m.Destination)
}

type packets struct{ N.PacketConn }

func Datagrams(c N.PacketConn) adapter.Datagrams {
	return packets{c}
}

func PacketConnection(d adapter.Datagrams) N.PacketConn {
	p, _ := d.(packets)
	return p.PacketConn
}

func PacketWaiter(d adapter.Datagrams) N.PacketReadWaiter {
	w, ok := PacketConnection(d).(N.PacketReadWaiter)
	if !ok || w.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return nil
	}
	return w
}

func (p packets) ReadFrom(data []byte) (int, string, error) {
	b := buf.With(data)
	dst, err := p.ReadPacket(b)
	if err != nil {
		return 0, "", err
	}
	return copy(data, b.Bytes()), dst.String(), nil
}
func (p packets) WriteTo(data []byte, address string) (int, error) {
	head := N.CalculateFrontHeadroom(p.PacketConn)
	b := buf.NewSize(head + len(data) + N.CalculateRearHeadroom(p.PacketConn))
	b.Resize(head, 0)
	b.Write(data)
	if err := p.WritePacket(b, M.ParseSocksaddr(address)); err != nil {
		return 0, err
	}
	return len(data), nil
}
func (h Handler) udp(ctx context.Context, c N.PacketConn, src M.Socksaddr) error {
	defer c.Close()
	id, ok := h.user(ctx)
	if !ok || id <= 0 || h.Packet == nil {
		return errors.New("missing packet handler or user")
	}
	return h.Packet(adapter.WithSourcePort(ctx, src.Port), id, src.Addr.Unmap(), Datagrams(c))
}
func (h Handler) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, _ M.Socksaddr, done N.CloseHandlerFunc) {
	err := h.udp(ctx, c, src)
	if done != nil {
		done(err)
	}
}
func (h Handler) NewPacketConnection(ctx context.Context, c N.PacketConn, m M.Metadata) error {
	return h.udp(ctx, c, m.Source)
}

func (h Handler) NewError(context.Context, error) {}
