package snell

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"

	"mio/protocol"
)

type quicProxy struct {
	sessions *quicSessions
	service  quicService
	single   int64
	handle   protocol.Handle
}

type quicSessions struct {
	mu     sync.Mutex
	active map[netip.AddrPort]*quicConn
}

type quicConn struct {
	sessions *quicSessions
	session  *snell.QUICProxySession
	pc       net.PacketConn
	src      netip.AddrPort
	user     int64
	target   string
	packets  chan *buf.Buffer
	queued   atomic.Int64
	ctx      context.Context
	cancel   context.CancelFunc
}

func (p *quicProxy) packet(parent context.Context, pc net.PacketConn) protocol.PacketHandler {
	s := p.sessions
	return func(src netip.AddrPort, data []byte) error {
		if parent.Err() != nil {
			return net.ErrClosed
		}
		if len(data) == 0 {
			return nil
		}
		var session *snell.QUICProxySession
		id := p.single
		ctx := parent
		if !snell.IsQUICLooking(data[0]) {
			if len(data) < snell.SaltLen+snell.HeaderCipherLen+snell.AEADTagLen {
				return protocol.ErrAuthentication
			}
			var err error
			session, data, err = p.service.ParseQUICProxyInit(data)
			if err != nil {
				return err
			}
			ctx = session.Context(ctx)
			if id == 0 {
				id, _ = auth.UserFromContext[int64](ctx)
				if id <= 0 {
					return protocol.ErrAuthentication
				}
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		q := s.active[src]
		if q != nil && (q.session.IsExpired() || session != nil && (q.user != id || q.session.Target() != session.Target())) {
			q.closeLocked()
			q = nil
		}
		if q == nil {
			if session == nil {
				return protocol.ErrAuthentication
			}
			if s.active == nil {
				s.active = make(map[netip.AddrPort]*quicConn)
			}
			ctx, cancel := context.WithCancel(protocol.WithSourcePort(ctx, src.Port()))
			q = &quicConn{
				sessions: s, session: session, pc: pc, src: src, user: id,
				target: session.Target().String(), packets: make(chan *buf.Buffer, 128),
				ctx: ctx, cancel: cancel,
			}
			s.active[src] = q
			go q.run(p.handle)
		}
		q.enqueue(data)
		return nil
	}
}

func (q *quicConn) enqueue(data []byte) {
	if len(q.packets) == cap(q.packets) || q.queued.Load()+int64(len(data)) > 256<<10 {
		return
	}
	b := buf.NewSize(len(data))
	b.Write(data)
	q.queued.Add(int64(b.RawCap()))
	q.session.Touch()
	q.packets <- b
}

func (q *quicConn) run(handle protocol.Handle) {
	handle.Packet(q.ctx, q.user, q.src.Addr().Unmap(), q)
	q.Close()
	for b := range q.packets {
		b.Release()
	}
}

func (q *quicConn) closeLocked() {
	if q.sessions.active[q.src] == q {
		delete(q.sessions.active, q.src)
		q.cancel()
		close(q.packets)
	}
}

func (q *quicConn) Close() error {
	q.sessions.mu.Lock()
	defer q.sessions.mu.Unlock()
	q.closeLocked()
	return nil
}

func (q *quicConn) ReadDatagram() (protocol.DatagramBuffer, string, error) {
	b, ok := <-q.packets
	if !ok {
		return nil, "", net.ErrClosed
	}
	q.queued.Add(-int64(b.RawCap()))
	return b, q.target, nil
}

func (q *quicConn) ReadFrom(data []byte) (int, string, error) {
	b, target, err := q.ReadDatagram()
	if err != nil {
		return 0, "", err
	}
	defer b.Release()
	if len(data) < len(b.Bytes()) {
		return 0, "", io.ErrShortBuffer
	}
	return copy(data, b.Bytes()), target, nil
}

func (q *quicConn) WriteTo(data []byte, _ string) (int, error) {
	if q.ctx.Err() != nil || q.session.IsExpired() {
		return 0, net.ErrClosed
	}
	q.session.Touch()
	if pc, ok := q.pc.(*net.UDPConn); ok {
		return pc.WriteToUDPAddrPort(data, q.src)
	}
	return q.pc.WriteTo(data, net.UDPAddrFromAddrPort(q.src))
}
