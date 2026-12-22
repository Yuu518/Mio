package snell

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"

	"mio/adapter"
)

const (
	quicPendingSources = 64
	quicPendingPackets = 16
	quicPendingBytes   = 128 << 10
)

var quicEpoch = time.Now()

type quicProxy struct {
	users    adapter.Credentials
	usage    *activity
	sessions *quicSessions
	service  quicService
	single   int64
	handle   adapter.Handle
}

type quicInit struct {
	proxy    *quicProxy
	parent   context.Context
	pc       net.PacketConn
	src      netip.AddrPort
	packets  []*buf.Buffer
	lastInit *buf.Buffer
	bytes    int
}

type quicSessions struct {
	current *quicProxy
	pending map[netip.AddrPort]*quicInit
	ready   []*quicInit
	workers int
	mu      sync.Mutex
	active  map[netip.AddrPort]*quicConn
}

type quicConn struct {
	sessions *quicSessions
	key      string
	active   atomic.Int64
	pc       net.PacketConn
	src      netip.AddrPort
	user     int64
	target   string
	packets  chan *buf.Buffer
	queued   atomic.Int64
	ctx      context.Context
	cancel   context.CancelFunc
}

func (p *quicProxy) packet(parent context.Context, pc net.PacketConn) adapter.PacketHandler {
	s := p.sessions
	if p.usage != nil {
		parent = context.WithValue(parent, activityKey{}, p.usage)
	}
	s.mu.Lock()
	s.current = p
	if s.pending == nil {
		s.pending = make(map[netip.AddrPort]*quicInit)
		s.active = make(map[netip.AddrPort]*quicConn)
	}
	s.mu.Unlock()
	return func(src netip.AddrPort, data []byte) error {
		if parent.Err() != nil {
			return net.ErrClosed
		}
		if len(data) == 0 {
			return nil
		}
		initial := !snell.IsQUICLooking(data[0])
		if initial && len(data) < snell.SaltLen+snell.HeaderCipherLen+snell.AEADTagLen {
			return adapter.ErrAuthentication
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.current != p {
			return net.ErrClosed
		}
		job := s.pending[src]
		if job == nil || job.proxy != p {
			if !initial {
				q := s.active[src]
				if q == nil {
					return adapter.ErrAuthentication
				}
				if q.reserve(len(data)) {
					q.enqueue(copyPacket(data))
				}
				return nil
			}
			if len(s.ready)+s.workers >= quicPendingSources {
				return nil
			}
			job = &quicInit{proxy: p, parent: parent, pc: pc, src: src}
			s.pending[src] = job
			s.ready = append(s.ready, job)
			if s.workers < min(4, runtime.GOMAXPROCS(0)) {
				s.workers++
				go s.process()
			}
		}
		if len(job.packets) >= quicPendingPackets || job.bytes+len(data) > quicPendingBytes {
			return nil
		}
		if initial && job.lastInit != nil && bytes.Equal(job.lastInit.Bytes(), data) {
			return nil
		}
		b := copyPacket(data)
		if initial {
			job.lastInit = b
		}
		job.packets = append(job.packets, b)
		job.bytes += b.RawCap()
		return nil
	}
}

func copyPacket(data []byte) *buf.Buffer {
	b := buf.NewSize(len(data))
	b.Write(data)
	return b
}

func (s *quicSessions) process() {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.workers-- }()
	for len(s.ready) > 0 {
		job := s.ready[0]
		s.ready[0] = nil
		s.ready = s.ready[1:]
		if job.current() {
			first := job.packets[0]
			q := s.active[job.src]
			s.mu.Unlock()
			ctx, id, target, payload := job.parse(q, first.Bytes())
			s.mu.Lock()
			if id > 0 && job.current() {
				job.accept(ctx, id, target, payload)
			}
			if job.lastInit == first {
				job.lastInit = nil
			}
			job.bytes -= first.RawCap()
			first.Release()
			job.packets = job.packets[1:]
		}
		current := job.current()
		for len(job.packets) > 0 {
			b := job.packets[0]
			if current && !snell.IsQUICLooking(b.Byte(0)) {
				s.ready = append(s.ready, job)
				break
			}
			job.packets = job.packets[1:]
			job.bytes -= b.RawCap()
			if q := s.active[job.src]; current && q != nil && q.reserve(b.RawCap()) {
				q.enqueue(b)
			} else {
				b.Release()
			}
		}
		if len(job.packets) == 0 && s.pending[job.src] == job {
			delete(s.pending, job.src)
		}
	}
}

func (j *quicInit) current() bool {
	return j.proxy.sessions.current == j.proxy && j.parent.Err() == nil
}

func (j *quicInit) parse(q *quicConn, data []byte) (context.Context, int64, string, []byte) {
	p := j.proxy
	if q != nil && q.key != "" && q.key == p.users.Key(q.user) {
		target, _, payload, err := snell.DecodeQUICProxyInit([]byte(q.key), data)
		if err == nil && len(payload) != 0 {
			return auth.ContextWithUser(j.parent, q.user), q.user, target.String(), payload
		}
	}
	session, payload, err := p.service.ParseQUICProxyInit(data)
	if err != nil {
		return nil, 0, "", nil
	}
	ctx := session.Context(j.parent)
	id := p.single
	if id == 0 {
		id, _ = auth.UserFromContext[int64](ctx)
	}
	return ctx, id, session.Target().String(), payload
}

func (j *quicInit) accept(ctx context.Context, id int64, target string, payload []byte) {
	p, src := j.proxy, j.src
	s := p.sessions
	key := p.users.Key(id)
	q := s.active[src]
	if q != nil && (q.user != id || q.key != key || q.target != target) {
		q.closeLocked()
		q = nil
	}
	if q != nil {
		if q.reserve(len(payload)) {
			q.enqueue(buf.As(payload))
			return
		}
		if s.active[src] != nil {
			return
		}
	}
	ctx, cancel := context.WithCancel(adapter.WithSourcePort(ctx, src.Port()))
	q = &quicConn{
		sessions: s, key: key, pc: j.pc, src: src, user: id,
		target: target, packets: make(chan *buf.Buffer, 128),
		ctx: ctx, cancel: cancel,
	}
	s.active[src] = q
	q.active.Store(int64(time.Since(quicEpoch)))
	q.enqueue(buf.As(payload))
	go q.run(p.handle)
}

func (q *quicConn) touch() bool {
	now := int64(time.Since(quicEpoch))
	for {
		last := q.active.Load()
		if now-last > int64(snell.QUICProxySessionIdleTimeout) {
			return false
		}
		if now <= last || q.active.CompareAndSwap(last, now) {
			return true
		}
	}
}

func (q *quicConn) reserve(size int) bool {
	if len(q.packets) == cap(q.packets) || q.queued.Load()+int64(size) > 256<<10 {
		return false
	}
	if !q.touch() {
		q.closeLocked()
		return false
	}
	return true
}

func (q *quicConn) enqueue(b *buf.Buffer) {
	q.queued.Add(int64(b.RawCap()))
	q.packets <- b
}

func (q *quicConn) run(handle adapter.Handle) {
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

func (q *quicConn) ReadDatagram() (adapter.DatagramBuffer, string, error) {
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
	if q.ctx.Err() != nil || !q.touch() {
		return 0, net.ErrClosed
	}
	if pc, ok := q.pc.(*net.UDPConn); ok {
		return pc.WriteToUDPAddrPort(data, q.src)
	}
	return q.pc.WriteTo(data, net.UDPAddrFromAddrPort(q.src))
}
