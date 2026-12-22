package server

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"mio/adapter"
	"mio/common/dialer"
	logging "mio/log"
	"mio/route"
	"mio/route/rule"
	"mio/service/accounting"
	"mio/transport/http2"
)

type flow struct {
	log       connectionLog
	a         *session
	ctx       context.Context
	cancel    context.CancelFunc
	query     rule.Query
	counter   *accounting.Counter
	release   func()
	frameSize int
	earlyData bool
	connected func(net.Conn, net.Conn) (net.Conn, error)
}

func (s *Server) begin(parent context.Context, addr string, source netip.Addr, id int64, token string, expected *adapter.Server, network string) (*flow, error) {
	a, _ := parent.Value(sessionKey{}).(*session)
	var cancel context.CancelFunc
	ctx := parent
	single := a.singleStream(network)
	if single {
		cancel = a.cancel
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	if a == nil {
		a = &session{server: s, addr: addr, source: source, sourcePort: adapter.SourcePort(parent), cancel: cancel}
	}
	n, err := s.admit(ctx, a, id, token, expected, network)
	if err != nil {
		if logging.DebugEnabled() {
			id := a.logID
			if id == 0 {
				id = logging.NextID()
			}
			id.Debug("auth.denied", slog.String("stage", "admission"), slog.String("reason", logging.Reason(err)))
		}
		cancel()
		return nil, err
	}
	if single {
		a.raw.SetDeadline(time.Time{})
	} else {
		if a.raw != nil {
			a.adjustStreams(1)
		}
		http2.Authenticated(parent)
	}
	log := a.connection(n)
	if logging.DebugEnabled() {
		fields := []slog.Attr{logUser(a.owner.ref)}
		if log.session != 0 {
			fields = append(fields, slog.String("session", log.session.String()))
		}
		log.id.Debug("auth.authenticated", fields...)
	}
	f := &flow{log: log, ctx: ctx, cancel: cancel, a: a, query: rule.Query{Inbound: n.name, Protocol: n.protocol, User: a.owner.ref, Network: network, Source: source}}
	f.frameSize = n.serve.TCPFrameSize
	f.connected = n.serve.Connected
	f.counter, f.release, err = s.store.AcquireWithRate(n.name, id, n.rate)
	if err != nil {
		f.end()
		return nil, err
	}
	return f, nil
}

func (s *Server) admit(ctx context.Context, a *session, id int64, token string, expected *adapter.Server, network string) (*node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.current.Load().nodes[a.addr]
	if s.ctx.Err() != nil || ctx.Err() != nil || n == nil || expected != nil && n.serve != expected || (!n.expires.IsZero() && !time.Now().Before(n.expires)) || s.streams >= s.cfg.Limits.Streams || network == "udp" && !n.udp || network == "tcp" && !n.tcp {
		return nil, net.ErrClosed
	}
	u := n.users.Get(id)
	if u == nil || token != "" && token != u.token || a.raw != nil && (!s.active[a] || a.revoked || a.owner != nil && a.owner != u) || a.raw == nil && len(s.active) >= s.cfg.Limits.Connections {
		return nil, net.ErrClosed
	}
	source := a.source
	if network == "udp" && (s.udpCount >= s.cfg.Limits.UDP || s.perIP[source] >= s.cfg.Limits.UDPPerIP || u.settings.maxUDP > 0 && int64(u.udp) >= u.settings.maxUDP) {
		return nil, logging.NewError("udp_limit", "UDP session limit")
	}
	if a.owner == nil {
		if u.settings.max > 0 && u.count.Load() >= u.settings.max || !a.admitDevice(n, id) {
			return nil, logging.NewError("user_limit", "user connection or device limit")
		}
		if a.raw == nil {
			s.active[a] = true
			s.workers.Add(1)
		} else {
			s.handshakes--
		}
		a.id = id
		a.owner = u
		u.count.Add(1)
		n.accepted.Add(1)
	}
	if a.raw != nil && !a.singleStream(network) {
		a.jobs.Add(1)
	}
	s.streams++
	if network == "udp" {
		s.udpCount++
		s.perIP[source]++
		u.udp++
	}
	return n, nil
}

func (a *session) adjustStreams(delta int) {
	a.deadline.Lock()
	defer a.deadline.Unlock()
	a.open += delta
	if a.open == 0 {
		a.raw.SetDeadline(time.Now().Add(a.server.cfg.Timeouts.Idle))
	} else if a.open == 1 && delta > 0 {
		a.raw.SetDeadline(time.Time{})
	}
}

func (f *flow) end() {
	f.cancel()
	if f.release != nil {
		f.release()
	}
	a := f.a
	s := a.server
	s.mu.Lock()
	s.streams--
	if f.query.Network == "udp" {
		s.udpCount--
		s.perIP[a.source]--
		if s.perIP[a.source] == 0 {
			delete(s.perIP, a.source)
		}
		a.owner.udp--
	}
	if a.raw == nil {
		delete(s.active, a)
		a.releaseUser()
	}
	s.mu.Unlock()
	if a.raw == nil {
		s.workers.Done()
	} else if !a.singleStream(f.query.Network) {
		a.adjustStreams(-1)
		a.jobs.Done()
	}
}

func (f *flow) destination(dst adapter.Destination) rule.Query {
	q := f.query
	q.Domain, q.IP, q.Port = dst.Domain, dst.IP, dst.Port
	return q
}

func (f *flow) dial(dst adapter.Destination) (net.Conn, error) {
	q := f.destination(dst)
	conn, out, err := f.connect(q, f.log)
	f.log.result(f.a.server, q, out, err)
	return conn, err
}

func (f *flow) connect(query rule.Query, log connectionLog) (net.Conn, dialer.Outcome, error) {
	ctx := f.ctx
	if logging.DebugEnabled() {
		ctx = log.id.Context(ctx)
		fields := []slog.Attr{slog.String("network", query.Network), slog.String("destination", destination(query))}
		if log.session != 0 {
			fields = append(fields, slog.String("session", log.session.String()))
		}
		log.id.Debug("connection.destination", fields...)
	}
	s := f.a.server
	p := s.current.Load()
	d := dialer.Dialer{Resolver: s.resolver, Timeout: s.cfg.Route.DialTimeout, Strategy: s.cfg.Route.Strategy, Concurrent: s.cfg.Route.Concurrent, MultiDNS: s.cfg.Route.MultiDNSDial && query.Network == "tcp"}
	d.EarlyData = f.earlyData
	if f.query.Network == "udp" {
		d.Connect = dialer.ConnectUDP
		d.Sockets = &s.sockets
		d.SocketLimit = int64(s.cfg.Limits.UDP)
	}
	n := p.nodes[f.a.addr]
	if n == nil {
		return nil, dialer.Outcome{Stage: "route"}, context.Canceled
	}
	return n.router.Dial(ctx, d, s.resolver, p.routes(f.a.addr), query)
}

func handleStream(ctx context.Context, id int64, local net.Conn, dst adapter.Destination) error {
	a := ctx.Value(sessionKey{}).(*session)
	s := a.server
	f, err := s.begin(ctx, a.addr, a.source, id, "", nil, "tcp")
	if err != nil {
		return err
	}
	return f.relay(local, dst)
}

func (f *flow) relay(local net.Conn, dst adapter.Destination) error {
	defer f.end()
	s := f.a.server
	stream := route.Stream{
		Buffers: s.buffers, Counter: f.counter, Bandwidth: f.a.owner.bandwidth,
		Idle: s.cfg.Timeouts.Idle, HalfClose: s.cfg.Timeouts.HalfClose, FrameSize: f.frameSize,
		BlockBitTorrent: s.cfg.Route.BlockBitTorrent, Connected: f.connected,
		Dial: func(early bool) (net.Conn, error) {
			f.earlyData = early
			return f.dial(dst)
		},
		Closed: f.log.closed,
	}
	return stream.Relay(f.ctx, f.cancel, local)
}

func (s *Server) authenticated(addr, identity string, source netip.Addr, network string) (*flow, error) {
	uid, token, found := strings.Cut(identity, "/")
	id, err := strconv.ParseInt(uid, 10, 64)
	if !found || err != nil || token == "" {
		return nil, net.ErrClosed
	}
	return s.begin(s.ctx, addr, source, id, token, nil, network)
}
