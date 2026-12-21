package app

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"mio/accounting"
	"mio/adapter/h2"
	"mio/bittorrent"
	"mio/config"
	"mio/dialer"
	"mio/logging"
	"mio/protocol"
	"mio/relay"
	"mio/resolver"
	"mio/route"
)

type flow struct {
	log       connectionLog
	a         *session
	ctx       context.Context
	cancel    context.CancelFunc
	query     route.Query
	counter   *accounting.Counter
	release   func()
	frameSize int
	earlyData bool
	connected func(net.Conn, net.Conn) (net.Conn, error)
}

func (s *Server) begin(parent context.Context, addr string, source netip.Addr, id int64, token string, expected *protocol.Server, network string) (*flow, error) {
	a, _ := parent.Value(sessionKey{}).(*session)
	ctx, cancel := context.WithCancel(parent)
	if a == nil {
		a = &session{server: s, addr: addr, source: source, sourcePort: protocol.SourcePort(parent), cancel: cancel}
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
	if a.raw != nil {
		a.adjustStreams(1)
	}
	h2.Authenticated(parent)
	log := a.connection(n)
	if logging.DebugEnabled() {
		fields := []slog.Attr{logUser(a.owner.ref)}
		if log.session != 0 {
			fields = append(fields, slog.String("session", log.session.String()))
		}
		log.id.Debug("auth.authenticated", fields...)
	}
	f := &flow{log: log, ctx: ctx, cancel: cancel, a: a, query: route.Query{Inbound: n.name, Protocol: n.protocol, User: a.owner.ref, Network: network, Source: source}}
	f.frameSize = n.serve.TCPFrameSize
	f.connected = n.serve.Connected
	f.counter, f.release, err = s.store.AcquireWithRate(n.name, id, n.rate)
	if err != nil {
		f.end()
		return nil, err
	}
	return f, nil
}

func (s *Server) admit(ctx context.Context, a *session, id int64, token string, expected *protocol.Server, network string) (*node, error) {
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
	if a.raw != nil {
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
	} else {
		a.adjustStreams(-1)
		a.jobs.Done()
	}
}

func target(address string) (protocol.Destination, error) {
	if ip, err := netip.ParseAddrPort(address); err == nil && ip.Port() != 0 && ip.Addr().Zone() == "" {
		return protocol.Destination{IP: ip.Addr().Unmap(), Port: ip.Port()}, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || !config.ValidDomain(host) {
		return protocol.Destination{}, dialer.ErrRejected
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return protocol.Destination{}, dialer.ErrRejected
	}
	return protocol.Destination{Domain: host, Port: uint16(p)}, nil
}

func (f *flow) destination(dst protocol.Destination) route.Query {
	q := f.query
	q.Domain, q.IP, q.Port = dst.Domain, dst.IP, dst.Port
	return q
}

func (f *flow) dial(dst protocol.Destination) (net.Conn, error) {
	q := f.destination(dst)
	conn, out, err := f.connect(q, f.log)
	f.log.result(f.a.server, q, out, err)
	return conn, err
}

func (f *flow) connect(query route.Query, log connectionLog) (net.Conn, dialer.Outcome, error) {
	if logging.DebugEnabled() {
		fields := []slog.Attr{slog.String("network", query.Network), slog.String("destination", destination(query))}
		if log.session != 0 {
			fields = append(fields, slog.String("session", log.session.String()))
		}
		log.id.Debug("connection.destination", fields...)
	}
	s := f.a.server
	p := s.current.Load()
	d := dialer.Dialer{Resolver: s.resolver, Timeout: s.cfg.Route.DialTimeout, Strategy: s.cfg.Route.Strategy, Concurrent: s.cfg.Route.Concurrent}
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
	d.Clients = n.clients
	if query.Domain != "" {
		for _, rule := range n.dns {
			if rule.match.Decide(query) == "direct" {
				cfg := s.cfg.DNS
				cfg.Servers = []string{rule.server}
				cfg.Cache.Enabled = false
				client, err := resolver.New(cfg)
				if err != nil {
					return nil, dialer.Outcome{Stage: "dns"}, err
				}
				defer client.Close()
				d.Resolver = client
				break
			}
		}
	}
	return d.DialResult(log.id.Context(f.ctx), p.routes(f.a.addr), query)
}

func handleStream(ctx context.Context, id int64, local net.Conn, dst protocol.Destination) error {
	a := ctx.Value(sessionKey{}).(*session)
	s := a.server
	f, err := s.begin(ctx, a.addr, a.source, id, "", nil, "tcp")
	if err != nil {
		return err
	}
	return f.relay(local, dst)
}

func (f *flow) relay(local net.Conn, dst protocol.Destination) error {
	defer f.end()
	s := f.a.server
	block := s.cfg.Route.BlockBitTorrent
	if src, ok := local.(interface{ HasInitialPayload() bool }); ok {
		f.earlyData = src.HasInitialPayload()
	}
	var total relay.Totals
	var err error
	pending := false
	if block && f.earlyData && f.connected == nil {
		if src, ok := local.(interface{ InitialPayload() []byte }); ok {
			data := src.InitialPayload()
			pending, err = bittorrent.CheckInitial(data)
			if err != nil {
				if logging.DebugEnabled() {
					f.log.closed("tcp", 0, 0, logging.Reason(err))
				}
				return err
			}
			block = len(data) == 0
		}
	}
	if pending {
		dial := func() (net.Conn, error) { return f.dial(dst) }
		err = s.buffers.TransferPending(f.ctx, local, dial, f.cancel, f.counter, f.a.owner.bandwidth, s.cfg.Timeouts.Idle, s.cfg.Timeouts.HalfClose, f.frameSize, &total)
	} else {
		var remote net.Conn
		remote, err = f.dial(dst)
		if err != nil {
			return err
		}
		if f.connected != nil {
			local, err = f.connected(local, remote)
			if err != nil {
				remote.Close()
				return err
			}
		}
		err = s.buffers.Transfer(f.ctx, local, remote, f.counter, f.a.owner.bandwidth, s.cfg.Timeouts.Idle, s.cfg.Timeouts.HalfClose, f.frameSize, block, &total)
	}
	if logging.DebugEnabled() {
		f.log.closed("tcp", total.Upload, total.Download, logging.Reason(err))
	}
	return err
}

func (s *Server) authenticated(addr, identity string, source netip.Addr, network string) (*flow, error) {
	uid, token, found := strings.Cut(identity, "/")
	id, err := strconv.ParseInt(uid, 10, 64)
	if !found || err != nil || token == "" {
		return nil, net.ErrClosed
	}
	return s.begin(s.ctx, addr, source, id, token, nil, network)
}
