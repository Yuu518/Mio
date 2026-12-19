package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/dnswire"
	"mio/adapter/h2"
	"mio/adapter/kv"
	"mio/adapter/metrics"
	"mio/adapter/ws"
	"mio/config"
	"mio/logging"
	"mio/panel/xboard"
	"mio/protocol"
	"mio/relay"
	"mio/resolver"
	"mio/route"
)

type Server struct {
	logHandler          slog.Handler
	warnings            warningLimiter
	managed             map[string]*port
	started             time.Time
	sampler             metrics.Sampler
	ports               map[string]*port
	perIP               map[netip.Addr]int
	udpCount            int
	queued              atomic.Int64
	sockets             atomic.Int64
	lookup              protocol.Lookup
	stopRules           context.CancelFunc
	db                  *kv.DB
	cfg                 config.Config
	ctx                 context.Context
	cancel              context.CancelFunc
	closeOnce           sync.Once
	closeDone           chan struct{}
	closeErr            error
	panelErr            error
	reload              sync.Mutex
	control             sync.Mutex
	closed              bool
	current             atomic.Pointer[plan]
	listeners           map[string]net.Listener
	dns                 []*dnswire.Listener
	resolver            *resolver.Resolver
	store               *accounting.Store
	buffers             *relay.Buffers
	mu                  sync.Mutex
	active              map[*session]bool
	devices             map[deviceKey]*deviceSet
	handshakes, streams int
	workers             sync.WaitGroup
	failures            chan error
}

type session struct {
	logID      logging.ID
	accepted   time.Time
	claimed    atomic.Bool
	server     *Server
	addr       string
	raw        net.Conn
	cancel     context.CancelFunc
	owner      *user
	devices    *deviceSet
	source     netip.Addr
	sourcePort uint16
	revoked    bool
	deadline   sync.Mutex
	open       int
	id         int64
	jobs       sync.WaitGroup
}

type sessionKey struct{}

func Check(c config.Config, lookup protocol.Lookup) error {
	if _, err := newBuffers(c); err != nil {
		return err
	}
	for _, p := range c.Panels {
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		client, err := xboard.New(p)
		if err != nil {
			return err
		}
		client.Close()
		if _, err := client.Archive(nil); err != nil {
			return err
		}
	}
	if _, err := build(c, nil, lookup); err != nil {
		return err
	}
	r, err := resolver.New(c.DNS)
	if err == nil {
		r.Close()
	}
	return err
}

func newBuffers(c config.Config) (*relay.Buffers, error) {
	return relay.NewBuffers(c.Limits.Streams, int64(c.Limits.Buffers.TCP), int64(c.Limits.Buffers.Idle))
}

func Start(c config.Config, lookup protocol.Lookup) (*Server, error) {
	return StartContext(context.Background(), c, lookup)
}

func StartContext(parent context.Context, c config.Config, lookup protocol.Lookup) (*Server, error) {
	buffers, err := newBuffers(c)
	if err != nil {
		return nil, err
	}
	p, err := build(c, nil, lookup)
	if err != nil {
		return nil, err
	}
	r, err := resolver.New(c.DNS)
	if err != nil {
		return nil, err
	}
	db, err := kv.Open(c.State.Path)
	if err != nil {
		r.Close()
		return nil, err
	}
	store, err := accounting.New(db, c.State.Checkpoint, func(err error) { slog.Error("state.checkpoint_failed", "reason", logging.Reason(err)) })
	if err != nil {
		r.Close()
		db.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Server{managed: map[string]*port{}, started: time.Now(), ports: map[string]*port{}, perIP: map[netip.Addr]int{}, cfg: c, db: db, lookup: lookup, ctx: ctx, cancel: cancel, store: store, resolver: r, active: make(map[*session]bool), listeners: make(map[string]net.Listener), failures: make(chan error, 1)}
	s.logHandler = slog.Default().Handler()
	s.buffers = buffers
	s.closeDone = make(chan struct{})
	s.current.Store(p)
	if err = p.table.Prepare(ctx, db); err == nil {
		err = r.Start(db, c.State.StoreDNS, func() *route.Table { return s.current.Load().table })
	}
	if err == nil {
		err = s.startDNS()
	}
	if err == nil {
		err = s.apply(p)
	}
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	s.watchRules(p.table)
	s.workers.Go(s.reportWarnings)
	monitorExpiry := false
	for _, p := range c.Panels {
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		client, e := xboard.New(p)
		if e != nil {
			return nil, errors.Join(e, s.Close())
		}
		archive, e := client.Archive(db)
		if e != nil {
			client.Close()
			return nil, errors.Join(e, s.Close())
		}
		cached := s.restorePanel(client, archive)
		monitorExpiry = monitorExpiry || p.MaxStale > 0
		s.workers.Go(func() {
			if err := s.syncPanel(client, archive, cached); err != nil {
				s.mu.Lock()
				s.panelErr = errors.Join(s.panelErr, fmt.Errorf("panel %s snapshot: %w", p.Name, err))
				s.mu.Unlock()
			}
		})
	}
	if monitorExpiry {
		s.workers.Go(s.watchExpiry)
	}
	return s, nil
}

func (s *Server) watchRules(table *route.Table) {
	if s.stopRules != nil {
		s.stopRules()
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.stopRules = cancel
	s.workers.Go(func() { table.Watch(ctx, s.db) })
}

func (s *Server) Errors() <-chan error { return s.failures }
func (s *Server) fail(err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		select {
		case s.failures <- err:
		default:
		}
	}
}

func (s *Server) startDNS() error {
	cfg := s.cfg.DNS.Listener
	if !cfg.Enabled {
		return nil
	}
	h := s.resolver.Handler(func() *route.Table { return s.current.Load().table })
	slots := make(chan struct{}, s.cfg.Limits.Handshakes)
	for _, network := range cfg.Network {
		srv, err := dnswire.Listen(s.ctx, network, cfg.Listen, slots, h)
		if err != nil {
			return err
		}
		s.dns = append(s.dns, srv)
		s.workers.Go(func() { s.fail(srv.Wait()) })
	}
	return nil
}

func (s *Server) apply(next *plan) error {
	added, udp, err := s.bind(next)
	if err != nil {
		return err
	}
	if err = s.replaceManaged(next); err != nil {
		for _, ln := range added {
			ln.Close()
		}
		for _, p := range udp {
			p.close()
		}
		return err
	}
	s.mu.Lock()
	for _, n := range next.nodes {
		n.applyRates()
	}
	prev := s.current.Swap(next)
	var revoked []*session
	for a := range s.active {
		n := next.nodes[a.addr]
		if n == nil || prev.nodes[a.addr] == nil || n.name != prev.nodes[a.addr].name || n.protocol != prev.nodes[a.addr].protocol ||
			(a.owner == nil && prev.nodes[a.addr].serve != n.serve) || (a.owner != nil && a.owner != n.users.Get(a.id)) {
			a.revoked = true
			revoked = append(revoked, a)
		}
	}
	s.mu.Unlock()
	for _, n := range next.nodes {
		n.transportLayer.Activate()
	}
	for addr, before := range prev.nodes {
		if after := next.nodes[addr]; (after == nil || after.serve != before.serve) && before.serve.Retire != nil {
			before.serve.Retire()
		}
	}
	for _, a := range revoked {
		a.cancel()
		if a.raw != nil {
			a.raw.Close()
		}
	}
	for addr, p := range s.ports {
		if !next.nodes[addr].needsUDP() {
			p.close()
			delete(s.ports, addr)
		}
	}
	for addr, p := range udp {
		s.ports[addr] = p
		s.workers.Go(func() { s.packets(addr, p) })
	}
	for addr, l := range s.listeners {
		if next.sockets[addr] == "" && !next.nodes[addr].needsTCP() {
			l.Close()
			delete(s.listeners, addr)
		}
	}
	for addr, l := range added {
		s.listeners[addr] = l
		s.workers.Go(func() { s.accept(addr, l) })
	}
	return nil
}

func (s *Server) accept(listen string, ln net.Listener) {
	_, unix := ln.(*net.UnixListener)
	for {
		raw, err := ln.Accept()
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Temporary() {
				select {
				case <-s.ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			s.fail(err)
			return
		}
		s.mu.Lock()
		current := s.current.Load()
		addr := listen
		if unix {
			addr = current.sockets[listen]
		}
		n := current.nodes[addr]
		if !n.needsTCP() || s.ctx.Err() != nil || len(s.active) >= s.cfg.Limits.Connections || s.handshakes >= s.cfg.Limits.Handshakes {
			s.mu.Unlock()
			raw.Close()
			continue
		}
		ctx, cancel := context.WithCancel(s.ctx)
		a := &session{server: s, raw: raw, addr: addr, cancel: cancel, logID: logging.NextID(), accepted: time.Now()}
		if unix {
			a.source = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else {
			a.source = config.Host(raw.RemoteAddr())
		}
		s.active[a] = true
		s.handshakes++
		s.mu.Unlock()
		s.workers.Go(func() { a.process(context.WithValue(ctx, sessionKey{}, a), n) })
	}
}

func (a *session) process(ctx context.Context, n *node) {
	s := a.server
	a.inbound(a.logID, n)
	defer func() {
		a.cancel()
		a.raw.Close()
		s.mu.Lock()
		delete(s.active, a)
		if a.owner == nil {
			s.handshakes--
		} else {
			a.releaseUser()
		}
		s.mu.Unlock()
		a.jobs.Wait()
	}()
	if err := a.raw.SetDeadline(time.Now().Add(s.cfg.Timeouts.Handshake)); err != nil {
		return
	}
	c := a.raw
	if n.transportLayer != nil && !n.transportLayer.Listener() {
		handshake, stop := context.WithTimeout(ctx, s.cfg.Timeouts.Handshake)
		var err error
		c, err = n.transportLayer.Handshake(handshake, c)
		stop()
		if err != nil {
			a.handshakeFailed("transport", err)
			return
		}
	}
	if n.tls != nil {
		server := tls.Server(c, n.tls)
		if err := server.HandshakeContext(ctx); err != nil {
			a.handshakeFailed("tls", err)
			return
		}
		c = server
	}
	if n.transport == "h2" || n.transport == "grpc" {
		opt := h2.Options{Path: n.path, Hosts: n.hosts, Service: n.service, Handshake: s.cfg.Timeouts.Handshake, Idle: s.cfg.Timeouts.Idle}
		opt.Serve(ctx, c, n.serve.TCP)
		return
	}
	if n.transport == "ws" || n.transport == "httpupgrade" {
		var err error
		c, err = ws.Upgrade(ctx, c, n.path, n.host, n.transport == "ws")
		if err != nil {
			a.handshakeFailed("upgrade", err)
			return
		}
	}
	if err := n.serve.TCP(ctx, c); err != nil {
		a.handshakeFailed("protocol", err)
	}
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		go func() {
			s.closeErr = s.shutdown()
			close(s.closeDone)
		}()
	})
	timer := time.NewTimer(s.cfg.Timeouts.Shutdown)
	defer timer.Stop()
	select {
	case <-s.closeDone:
		return s.closeErr
	case <-timer.C:
		return fmt.Errorf("shutdown: %w", context.DeadlineExceeded)
	}
}

func (s *Server) shutdown() error {
	s.control.Lock()
	s.closed = true
	s.control.Unlock()
	s.mu.Lock()
	active := make([]*session, 0, len(s.active))
	for a := range s.active {
		active = append(active, a)
	}
	s.mu.Unlock()
	for _, a := range active {
		a.cancel()
		if a.raw != nil {
			a.raw.Close()
		}
	}
	for _, n := range s.current.Load().nodes {
		if n.serve.Retire != nil {
			n.serve.Retire()
		}
	}
	for _, p := range s.managed {
		p.close()
	}
	for _, p := range s.ports {
		p.close()
	}
	for _, ln := range s.listeners {
		ln.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeouts.Shutdown)
	defer cancel()
	var err error
	for _, srv := range s.dns {
		err = errors.Join(err, srv.ShutdownContext(ctx))
	}
	s.workers.Wait()
	s.warnings.flush()
	return errors.Join(err, s.panelErr, s.store.Close(), s.resolver.Close(), s.db.Close())
}
