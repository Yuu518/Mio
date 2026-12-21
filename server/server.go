package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/adapter"
	"mio/common/kv"
	"mio/common/listener"
	"mio/common/metrics"
	"mio/common/relay"
	"mio/dns"
	"mio/dns/transport"
	logging "mio/log"
	"mio/option"
	"mio/route/rule"
	"mio/service/accounting"
	"mio/service/panel"
	"mio/service/panel/xboard"
)

type Server struct {
	warnings            logging.WarningLimiter
	managed             map[string]*listener.Port
	started             time.Time
	sampler             metrics.Sampler
	ports               map[string]*listener.Port
	perIP               map[netip.Addr]int
	udpCount            int
	queued              atomic.Int64
	sockets             atomic.Int64
	lookup              adapter.Lookup
	db                  *kv.DB
	cfg                 option.Options
	ctx                 context.Context
	cancel              context.CancelFunc
	closeOnce           sync.Once
	closeDone           chan struct{}
	closeErr            error
	panelErr            error
	control             sync.Mutex
	closed              bool
	current             atomic.Pointer[plan]
	listeners           map[string]net.Listener
	dns                 []*transport.Listener
	resolver            *dns.Resolver
	store               *accounting.Store
	buffers             *relay.Buffers
	mu                  sync.Mutex
	active              map[*session]bool
	devices             panel.DeviceTracker
	handshakes, streams int
	workers             sync.WaitGroup
	failures            chan error
}

func Check(c option.Options, lookup adapter.Lookup) error {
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
	if _, err := build(c, lookup); err != nil {
		return err
	}
	r, err := dns.New(c.DNS)
	if err == nil {
		r.Close()
	}
	return err
}

func newBuffers(c option.Options) (*relay.Buffers, error) {
	return relay.NewBuffers(c.Limits.Streams, int64(c.Limits.Buffers.TCP), int64(c.Limits.Buffers.Idle))
}

func Start(c option.Options, lookup adapter.Lookup) (*Server, error) {
	return StartContext(context.Background(), c, lookup)
}

func StartContext(parent context.Context, c option.Options, lookup adapter.Lookup) (*Server, error) {
	buffers, err := newBuffers(c)
	if err != nil {
		return nil, err
	}
	p, err := build(c, lookup)
	if err != nil {
		return nil, err
	}
	r, err := dns.New(c.DNS)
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
	s := &Server{managed: map[string]*listener.Port{}, started: time.Now(), ports: map[string]*listener.Port{}, perIP: map[netip.Addr]int{}, cfg: c, db: db, lookup: lookup, ctx: ctx, cancel: cancel, store: store, resolver: r, active: make(map[*session]bool), listeners: make(map[string]net.Listener), failures: make(chan error, 1)}
	s.buffers = buffers
	s.closeDone = make(chan struct{})
	s.current.Store(p)
	if err = p.table.Prepare(ctx, db); err == nil {
		err = r.Start(db, c.State.StoreDNS, func() *rule.Table { return s.current.Load().table })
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
	table := p.table
	s.workers.Go(func() { table.Watch(ctx, db) })
	watchCertificates := false
	for _, n := range p.nodes {
		if n.files.Cert != "" {
			watchCertificates = true
			break
		}
	}
	s.workers.Go(func() { s.warnings.Report(s.ctx) })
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
		service := s.panelService()
		cached := service.Restore(client, archive)
		monitorExpiry = monitorExpiry || p.MaxStale > 0
		watchCertificates = watchCertificates || p.TLS != nil && p.TLS.CertFile != ""
		s.workers.Go(func() {
			if err := service.Sync(client, archive, cached); err != nil {
				s.mu.Lock()
				s.panelErr = errors.Join(s.panelErr, fmt.Errorf("panel %s snapshot: %w", p.Name, err))
				s.mu.Unlock()
			}
		})
	}
	if watchCertificates {
		s.workers.Go(s.watchCertificates)
	}
	if monitorExpiry {
		s.workers.Go(s.watchExpiry)
	}
	return s, nil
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
		p.Close()
	}
	for _, p := range s.ports {
		p.Close()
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
	s.warnings.Flush()
	return errors.Join(err, s.panelErr, s.store.Close(), s.resolver.Close(), s.db.Close())
}
