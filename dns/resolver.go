package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"mio/common/kv"
	"mio/dns/transport"
	logging "mio/log"
	"mio/option"
)

type Resolver struct {
	cfg             option.DNS
	servers         []transport.Upstream
	bootstrap       map[string]*Resolver
	cache           *memoryCache
	healthMu        sync.Mutex
	health          []health
	probeDone       chan struct{}
	panel           map[string]*panelResolver
	disk            *persistence
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	flights         map[transport.Question]*flight
	prefetch, stale chan struct{}
	workers         sync.WaitGroup
	started         bool
	once            sync.Once
	closeErr        error
}

func New(cfg option.DNS) (*Resolver, error) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Resolver{cfg: cfg, ctx: ctx, cancel: cancel, flights: make(map[transport.Question]*flight), prefetch: make(chan struct{}, 4), stale: make(chan struct{}, 8)}
	r.health = make([]health, len(cfg.Servers))
	for i, s := range cfg.Servers {
		a, err := r.upstream(s)
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("dns.servers[%d]: %w", i, err)
		}
		r.servers = append(r.servers, a)
	}
	if cfg.Cache.Enabled && len(r.servers) > 0 {
		r.cache = newMemoryCache(cfg)
	}
	return r, nil
}

func (r *Resolver) upstream(s option.DNSServer) (transport.Upstream, error) {
	if err := s.Validate(); err != nil {
		return transport.Upstream{}, err
	}
	if len(s.Resolvers) == 0 {
		return transport.Parse(s.Address)
	}
	servers := slices.Clone(s.Resolvers)
	slices.Sort(servers)
	servers = slices.Compact(servers)
	key := strings.Join(servers, "\x00")
	client := r.bootstrap[key]
	if client == nil {
		var cfg option.DNS
		cfg.Timeout = r.cfg.Timeout
		cfg.Cache.Enabled = true
		cfg.Cache.MaxEntries = 256
		cfg.Cache.NegativeTTL = r.cfg.Cache.NegativeTTL
		for _, address := range servers {
			cfg.Servers = append(cfg.Servers, option.DNSServer{Address: address})
		}
		var err error
		client, err = New(cfg)
		if err != nil {
			return transport.Upstream{}, err
		}
		if r.bootstrap == nil {
			r.bootstrap = make(map[string]*Resolver)
		}
		r.bootstrap[key] = client
	}
	return transport.ParseWithResolver(s.Address, client.Lookup)
}

func (r *Resolver) Start(db *kv.DB, enabled bool) error {
	return r.start(db, enabled, 5*time.Second, 8<<20)
}

func (r *Resolver) start(db *kv.DB, enabled bool, flush time.Duration, pending int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started || r.ctx.Err() != nil {
		return errors.New("resolver already started or closed")
	}
	r.started = true
	if enabled {
		if db == nil || r.cache == nil {
			return errors.New("DNS persistence requires a shared database and cache")
		}
		if flush <= 0 || pending <= 0 {
			return errors.New("invalid DNS storage settings")
		}
		d := newPersistence(db, r.cfg.Servers, pending)
		r.cache.disk = d
		d.cache = r.cache
		if err := d.restore(r); err != nil {
			return err
		}
		r.disk = d
		r.workers.Go(func() { d.run(r.ctx, flush) })
	} else if db != nil {
		r.workers.Go(func() { clearCache(r.ctx, db) })
	}
	return nil
}

func (r *Resolver) Close() error {
	r.once.Do(func() {
		r.mu.Lock()
		r.cancel()
		r.mu.Unlock()
		r.closePanel()
		r.workers.Wait()
		if r.disk != nil {
			r.closeErr = r.disk.flush()
		}
		if r.cache != nil {
			r.cache.Close()
		}
		for _, client := range r.bootstrap {
			client.Close()
		}
		for _, s := range r.servers {
			s.Close()
		}
	})
	return r.closeErr
}

func dnsEvent(ctx context.Context, id logging.ID, key transport.Question, event string, fields ...slog.Attr) {
	if !logging.DebugEnabled() {
		return
	}
	fields = append(fields, slog.String("domain", logging.Domain(key.Name)), slog.String("type", key.TypeName()))
	if id != 0 {
		fields = append(fields, slog.String("query", "q"+id.String()))
	}
	logging.FromContext(ctx).Debug("dns."+event, fields...)
}

func (r *Resolver) Lookup(ctx context.Context, host string, ipv6 bool) ([]netip.Addr, error) {
	if len(r.servers) == 0 {
		r.mu.Lock()
		if err := r.ctx.Err(); err != nil {
			r.mu.Unlock()
			return nil, err
		}
		r.workers.Add(1)
		r.mu.Unlock()
		defer r.workers.Done()
		network := "ip4"
		if ipv6 {
			network = "ip6"
		}
		ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		defer cancel()
		stop := context.AfterFunc(r.ctx, cancel)
		defer stop()
		start := time.Now()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
		if logging.DebugEnabled() {
			fields := []slog.Attr{slog.String("resolver", "system"), slog.String("cache", "bypass"), slog.Int64("duration_ms", time.Since(start).Milliseconds())}
			if err != nil {
				fields = append(fields, slog.String("reason", logging.Reason(err)))
			} else {
				fields = append(fields, slog.Any("ips", ips))
			}
			dnsEvent(ctx, logging.NextID(), transport.Address(host, ipv6).Key(), "result", fields...)
		}
		return ips, err
	}
	return r.lookup(ctx, host, ipv6, nil)
}

func (r *Resolver) LookupBatches(ctx context.Context, host string, ipv6 bool, emit func([]netip.Addr)) error {
	if len(r.servers) < 2 {
		ips, err := r.Lookup(ctx, host, ipv6)
		if len(ips) > 0 {
			emit(ips)
		}
		return err
	}
	_, err := r.lookup(ctx, host, ipv6, emit)
	return err
}

func (r *Resolver) lookup(ctx context.Context, host string, ipv6 bool, emit func([]netip.Addr)) ([]netip.Addr, error) {
	deadline := time.Now().Add(r.cfg.Timeout)
	q := transport.Address(host, ipv6)
	var chain []string
	for {
		publish := emit
		if len(chain) > 0 {
			publish = nil
		}
		m, err := r.query(ctx, q, publish)
		if err != nil {
			return nil, err
		}
		if len(chain) == 0 && m.Kind() != transport.Incomplete {
			return m.IPs(host, ipv6), nil
		}
		if len(chain) == 0 {
			chain = append(chain, q.Key().Name)
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadlineCause(ctx, deadline, errQueryTimeout)
			defer cancel()
		}
		for _, target := range m.Aliases() {
			if len(chain) > 16 || slices.Contains(chain, target) {
				return nil, errors.New("invalid DNS alias chain")
			}
			chain = append(chain, target)
		}
		if m.Kind() != transport.Incomplete {
			ips := m.IPs(q.Key().Name, ipv6)
			if emit != nil && len(ips) > 0 {
				emit(ips)
			}
			return ips, nil
		}
		q = transport.Address(chain[len(chain)-1], ipv6)
	}
}
