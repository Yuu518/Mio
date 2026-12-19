package resolver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"mio/adapter/dnswire"
	"mio/adapter/kv"
	"mio/config"
	"mio/expiringmap"
	"mio/logging"
	"mio/route"
)

type Resolver struct {
	cfg             config.DNS
	servers         []dnswire.Upstream
	cache           *expiringmap.Map[dnswire.Question, *record]
	disk            *persistence
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	flights         map[dnswire.Question]*flight
	prefetch, stale chan struct{}
	workers         sync.WaitGroup
	started         bool
	once            sync.Once
	closeErr        error
}

func New(cfg config.DNS) (*Resolver, error) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Resolver{cfg: cfg, ctx: ctx, cancel: cancel, flights: make(map[dnswire.Question]*flight), prefetch: make(chan struct{}, 4), stale: make(chan struct{}, 8)}
	for _, s := range cfg.Servers {
		a, err := dnswire.Parse(s)
		if err != nil {
			r.Close()
			return nil, err
		}
		r.servers = append(r.servers, a)
	}
	if cfg.Cache.Enabled && len(r.servers) > 0 {
		r.cache = expiringmap.New[dnswire.Question, *record]()
	}
	return r, nil
}

func (r *Resolver) Start(db *kv.DB, store config.DNSStore, table func() *route.Table) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started || r.ctx.Err() != nil {
		return errors.New("resolver already started or closed")
	}
	r.started = true
	if store.Enabled {
		if db == nil || r.cache == nil {
			return errors.New("DNS persistence requires a shared database and cache")
		}
		if store.Flush <= 0 || store.Pending <= 0 {
			return errors.New("invalid DNS storage settings")
		}
		d := newPersistence(db, r.cfg.Servers, int64(store.Pending))
		if err := d.restore(r); err != nil {
			return err
		}
		r.disk = d
		r.workers.Go(func() { d.run(r.ctx, store.Flush) })
	} else if db != nil {
		r.workers.Go(func() { clearCache(r.ctx, db) })
	}
	if r.cache != nil && r.cfg.Cache.Prefetch.Enabled && len(r.cfg.Cache.Prefetch.Domains) > 0 {
		r.workers.Go(func() { r.warm(table) })
	}
	return nil
}

func (r *Resolver) Close() error {
	r.once.Do(func() {
		r.mu.Lock()
		r.cancel()
		r.mu.Unlock()
		r.workers.Wait()
		if r.disk != nil {
			r.closeErr = r.disk.flush()
		}
		if r.cache != nil {
			r.cache.Close()
		}
		for _, s := range r.servers {
			s.Close()
		}
	})
	return r.closeErr
}

func dnsEvent(ctx context.Context, id logging.ID, key dnswire.Question, event string, fields ...slog.Attr) {
	if !logging.DebugEnabled() {
		return
	}
	fields = append(fields, slog.String("domain", logging.Domain(key.Name)), slog.String("type", key.TypeName()))
	if id != 0 {
		fields = append(fields, slog.String("query", "q"+id.String()))
	}
	logging.FromContext(ctx).Debug("dns."+event, fields...)
}

func (r *Resolver) resolve(ctx context.Context, q *dnswire.Message, id logging.ID) (*dnswire.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	type result struct {
		answer *dnswire.Message
		err    error
	}
	results := make(chan result, len(r.servers))
	var failure error
	for i, server := range r.servers {
		r.workers.Go(func() {
			start := time.Now()
			m, err := server.Exchange(ctx, q)
			if logging.DebugEnabled() {
				fields := []slog.Attr{slog.Int("server", i), slog.String("transport", server.Transport()), slog.Int64("duration_ms", time.Since(start).Milliseconds())}
				if err != nil {
					fields = append(fields, slog.String("reason", logging.Reason(err)))
				} else {
					fields = append(fields, slog.String("rcode", m.RCode()), slog.Int("answers", m.Answers()))
				}
				dnsEvent(ctx, id, q.Key(), "upstream", fields...)
			}
			results <- result{m, err}
		})
	}
	var answer *dnswire.Message
wait:
	for range r.servers {
		select {
		case <-ctx.Done():
			break wait
		case res := <-results:
			m := res.answer
			if m == nil {
				if failure == nil || logging.Reason(res.err) == "timeout" {
					failure = res.err
				}
				continue
			}
			if m.Positive() {
				return m, nil
			}
			if m.Success() || answer == nil {
				answer = m
			}
		}
	}
	if answer == nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if failure != nil {
			return nil, failure
		}
		return nil, errors.New("DNS upstream query failed")
	}
	return answer, nil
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
			dnsEvent(ctx, logging.NextID(), dnswire.Address(host, ipv6).Key(), "result", fields...)
		}
		return ips, err
	}
	m, err := r.exchange(ctx, dnswire.Address(host, ipv6))
	if err != nil {
		return nil, err
	}
	return m.IPs(host, ipv6), nil
}

func (r *Resolver) Handler(table func() *route.Table) dnswire.Handler {
	return func(ctx context.Context, q *dnswire.Message, source netip.Addr) (*dnswire.Message, error) {
		query := route.Query{Domain: q.Key().Name, Source: source}
		if logging.DebugEnabled() {
			ctx = logging.NextID().Context(ctx)
		}
		if table().Decide(query) == "reject" {
			return nil, nil
		}
		reply, err := r.exchange(ctx, q)
		if err != nil {
			return nil, err
		}
		t := table()
		if t.Decide(query) == "reject" {
			return nil, nil
		}
		for name, ip := range reply.Targets {
			x := query
			x.IP = ip
			if name != "" {
				x.Domain = name
			}
			if t.Decide(x) == "reject" {
				return nil, nil
			}
		}
		return reply, nil
	}
}
