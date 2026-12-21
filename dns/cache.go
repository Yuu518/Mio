package dns

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"time"

	"mio/dns/transport"
	logging "mio/log"
)

type candidate struct {
	ip      netip.Addr
	expires time.Time
}

type response struct {
	reply *transport.Message
	at    time.Time
}

type record struct {
	extra              []candidate
	reply              *transport.Message
	at, expires, until time.Time
	retry              time.Time
}

type flight struct {
	streams int
	changed chan struct{}
	replies []response
	id      logging.ID
	waiters int
	cancel  context.CancelFunc
	done    chan struct{}
	answer  *transport.Message
	err     error
}

func (r *Resolver) entry(answer *transport.Message, at time.Time) *record {
	ttl := answer.TTL(r.cfg.Cache.NegativeTTL)
	if ttl <= 0 {
		return nil
	}
	expires := at.Add(ttl)
	until := expires
	if r.cfg.Cache.Optimistic.Enabled && answer.StaleAllowed() {
		until = expires.Add(r.cfg.Cache.Optimistic.MaxStale)
	}
	return &record{reply: answer, at: at, expires: expires, until: until}
}

func (r *Resolver) store(key transport.Question, answer *transport.Message, replies []response) {
	at := time.Now()
	if len(replies) > 0 {
		at = replies[0].at
	}
	v := r.entry(answer, at)
	if v == nil {
		r.cache.Delete(key)
	} else {
		if len(replies) > 1 {
			seen := make(map[netip.Addr]bool)
			for i, res := range replies {
				until := res.at.Add(res.reply.TTL(0))
				for _, ip := range res.reply.IPs(key.Name, key.TypeName() == "AAAA") {
					if !seen[ip] && i > 0 && time.Now().Before(until) {
						v.extra = append(v.extra, candidate{ip, until})
					}
					seen[ip] = true
				}
			}
		}
		if !r.cache.Set(key, v, v.until) {
			v = nil
		}
	}
	if r.disk != nil {
		r.disk.enqueue(key, v)
	}
}

func (r *Resolver) exchange(ctx context.Context, q *transport.Message) (*transport.Message, error) {
	return r.query(ctx, q, nil)
}

func (r *Resolver) query(ctx context.Context, q *transport.Message, emit func([]netip.Addr)) (answer *transport.Message, err error) {
	var query logging.ID
	var cache string
	if logging.DebugEnabled() {
		start := time.Now()
		defer func() {
			if !logging.DebugEnabled() {
				return
			}
			key := q.Key()
			fields := []slog.Attr{slog.String("cache", cache), slog.Int64("duration_ms", time.Since(start).Milliseconds())}
			if err != nil {
				fields = append(fields, slog.String("reason", logging.Reason(err)))
			} else if answer != nil {
				fields = append(fields, slog.String("rcode", answer.RCode()), slog.Int("answers", answer.Answers()))
				if key.TypeName() == "A" || key.TypeName() == "AAAA" {
					if ips := answer.IPs(key.Name, key.TypeName() == "AAAA"); len(ips) > 0 {
						fields = append(fields, slog.Any("ips", ips))
					}
				}
				if ttl := answer.TTL(r.cfg.Cache.NegativeTTL); ttl > 0 {
					fields = append(fields, slog.Int64("ttl_s", int64(ttl/time.Second)))
				}
			}
			dnsEvent(ctx, query, key, "result", fields...)
		}()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	if err := r.ctx.Err(); err != nil {
		r.mu.Unlock()
		return nil, err
	}
	if r.cache == nil || !q.Cacheable() {
		r.workers.Add(1)
		r.mu.Unlock()
		defer r.workers.Done()
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(r.ctx, cancel)
		defer stop()
		cache = "bypass"
		query = logging.NextID()
		if logging.DebugEnabled() {
			reason := "uncacheable"
			if r.cache == nil {
				reason = "cache_disabled"
			}
			dnsEvent(ctx, query, q.Key(), "query", slog.String("cache", cache), slog.String("reason", reason))
		}
		var publish publisher
		if emit != nil {
			key := q.Key()
			publish = func(m *transport.Message) bool {
				emit(m.IPs(key.Name, key.TypeName() == "AAAA"))
				return child.Err() == nil
			}
		}
		return r.resolve(child, q.Copy(), query, publish)
	}
	key := q.Key()
	if v, ok := r.cache.Get(key); ok {
		now := time.Now()
		stale := !now.Before(v.expires)
		cache = "hit"
		if stale {
			cache = "stale"
		}
		cfg := r.cfg.Cache.Prefetch
		if stale || cfg.Enabled && v.reply.Positive() && v.expires.Sub(now) <= time.Duration(float64(v.expires.Sub(v.at))*cfg.Ratio) {
			r.refresh(key, v, stale, now)
		}
		r.mu.Unlock()
		if emit != nil {
			ips := v.reply.IPs(key.Name, key.TypeName() == "AAAA")
			if len(ips) > 0 {
				emit(ips)
			}
			var extra []netip.Addr
			for _, item := range v.extra {
				if now.Before(item.expires) {
					extra = append(extra, item.ip)
				}
			}
			if len(extra) > 0 {
				emit(extra)
			}
		}
		return v.reply.For(q, now.Sub(v.at), stale), nil
	}
	f := r.flights[key]
	if f == nil {
		cache = "miss"
		f = r.launch(key, nil, 0, logging.FromContext(ctx))
	} else {
		cache = "shared"
	}
	query = f.id
	f.waiters++
	if emit != nil {
		f.streams++
	}
	r.mu.Unlock()
	if logging.DebugEnabled() {
		dnsEvent(ctx, query, key, "query", slog.String("cache", cache))
	}
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		f.waiters--
		if emit != nil {
			f.streams--
		}
		if f.waiters == 0 && f.cancel != nil && r.flights[key] == f {
			if len(f.replies) > 0 {
				r.store(key, f.replies[0].reply, f.replies)
			}
			delete(r.flights, key)
			f.cancel()
		}
	}()
	for i := 0; ; {
		r.mu.Lock()
		if i < len(f.replies) {
			res := f.replies[i]
			i++
			r.mu.Unlock()
			age := time.Since(res.at)
			if emit == nil {
				return res.reply.For(q, age, false), nil
			}
			if ttl := res.reply.TTL(0); ttl == 0 || age < ttl {
				emit(res.reply.IPs(key.Name, key.TypeName() == "AAAA"))
			}
			continue
		}
		changed := f.changed
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
			continue
		case <-f.done:
			if f.err != nil {
				return nil, f.err
			}
			if i < len(f.replies) {
				continue
			}
			if emit != nil && i == 0 && f.answer.Positive() {
				emit(f.answer.IPs(key.Name, key.TypeName() == "AAAA"))
			}
			return f.answer.For(q, 0, false), nil
		}
	}
}

func (r *Resolver) refresh(key transport.Question, v *record, stale bool, now time.Time) {
	if r.flights[key] != nil || now.Before(v.retry) {
		return
	}
	slots, retry := r.prefetch, r.cfg.Cache.Prefetch.Retry
	if stale {
		slots, retry = r.stale, r.cfg.Cache.Optimistic.Retry
	}
	select {
	case slots <- struct{}{}:
		v.retry = now.Add(retry)
		delay := time.Duration(0)
		if !stale {
			if jitter := min(r.cfg.Cache.Prefetch.Jitter, v.expires.Sub(now)/2); jitter > 0 {
				delay = rand.N(jitter)
			}
		}
		r.launch(key, slots, delay, 0)
	default:
	}
}

func (r *Resolver) launch(key transport.Question, slots chan struct{}, delay time.Duration, origin logging.ID) *flight {
	f := &flight{changed: make(chan struct{}), done: make(chan struct{}), id: logging.NextID()}
	ctx, cancel := context.WithCancel(r.ctx)
	if origin != 0 {
		ctx = origin.Context(ctx)
	}
	if slots == nil {
		f.cancel = cancel
	}
	r.flights[key] = f
	r.workers.Go(func() {
		defer cancel()
		if slots != nil {
			defer func() { <-slots }()
		}
		if delay > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
		}
		if f.err = ctx.Err(); f.err == nil {
			if slots != nil && logging.DebugEnabled() {
				dnsEvent(ctx, f.id, key, "refresh")
			}
			f.answer, f.err = r.resolve(ctx, key.Request(), f.id, func(m *transport.Message) bool {
				r.mu.Lock()
				defer r.mu.Unlock()
				if f.streams == 0 && len(f.replies) == 0 {
					return false
				}
				f.replies = append(f.replies, response{m, time.Now()})
				close(f.changed)
				f.changed = make(chan struct{})
				return f.streams > 0
			})
		}
		r.mu.Lock()
		if r.flights[key] == f {
			if f.err == nil {
				r.store(key, f.answer, f.replies)
			}
			delete(r.flights, key)
		}
		close(f.done)
		r.mu.Unlock()
	})
	return f
}
