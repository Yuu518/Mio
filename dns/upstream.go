package dns

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"mio/dns/transport"
	logging "mio/log"
)

const (
	failureThreshold = 3
	initialCooldown  = 5 * time.Second
	maxCooldown      = time.Minute
)

type health struct {
	failures   int
	cooldown   time.Duration
	until      time.Time
	probing    bool
	generation uint64
}

type selection struct {
	index      int
	generation uint64
	probe      bool
}

func (r *Resolver) selectServers(tried []bool) ([]selection, <-chan struct{}) {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	now := time.Now()
	var selected, cooling []selection
	for i := range r.health {
		h := &r.health[i]
		if tried[i] || h.probing {
			continue
		}
		s := selection{i, h.generation, !h.until.IsZero()}
		if now.Before(h.until) {
			cooling = append(cooling, s)
		} else {
			selected = append(selected, s)
		}
	}
	if len(selected) == 0 {
		selected = cooling
	}
	if len(selected) == 0 {
		if r.probeDone == nil {
			r.probeDone = make(chan struct{})
		}
		return nil, r.probeDone
	}
	for _, s := range selected {
		r.health[s.index].probing = s.probe
	}
	return selected, nil
}

var errQueryTimeout = errors.New("DNS query timeout")

func (r *Resolver) observe(s selection, ctx context.Context, err error) {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	h := &r.health[s.index]
	if h.generation != s.generation || h.probing != s.probe {
		return
	}
	if h.probing && r.probeDone != nil {
		close(r.probeDone)
		r.probeDone = nil
	}
	h.probing = false
	if err == nil {
		if s.probe {
			slog.Debug("dns.recovered", "server", s.index)
		}
		*h = health{generation: h.generation + 1}
		return
	}
	if ctx.Err() != nil && context.Cause(ctx) != errQueryTimeout {
		return
	}
	h.failures++
	if !s.probe && h.failures < failureThreshold {
		return
	}
	h.cooldown = min(maxCooldown, max(initialCooldown, h.cooldown*2))
	h.until = time.Now().Add(h.cooldown)
	h.generation++
	slog.Debug("dns.cooldown", "server", s.index, "failures", h.failures, "duration", h.cooldown)
}

type publisher func(*transport.Message) bool

func (r *Resolver) resolve(ctx context.Context, q *transport.Message, id logging.ID, publish publisher) (*transport.Message, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, r.cfg.Timeout, errQueryTimeout)
	defer cancel()
	tried := make([]bool, len(r.servers))
	remaining := len(tried)
	var failure error
	for remaining > 0 && ctx.Err() == nil {
		servers, ready := r.selectServers(tried)
		if ready != nil {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ready:
				continue
			}
		}
		attempt := ctx
		if remaining == len(tried) && len(servers) < remaining {
			deadline, _ := ctx.Deadline()
			var stop context.CancelFunc
			attempt, stop = context.WithTimeoutCause(ctx, time.Until(deadline)*2/3, errQueryTimeout)
			defer stop()
		}
		for _, s := range servers {
			tried[s.index] = true
		}
		remaining -= len(servers)
		answer, err := r.queryServers(attempt, servers, q, id, publish)
		if answer != nil {
			return answer, nil
		}
		if failure == nil || logging.Reason(err) == "timeout" {
			failure = err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if failure != nil {
		return nil, failure
	}
	return nil, errors.New("DNS upstream query failed")
}

func (r *Resolver) queryServers(ctx context.Context, servers []selection, q *transport.Message, id logging.ID, publish publisher) (*transport.Message, error) {
	type result struct {
		answer *transport.Message
		err    error
	}
	results := make(chan result, len(servers))
	for _, s := range servers {
		r.workers.Go(func() {
			server := r.servers[s.index]
			var reuse *atomic.Int32
			if logging.DebugEnabled() {
				reuse = new(atomic.Int32)
				server = server.OnConnection(func(reused bool) {
					if reused {
						reuse.Store(2)
					} else {
						reuse.Store(1)
					}
				})
			}
			at := time.Now()
			m, err := server.Exchange(ctx, q)
			r.observe(s, ctx, err)
			if logging.DebugEnabled() {
				fields := []slog.Attr{slog.Int("server", s.index), slog.String("transport", server.Transport()), slog.Int64("duration_ms", time.Since(at).Milliseconds())}
				if reuse != nil && reuse.Load() != 0 {
					fields = append(fields, slog.Bool("reused", reuse.Load() == 2))
				}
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
	var failure error
	var answer *transport.Message
	var best transport.Kind
	for range servers {
		select {
		case <-ctx.Done():
			if answer != nil {
				return answer, nil
			}
			return nil, ctx.Err()
		case res := <-results:
			m := res.answer
			if m == nil {
				if failure == nil || logging.Reason(res.err) == "timeout" {
					failure = res.err
				}
				continue
			}
			kind := m.Kind()
			if kind > best {
				best = kind
				answer = m
			}
			if kind == transport.Positive && (publish == nil || !publish(m)) {
				return answer, nil
			}
		}
	}
	if answer != nil {
		return answer, nil
	}
	return nil, failure
}
