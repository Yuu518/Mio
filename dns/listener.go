package dns

import (
	"context"
	"net/netip"

	"mio/dns/transport"
	logging "mio/log"
	"mio/route/rule"
)

func (r *Resolver) Handler(table func() *rule.Table) transport.Handler {
	return func(ctx context.Context, q *transport.Message, source netip.Addr) (*transport.Message, error) {
		query := rule.Query{Domain: q.Key().Name, Source: source}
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
