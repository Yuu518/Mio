package route

import (
	"context"
	"net"
	"net/netip"
	"strconv"

	"mio/adapter"
	"mio/common/dialer"
	"mio/dns"
	"mio/option"
	"mio/route/rule"
)

func Target(address string) (adapter.Destination, error) {
	if ip, err := netip.ParseAddrPort(address); err == nil && ip.Port() != 0 && ip.Addr().Zone() == "" {
		return adapter.Destination{IP: ip.Addr().Unmap(), Port: ip.Port()}, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || !option.ValidDomain(host) {
		return adapter.Destination{}, dialer.ErrRejected
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return adapter.Destination{}, dialer.ErrRejected
	}
	return adapter.Destination{Domain: host, Port: uint16(p)}, nil
}

func (r *Router) Dial(ctx context.Context, d dialer.Dialer, resolver *dns.Resolver, table *rule.Table, query rule.Query) (net.Conn, dialer.Outcome, error) {
	d.Clients = r.Clients
	if query.Domain != "" {
		for _, rule := range r.dns {
			if rule.match.Decide(query) == "direct" {
				client, release, err := resolver.Panel(rule.server)
				if err != nil {
					return nil, dialer.Outcome{Stage: "dns"}, err
				}
				defer release()
				d.Resolver = client
				break
			}
		}
	}
	return d.DialResult(ctx, table, query)
}
