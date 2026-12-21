package route

import (
	"context"
	"net"
	"net/netip"

	"mio/common/dialer"
	"mio/option"
	"mio/route/rule"
)

type PacketRoute struct {
	query rule.Query
	table *rule.Table
	bind  netip.Addr
	Proxy option.Outbound
}

func (p *PacketRoute) Allowed(table *rule.Table) bool {
	if p.table != nil && p.table == table {
		return true
	}
	decision := table.Decide(p.query)
	return decision != "reject" && table.Bind(decision) == p.bind && table.Proxy(decision) == p.Proxy
}

func ValidateUDP(ctx context.Context, table *rule.Table, q rule.Query, c net.Conn, out *dialer.Outcome) (PacketRoute, error) {
	out.Decision = table.Decision(q)
	decision := out.Action
	bind := table.Bind(decision)
	var proxy option.Outbound
	if packet, ok := c.(*dialer.ProxyPacket); ok {
		proxy = packet.Outbound
	}
	if ctx.Err() != nil || decision == "reject" || table.Proxy(decision) != proxy || bind.IsValid() && bind != option.Host(c.LocalAddr()) {
		c.Close()
		if ctx.Err() != nil {
			return PacketRoute{}, net.ErrClosed
		}
		out.Stage = "route"
		out.Action = "reject"
		return PacketRoute{}, dialer.ErrRejected
	}
	p := PacketRoute{query: q, bind: bind, Proxy: proxy}
	if !table.Dynamic() {
		p.table = table
	}
	return p, nil
}
