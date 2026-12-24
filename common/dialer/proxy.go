package dialer

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"time"

	logging "mio/log"
	"mio/option"
	"mio/route/rule"
)

type ProxyPacket struct {
	net.Conn
	Outbound    option.Outbound
	destination netip.AddrPort
}

func (p *ProxyPacket) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(p.destination) }

func (d Dialer) proxy(ctx context.Context, t *rule.Table, o option.Outbound, network string, dst netip.AddrPort) (net.Conn, error) {
	client := d.Clients[o.Name]
	if client == nil {
		return nil, logging.NewError("missing_outbound", "outbound unavailable")
	}
	open := client.TCP
	if network == "tcp" && d.EarlyData && client.EarlyTCP != nil {
		open = client.EarlyTCP
	}
	d.proxied = true
	if network == "udp" {
		open = client.UDP
		d.Connect = nil
		if client.NativeUDP {
			d.Connect = ConnectUDP
		}
	}
	if open == nil {
		return nil, logging.NewError("missing_outbound", "outbound unavailable")
	}
	p := o.Proxy
	q := rule.Query{Port: p.Port, Network: "tcp"}
	if network == "udp" && client.NativeUDP {
		q.Network = "udp"
	}
	if ip, err := netip.ParseAddr(p.Host); err == nil {
		q.IP = ip
	} else {
		q.Domain = p.Host
	}
	raw, err := d.Dial(ctx, t.Endpoint(o.Bind), q)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	conn := raw
	if p.TLS {
		secure := tls.Client(raw, &tls.Config{ServerName: p.ServerName, MinVersion: tls.VersionTLS12})
		err = secure.HandshakeContext(ctx)
		conn = secure
	}
	if err == nil {
		conn, err = open(conn, dst)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	if network == "udp" {
		return &ProxyPacket{conn, o, dst}, nil
	}
	return conn, nil
}
