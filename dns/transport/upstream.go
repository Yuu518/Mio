package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"mio/option"
)

type Upstream struct {
	scheme, addr, serverName, uri string
	web                           *http.Client
	close                         func()
	reuse                         func(bool)
	tcp                           *tcpPool
	udp                           *udpClient
	quic                          *quicClient
}

func Parse(s string) (Upstream, error) {
	return ParseWithResolver(s, nil)
}

func ParseWithResolver(s string, lookup Lookup) (Upstream, error) {
	u, addr, err := option.ParseDNSAddress(s)
	if err != nil {
		return Upstream{}, err
	}
	a := Upstream{scheme: u.Scheme, addr: addr, serverName: u.Hostname(), close: func() {}}
	if u.Scheme == "https" || u.Scheme == "h3" {
		a.web = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if u.Scheme == "h3" {
			h := &http3.Transport{}
			if lookup != nil {
				h.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
					return dialResolved(ctx, lookup, addr, func(ctx context.Context, target string) (*quic.Conn, error) {
						return quic.DialAddr(ctx, target, tlsCfg, cfg)
					}, closeQUIC)
				}
			}
			a.web.Transport = h
			a.close = func() { h.Close() }
		} else {
			t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: time.Minute}
			if lookup != nil {
				t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialNetwork(ctx, lookup, network, addr)
				}
			}
			a.web.Transport = t
			a.close = t.CloseIdleConnections
		}
		u.Scheme = "https"
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		a.uri = u.String()
	}
	switch u.Scheme {
	case "udp", "tcp", "tls":
		a.tcp = newTCP(a.addr, a.serverName, u.Scheme == "tls")
		a.tcp.lookup = lookup
		a.close = a.tcp.close
		if u.Scheme == "udp" {
			a.udp = &udpClient{addr: a.addr, lookup: lookup}
			a.close = func() { a.udp.close(); a.tcp.close() }
		}
	case "quic":
		a.quic = newQUIC(a.addr, a.serverName)
		a.quic.lookup = lookup
		a.close = a.quic.close
	}
	return a, nil
}

func (a Upstream) OnConnection(report func(bool)) Upstream {
	a.reuse = report
	return a
}

func (a Upstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if a.web != nil {
		return a.httpExchange(ctx, q)
	}
	if a.quic != nil {
		return a.quic.exchange(ctx, q, a.reuse)
	}
	if a.udp != nil {
		m, err := a.udp.exchange(ctx, q, a.reuse)
		if err != nil || !m.Truncated {
			return m, err
		}
	}
	return a.tcp.exchange(ctx, q, a.reuse)
}

func (a Upstream) Transport() string { return a.scheme }

func (a Upstream) Close() { a.close() }
