package resolver

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter/dnswire"
	"mio/adapter/dnswire/testdns"
	"mio/config"
)

func TestFanoutAndCache(t *testing.T) {
	var requests atomic.Int32
	both := make(chan struct{})
	var cfg config.DNS
	for i := range 2 {
		cfg.Servers = append(cfg.Servers, testdns.Serve(t, func(string, uint16) testdns.Reply {
			if requests.Add(1) == 2 {
				close(both)
			}
			select {
			case <-both:
			case <-time.After(time.Second):
				t.Error("upstreams queried sequentially")
			}
			if i == 0 {
				return testdns.Reply{Code: testdns.NXDomain}
			}
			return testdns.Reply{TTL: 60, Address: "192.0.2.7"}
		}))
	}
	cfg.Timeout = 2 * time.Second
	cfg.Cache.Enabled = true
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"host.example", "HOST.example"} {
		ip, err := r.Lookup(t.Context(), name, false)
		if err != nil || len(ip) != 1 || ip[0].String() != "192.0.2.7" {
			t.Fatal(ip, err)
		}
	}
	if requests.Load() != 2 {
		t.Fatal("missing cache hit", requests.Load())
	}
}

func TestSchemes(t *testing.T) {
	for _, s := range []string{"https://1.1.1.1/dns-query", "h3://1.1.1.1/dns-query", "quic://1.1.1.1", "tls://[::1]", "tcp://127.0.0.1", "udp://127.0.0.1:53"} {
		a, e := dnswire.Parse(s)
		if e != nil {
			t.Error(e)
		} else {
			a.Close()
		}
	}
	for _, s := range []string{"https://", "127.0.0.1", "udp://localhost:0", "tls://a/path", "unknown://example.com"} {
		if _, e := dnswire.Parse(s); e == nil {
			t.Error(s)
		}
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := &Resolver{cfg: config.DNS{Timeout: time.Second}}
	if _, e := r.exchange(ctx, dnswire.Address("example.", false)); e == nil {
		t.Fatal("canceled query accepted")
	}
}
