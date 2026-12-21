package dns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/dns/transport"
	"mio/option"
	"mio/test/testdns"
)

func TestFanoutAndCache(t *testing.T) {
	var requests atomic.Int32
	both := make(chan struct{})
	var cfg option.DNS
	for i := range 2 {
		cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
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
		})})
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
		a, e := transport.Parse(s)
		if e != nil {
			t.Error(e)
		} else {
			a.Close()
		}
	}
	for _, s := range []string{"https://", "127.0.0.1", "udp://localhost:0", "tls://a/path", "unknown://example.com"} {
		if _, e := transport.Parse(s); e == nil {
			t.Error(s)
		}
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := &Resolver{cfg: option.DNS{Timeout: time.Second}}
	if _, e := r.exchange(ctx, transport.Address("example.", false)); e == nil {
		t.Fatal("canceled query accepted")
	}
}

func TestAliasSelection(t *testing.T) {
	var queries atomic.Int32
	cfg := settings(t, func(name string, typ uint16) testdns.Reply {
		queries.Add(1)
		switch name {
		case "first.example.":
			return testdns.Reply{Alias: "alias.example"}
		case "loop.example.":
			return testdns.Reply{Alias: "loop2.example"}
		case "loop2.example.":
			return testdns.Reply{Alias: "loop.example"}
		case "empty.example.":
			return testdns.Reply{Alias: "missing.example", TTL: 50}
		default:
			return testdns.Reply{Address: "192.0.2.10", TTL: 60}
		}
	})
	r := openTest(t, cfg)
	if ip := lookup(t, r, "first.example"); ip != "192.0.2.10" || queries.Load() != 2 {
		t.Fatal(ip, queries.Load())
	}
	if _, err := r.Lookup(t.Context(), "loop.example", false); err == nil {
		t.Fatal("alias loop accepted")
	}
	m, err := r.exchange(t.Context(), transport.Address("empty.example", false))
	check(t, err)
	if m.Positive() || m.TTL(0) != 0 || m.TTL(10*time.Second) != 10*time.Second || m.StaleAllowed() {
		t.Fatal("incorrect negative response")
	}
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
		time.Sleep(20 * time.Millisecond)
		return testdns.Reply{Address: "192.0.2.11", TTL: 60}
	})})
	r = openTest(t, cfg)
	if ip := lookup(t, r, "first.example"); ip != "192.0.2.11" {
		t.Fatal(ip)
	}
}

func TestBatchSubscribers(t *testing.T) {
	var hits atomic.Int32
	wait := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		hits.Add(1)
		return testdns.Reply{Address: "192.0.2.1", TTL: 60}
	})
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
		hits.Add(1)
		select {
		case <-wait:
		case <-time.After(3 * time.Second):
		}
		return testdns.Reply{Address: "192.0.2.2", TTL: 60}
	})})
	r := openTest(t, cfg)
	name := "shared.example"
	first := make(chan string, 2)
	done := make(chan error, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		done <- r.LookupBatches(ctx, name, false, func(addrs []netip.Addr) { first <- addrs[0].String() })
	}()
	if <-first != "192.0.2.1" {
		t.Fatal("missing first address")
	}
	var got []string
	go func() {
		done <- r.LookupBatches(t.Context(), name, false, func(addrs []netip.Addr) {
			got = append(got, addrs[0].String())
			if len(got) == 1 {
				first <- got[0]
			}
		})
	}()
	if <-first != "192.0.2.1" {
		t.Fatal("missing replay")
	}
	if ip := lookup(t, r, name); ip != "192.0.2.1" {
		t.Fatal(ip)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(wait)
	check(t, <-done)
	want := []string{"192.0.2.1", "192.0.2.2"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	got = nil
	check(t, r.LookupBatches(t.Context(), name, false, func(addrs []netip.Addr) {
		for _, ip := range addrs {
			got = append(got, ip.String())
		}
	}))
	if !slices.Equal(got, want) || hits.Load() != 2 {
		t.Fatal(got, hits.Load())
	}
	m, err := r.exchange(t.Context(), transport.Address(name, false))
	check(t, err)
	if m.Answers() != 1 {
		t.Fatal("listener response merged")
	}
}

func TestUpstreamCooldown(t *testing.T) {
	var calls atomic.Int32
	cfg := settings(t, func(string, uint16) testdns.Reply {
		switch calls.Add(1) {
		case 3:
			return testdns.Reply{}
		case 7:
			return testdns.Reply{Address: "192.0.2.5", TTL: 60}
		default:
			return testdns.Reply{Code: testdns.Failure}
		}
	})
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply { return testdns.Reply{Code: testdns.NXDomain} })})
	r := openTest(t, cfg)
	for i, want := range []int32{1, 2, 3, 4, 5, 6, 6} {
		if ip := lookup(t, r, "cooldown.example"); ip != "" || calls.Load() != want {
			t.Fatal(i, ip, calls.Load())
		}
	}
	r.healthMu.Lock()
	h := r.health[0]
	r.health[0].until = time.Now().Add(-time.Second)
	r.healthMu.Unlock()
	if h.failures != 3 || h.cooldown != 5*time.Second {
		t.Fatal(h)
	}
	if ip := lookup(t, r, "cooldown.example"); ip != "192.0.2.5" {
		t.Fatal(ip)
	}
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	if r.health[0].failures != 0 || r.health[0].probing || !r.health[0].until.IsZero() || r.health[1].failures != 0 {
		t.Fatal(r.health)
	}
}

func TestUpstreamFallback(t *testing.T) {
	var active, probes atomic.Int32
	both := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		active.Add(1)
		return testdns.Reply{Code: testdns.Failure}
	})
	for i := range 2 {
		cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
			if active.Load() != 1 {
				t.Error("unexpected fallback order")
			}
			if probes.Add(1) == 2 {
				close(both)
			}
			select {
			case <-both:
			case <-time.After(time.Second):
				t.Error("cooling upstreams queried sequentially")
			}
			if i == 0 {
				return testdns.Reply{Code: testdns.Failure}
			}
			return testdns.Reply{Address: "192.0.2.9"}
		})})
	}
	cfg.Timeout = 3 * time.Second
	r := openTest(t, cfg)
	for i := 1; i < 3; i++ {
		r.health[i].until = time.Now().Add(time.Minute)
	}
	start := time.Now()
	if ip := lookup(t, r, "fallback.example"); ip != "192.0.2.9" || probes.Load() != 2 || active.Load() != 1 || time.Since(start) >= time.Second {
		t.Fatal(ip, probes.Load(), active.Load(), time.Since(start))
	}
}

func TestAllUpstreamsCooling(t *testing.T) {
	var calls atomic.Int32
	fail := func(string, uint16) testdns.Reply {
		calls.Add(1)
		return testdns.Reply{Code: testdns.Failure}
	}
	cfg := settings(t, fail)
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, fail)})
	r := openTest(t, cfg)
	for i, seconds := range []int{0, 0, 5, 10, 20, 40, 60, 60} {
		if _, err := r.Lookup(t.Context(), "failed.example", false); err == nil || int(calls.Load()) != (i+1)*2 {
			t.Fatal(i, calls.Load(), err)
		}
		for _, h := range r.health {
			if h.cooldown != time.Duration(seconds)*time.Second || h.probing {
				t.Fatal(i, h)
			}
		}
	}
}

func TestTimeoutLeavesRoomForFallback(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	cfg := settings(t, func(string, uint16) testdns.Reply {
		<-hold
		return testdns.Reply{}
	})
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
		return testdns.Reply{Address: "192.0.2.10"}
	})})
	cfg.Timeout = 450 * time.Millisecond
	r := openTest(t, cfg)
	r.health[1].until = time.Now().Add(time.Minute)
	start := time.Now()
	if ip := lookup(t, r, "timeout.example"); ip != "192.0.2.10" || time.Since(start) >= cfg.Timeout {
		t.Fatal(ip, time.Since(start))
	}
	waitFor(t, func() bool {
		r.healthMu.Lock()
		defer r.healthMu.Unlock()
		return r.health[0].failures == 1 && r.health[1].until.IsZero()
	})
}

func TestPanelResolverLifetime(t *testing.T) {
	var hits atomic.Int32
	cfg := settings(t, func(string, uint16) testdns.Reply { hits.Add(1); return testdns.Reply{Address: "192.0.2.12", TTL: 60} })
	r := openTest(t, cfg)
	client, release, err := r.Panel(cfg.Servers[0].Address)
	check(t, err)
	lookup(t, client, "panel.example")
	release()
	next, release, err := r.Panel(cfg.Servers[0].Address)
	check(t, err)
	defer release()
	lookup(t, next, "panel.example")
	if client != next || hits.Load() != 2 {
		t.Fatal("expected shared transport without caching")
	}
	check(t, r.Close())
	if _, err = client.Lookup(t.Context(), "panel.example", false); err == nil {
		t.Fatal("panel client still open")
	}
}

func TestNegativeAnswerWaitsForTimeout(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	cfg := settings(t, func(string, uint16) testdns.Reply { return testdns.Reply{Code: testdns.NXDomain, TTL: 30} })
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
		<-hold
		return testdns.Reply{Address: "192.0.2.20"}
	})})
	cfg.Timeout = 250 * time.Millisecond
	r := openTest(t, cfg)
	start := time.Now()
	if ip := lookup(t, r, "missing.example"); ip != "" || time.Since(start) < cfg.Timeout/2 {
		t.Fatal(ip, time.Since(start))
	}
}

func TestCancelledRecoveryProbe(t *testing.T) {
	started := make(chan struct{})
	hold := make(chan struct{})
	defer close(hold)
	cfg := settings(t, func(string, uint16) testdns.Reply {
		close(started)
		<-hold
		return testdns.Reply{Code: testdns.Failure}
	})
	cfg.Servers = append(cfg.Servers, option.DNSServer{Address: testdns.Serve(t, func(string, uint16) testdns.Reply {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Error("missing recovery probe")
		}
		return testdns.Reply{Address: "192.0.2.15"}
	})})
	r := openTest(t, cfg)
	before := health{failures: 3, cooldown: 5 * time.Second, until: time.Now().Add(-time.Second)}
	r.health[0] = before
	if ip := lookup(t, r, "cancel.example"); ip != "192.0.2.15" {
		t.Fatal(ip)
	}
	waitFor(t, func() bool {
		r.healthMu.Lock()
		defer r.healthMu.Unlock()
		return !r.health[0].probing
	})
	if r.health[0] != before {
		t.Fatal(r.health[0])
	}
}

func TestSingleRecoveryProbe(t *testing.T) {
	var calls atomic.Int32
	first := make(chan struct{})
	release := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		if calls.Add(1) == 1 {
			close(first)
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
		}
		return testdns.Reply{Address: "192.0.2.11"}
	})
	r := openTest(t, cfg)
	r.health[0].until = time.Now().Add(-time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() { _, err := r.Lookup(ctx, "one.example", false); done <- err }()
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { _, err := r.Lookup(ctx, "two.example", false); done <- err }()
	waitFor(t, func() bool { r.healthMu.Lock(); defer r.healthMu.Unlock(); return r.probeDone != nil })
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
	close(release)
	check(t, <-done)
	check(t, <-done)
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestUpstreamResolvers(t *testing.T) {
	var calls, requests atomic.Int32
	bootstrap := testdns.Serve(t, func(name string, typ uint16) testdns.Reply {
		if name != "resolver.invalid." {
			t.Errorf("unexpected bootstrap question %s", name)
		}
		if typ == testdns.A {
			calls.Add(1)
			return testdns.Reply{Address: "127.0.0.1", TTL: 60}
		}
		return testdns.Reply{TTL: 30}
	})
	var cfg option.DNS
	cfg.Timeout = 2 * time.Second
	for range 2 {
		addr := testdns.Serve(t, func(name string, typ uint16) testdns.Reply {
			if name != "site.example." {
				t.Errorf("unexpected upstream question %s", name)
			}
			requests.Add(1)
			return testdns.Reply{Address: "192.0.2.24", TTL: 60}
		})
		cfg.Servers = append(cfg.Servers, option.DNSServer{Address: strings.Replace(addr, "127.0.0.1", "resolver.invalid", 1), Resolvers: []string{bootstrap}})
	}
	r := openTest(t, cfg)
	if len(r.bootstrap) != 1 {
		t.Fatal("expected a shared bootstrap resolver")
	}
	for range 2 {
		for _, s := range r.servers {
			ctx, cancel := context.WithTimeout(t.Context(), cfg.Timeout)
			m, err := s.Exchange(ctx, transport.Address("site.example", false))
			cancel()
			check(t, err)
			if !m.Positive() {
				t.Fatal(m)
			}
		}
	}
	if calls.Load() != 1 || requests.Load() != 4 {
		t.Fatal(calls.Load(), requests.Load())
	}
	if ip := lookup(t, r, "site.example"); ip != "192.0.2.24" {
		t.Fatal(ip)
	}
	check(t, r.Close())
	for _, b := range r.bootstrap {
		if _, err := b.Lookup(t.Context(), "resolver.invalid", false); err == nil {
			t.Fatal("bootstrap resolver not closed")
		}
	}
}

func TestExplicitResolversNeverUseSystem(t *testing.T) {
	var hits atomic.Int32
	target := testdns.Serve(t, func(string, uint16) testdns.Reply { hits.Add(1); return testdns.Reply{Address: "192.0.2.10"} })
	addr := strings.Replace(target, "127.0.0.1", "localhost", 1)
	bootstrap := testdns.Serve(t, func(string, uint16) testdns.Reply { return testdns.Reply{Code: testdns.NXDomain} })
	var cfg option.DNS
	cfg.Timeout = time.Second
	cfg.Servers = []option.DNSServer{{Address: addr, Resolvers: []string{bootstrap}}}
	r := openTest(t, cfg)
	if _, err := r.Lookup(t.Context(), "site.example", false); err == nil || hits.Load() != 0 {
		t.Fatal("unexpected system fallback", err, hits.Load())
	}
	if newPersistence(nil, cfg.Servers, 1).scope == newPersistence(nil, []option.DNSServer{{Address: addr}}, 1).scope {
		t.Fatal("resolver change did not invalidate disk cache")
	}
}
