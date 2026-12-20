package dialer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"mio/config"
	"mio/logging"
	"mio/route"
)

type answers func(context.Context, bool) []netip.Addr

func (a answers) Lookup(ctx context.Context, _ string, v6 bool) ([]netip.Addr, error) {
	return a(ctx, v6), nil
}

func policy(t *testing.T) *route.Table {
	var c config.Config
	c.Route.Final = "direct"
	c.Route.Rules = []config.Rule{{IP: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Action: "reject"}}
	r, e := route.New(c)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestRaceBothFamiliesAndLateSuccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	a := netip.MustParseAddr("192.0.2.2")
	b := netip.MustParseAddr("192.0.2.3")
	v6 := netip.MustParseAddr("2001:db8::1")
	first := make(chan struct{}, 2)
	done := make(chan net.Conn, 2)
	var started atomic.Int64
	var sockets atomic.Int64
	d := Dialer{Timeout: 2 * time.Second, Concurrent: true, Sockets: &sockets, SocketLimit: 3}
	d.Resolver = answers(func(ctx context.Context, six bool) []netip.Addr {
		if six {
			for range 2 {
				select {
				case <-first:
				case <-ctx.Done():
					return nil
				}
			}
			return []netip.Addr{v6}
		}
		return []netip.Addr{a, b, a, netip.MustParseAddr("127.0.0.1")}
	})
	d.Connect = func(ctx context.Context, to netip.AddrPort, _ netip.Addr) (net.Conn, error) {
		started.Add(1)
		conn, peer := net.Pipe()
		if to.Addr() == v6 {
			peer.Close()
			return conn, nil
		}
		first <- struct{}{}
		<-ctx.Done()
		done <- peer
		return conn, nil
	}
	conn, err := d.Dial(ctx, policy(t), route.Query{Domain: "demo.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 2 {
		select {
		case <-ctx.Done():
			t.Fatal("loser did not exit")
		case p := <-done:
			p.SetReadDeadline(time.Now().Add(time.Second))
			if _, e := p.Read(make([]byte, 1)); e == nil || errors.Is(e, context.DeadlineExceeded) {
				t.Fatalf("late connection not closed: %v", e)
			}
			p.Close()
		}
	}
	if started.Load() != 3 {
		t.Fatal("unexpected dial count", started.Load())
	}
	conn.Close()
	for sockets.Load() != 0 {
		if ctx.Err() != nil {
			t.Fatal("late sockets not released", sockets.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestOnlyFamily(t *testing.T) {
	v4 := netip.MustParseAddr("::ffff:192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		strategy         config.DialStrategy
		allowed, blocked netip.Addr
	}{
		{config.OnlyIPv4, v4, v6},
		{config.OnlyIPv6, v6, v4},
	} {
		t.Run(string(tc.strategy), func(t *testing.T) {
			d := Dialer{Timeout: time.Second, Strategy: tc.strategy, Concurrent: true}
			d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
				if v6 != tc.allowed.Unmap().Is6() {
					t.Error("queried wrong family")
				}
				return []netip.Addr{tc.blocked, tc.allowed}
			})
			d.Connect = func(_ context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				if dst.Addr() != tc.allowed.Unmap() {
					t.Error("dialed wrong address", dst)
				}
				return nil, syscall.ECONNREFUSED
			}
			for _, network := range []string{"tcp", "udp"} {
				q := route.Query{Network: network, Port: 443, Domain: "dual.example"}
				_, out, err := d.DialResult(t.Context(), policy(t), q)
				if !errors.Is(err, syscall.ECONNREFUSED) || out.Attempts != 1 {
					t.Fatal(network, out, err)
				}
				q.Domain, q.IP = "", tc.blocked
				_, out, err = d.DialResult(t.Context(), policy(t), q)
				if !errors.Is(err, ErrRejected) || out.Attempts != 0 || out.Stage != "route" {
					t.Fatal(network, out, err)
				}
			}
		})
	}
}

func TestPreferredFamily(t *testing.T) {
	for _, strategy := range []config.DialStrategy{config.PreferIPv4, config.PreferIPv6} {
		for _, concurrent := range []bool{false, true} {
			for _, fail := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) {
					prefer6 := strategy == config.PreferIPv6
					d := Dialer{Timeout: time.Second, Strategy: strategy, Concurrent: concurrent}
					d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
						if v6 == prefer6 {
							time.Sleep(10 * time.Millisecond)
						}
						if v6 {
							return []netip.Addr{netip.MustParseAddr("2001:db8::1")}
						}
						return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
					})
					var failed atomic.Bool
					d.Connect = func(_ context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
						if dst.Addr().Is6() == prefer6 {
							time.Sleep(10 * time.Millisecond)
							if fail {
								failed.Store(true)
								return nil, syscall.ECONNREFUSED
							}
						} else if !failed.Load() {
							t.Errorf("%s concurrent=%t: premature fallback to %s", strategy, concurrent, dst)
						}
						a, b := net.Pipe()
						b.Close()
						return a, nil
					}
					conn, out, err := d.DialResult(t.Context(), policy(t), route.Query{Domain: "dual.example", Port: 443, Network: "tcp"})
					if err != nil {
						t.Fatal(err)
					}
					conn.Close()
					if fail && out.Attempts != 2 || !fail && out.Attempts != 1 {
						t.Fatal(strategy, concurrent, fail, out)
					}
				})
			}
		}
	}
}

func TestPreferredFamilyTimeout(t *testing.T) {
	for _, slowDNS := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			d := Dialer{Timeout: time.Second, Strategy: config.PreferIPv6}
			d.Resolver = answers(func(ctx context.Context, v6 bool) []netip.Addr {
				if !v6 {
					return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
				}
				if slowDNS {
					<-ctx.Done()
					return nil
				}
				return []netip.Addr{netip.MustParseAddr("2001:db8::1")}
			})
			d.Connect = func(ctx context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				if dst.Addr().Is6() {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			start := time.Now()
			conn, err := d.Dial(t.Context(), policy(t), route.Query{Domain: "slow.example", Port: 443, Network: "tcp"})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if elapsed := time.Since(start); elapsed != d.Timeout/2 {
				t.Fatal("fallback after", elapsed)
			}
		})
	}
}

func TestPreferredFamilyLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Dialer{Timeout: time.Second, Strategy: config.PreferIPv4, Concurrent: true}
		d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
			if v6 {
				return []netip.Addr{netip.MustParseAddr("2001:db8::1")}
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
		})
		late, peer := net.Pipe()
		defer peer.Close()
		d.Connect = func(_ context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
			if dst.Addr().Is4() {
				time.Sleep(2 * time.Second)
				return late, nil
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}
		conn, err := d.Dial(t.Context(), policy(t), route.Query{Domain: "dual.example", Port: 443})
		if err != nil {
			t.Error(err)
		} else {
			conn.Close()
		}
		peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err = peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("late connection not closed", err)
		}
	})
}

func TestSocketBudgetDuringFanout(t *testing.T) {
	var sockets, calls atomic.Int64
	d := Dialer{Timeout: time.Second, Concurrent: true, Sockets: &sockets, SocketLimit: 1}
	d.Resolver = answers(func(ctx context.Context, v6 bool) []netip.Addr {
		if v6 {
			return nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	})
	d.Connect = func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error) {
		calls.Add(1)
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	q := route.Query{Network: "udp", Domain: "demo.example", Port: 443}
	tbl := policy(t)
	conn, err := d.Dial(t.Context(), tbl, q)
	if err != nil {
		t.Fatal(err)
	}
	if extra, err := d.Dial(t.Context(), tbl, q); err == nil || extra != nil {
		t.Fatal("quota ignored")
	}
	if calls.Load() != 1 || sockets.Load() != 1 {
		t.Fatal("incorrect reservation", calls.Load(), sockets.Load())
	}
	conn.Close()
	conn.Close()
	if sockets.Load() != 0 {
		t.Fatal("socket not released exactly once")
	}
	d.Connect = func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error) { return nil, net.ErrClosed }
	q.Domain = ""
	q.IP = netip.MustParseAddr("192.0.2.2")
	if _, err := d.Dial(t.Context(), tbl, q); err == nil || sockets.Load() != 0 {
		t.Fatal("failed attempt retained socket")
	}
}

func TestSerialFallback(t *testing.T) {
	d := Dialer{Timeout: time.Second}
	d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
		if v6 {
			return nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	})
	var active, count atomic.Int64
	d.Connect = func(_ context.Context, to netip.AddrPort, _ netip.Addr) (net.Conn, error) {
		if active.Add(1) != 1 {
			t.Error("unexpected concurrent attempt")
		}
		defer active.Add(-1)
		count.Add(1)
		if to.Addr().String() == "192.0.2.1" {
			return nil, errors.New("unreachable")
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	c, err := d.Dial(t.Context(), policy(t), route.Query{Domain: "demo.example", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if count.Load() != 2 {
		t.Fatal("missing retry")
	}
}

func TestDirectDialDiscardsFailedOrCancelledResult(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		a, b := net.Pipe()
		defer b.Close()
		defer a.Close()
		d := Dialer{Timeout: time.Second, Connect: func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error) {
			if cancelled {
				cancel()
				return a, nil
			}
			return a, net.ErrClosed
		}}
		conn, err := d.Dial(ctx, policy(t), route.Query{IP: netip.MustParseAddr("192.0.2.1"), Port: 443})
		cancel()
		if conn != nil || err == nil {
			t.Fatalf("unexpected result %v %v", conn, err)
		}
		if !errors.Is(a.SetDeadline(time.Now()), io.ErrClosedPipe) {
			t.Fatal("discarded socket still open")
		}
	}
}

func TestMixedAnswersFollowRules(t *testing.T) {
	allowed := netip.MustParseAddr("100.101.102.103")
	var c config.Config
	c.Route.Final = "reject"
	c.Route.Rules = []config.Rule{{IP: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")}, Port: []uint16{443}, Action: "direct"}}
	table, err := route.New(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, concurrent := range []bool{false, true} {
		d := Dialer{Timeout: time.Second, Concurrent: concurrent}
		d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
			if v6 {
				return []netip.Addr{netip.IPv6Loopback()}
			}
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.1"), allowed}
		})
		d.Connect = func(_ context.Context, addr netip.AddrPort, _ netip.Addr) (net.Conn, error) {
			if addr.Addr() != allowed {
				t.Error("dialed rejected address", addr)
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}
		conn, err := d.Dial(t.Context(), table, route.Query{Domain: "mixed.example", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
}

func TestDialDeadlineIncludesLookup(t *testing.T) {
	d := Dialer{Timeout: 100 * time.Millisecond}
	deadline := make(chan time.Time, 2)
	d.Resolver = answers(func(ctx context.Context, six bool) []netip.Addr {
		end, _ := ctx.Deadline()
		deadline <- end
		if six {
			return nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	})
	d.Connect = func(ctx context.Context, _ netip.AddrPort, _ netip.Addr) (net.Conn, error) {
		if end, ok := ctx.Deadline(); !ok || end != <-deadline {
			t.Error("lookup and connect have different deadlines")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	_, err := d.Dial(t.Context(), policy(t), route.Query{Domain: "slow.example", Port: 443})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestDialResult(t *testing.T) {
	var logs bytes.Buffer
	l, err := logging.Open(config.Log{Level: "debug", Output: "stdout"}, &logs, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	previous := slog.Default()
	slog.SetDefault(l.Logger)
	defer slog.SetDefault(previous)
	ctx := logging.ID(41).Context(t.Context())
	q := route.Query{Domain: "example.org", Port: 443, Network: "tcp"}
	tbl, err := policy(t).With([]config.Rule{{Action: "direct", IP: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := Dialer{Timeout: time.Second}
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
		if v6 {
			return nil
		}
		return ips
	})
	d.Connect = func(_ context.Context, addr netip.AddrPort, _ netip.Addr) (net.Conn, error) {
		if addr.Addr() == ips[1] {
			return nil, syscall.ECONNREFUSED
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	c, out, err := d.DialResult(ctx, tbl, q)
	if err != nil || out.Rule != "panel[0]" || out.Action != "direct" || out.Attempts != 2 || out.Rejected != 1 {
		t.Fatal(out, err)
	}
	c.Close()
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"[41] [route] 127.0.0.1 match rule[0] reject", "match panel[0] using direct", "[41] [dial] failed", "reason=connection_refused", "attempt=2", "[41] [dial] connected"} {
		if !strings.Contains(logs.String(), part) {
			t.Fatal(part, logs.String())
		}
	}
	for _, tc := range []struct {
		count int
		want  error
		stage string
	}{{2, syscall.ECONNREFUSED, "dial"}, {1, ErrRejected, "route"}, {0, ErrNoRecords, "dns"}} {
		list := ips[:tc.count]
		d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
			if v6 {
				return nil
			}
			return list
		})
		_, out, err = d.DialResult(ctx, tbl, q)
		if !errors.Is(err, tc.want) || out.Stage != tc.stage {
			t.Fatal(tc, out, err)
		}
	}
}
