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

	"mio/adapter"
	logging "mio/log"
	"mio/option"
	"mio/route/rule"
)

type answers func(context.Context, bool) []netip.Addr

func (a answers) Lookup(ctx context.Context, _ string, v6 bool) ([]netip.Addr, error) {
	return a(ctx, v6), nil
}

func policy(t *testing.T) *rule.Table {
	var c option.Options
	c.Route.Final = "direct"
	c.Route.Rules = []option.Rule{{IP: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Action: "reject"}}
	r, e := rule.New(c)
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
	conn, err := d.Dial(ctx, policy(t), rule.Query{Domain: "demo.example", Port: 443})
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
		strategy         option.DialStrategy
		allowed, blocked netip.Addr
	}{
		{option.OnlyIPv4, v4, v6},
		{option.OnlyIPv6, v6, v4},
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
				q := rule.Query{Network: network, Port: 443, Domain: "dual.example"}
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
	for _, strategy := range []option.DialStrategy{option.PreferIPv4, option.PreferIPv6} {
		for _, concurrent := range []bool{false, true} {
			for _, fail := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) {
					prefer6 := strategy == option.PreferIPv6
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
					conn, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Domain: "dual.example", Port: 443, Network: "tcp"})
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

func TestPreferredFamilyDelay(t *testing.T) {
	for _, tc := range []struct {
		concurrent                      bool
		preferredDNS, fallbackDNS, want time.Duration
	}{
		{true, time.Second, 20 * time.Millisecond, 70 * time.Millisecond},
		{false, time.Second, 0, 50 * time.Millisecond},
		{true, 40 * time.Millisecond, 0, 340 * time.Millisecond},
		{false, 40 * time.Millisecond, 0, 340 * time.Millisecond},
		{true, 0, 120 * time.Millisecond, 300 * time.Millisecond},
		{false, 0, 120 * time.Millisecond, 300 * time.Millisecond},
		{true, 0, 400 * time.Millisecond, 400 * time.Millisecond},
		{false, 0, 400 * time.Millisecond, 400 * time.Millisecond},
	} {
		synctest.Test(t, func(t *testing.T) {
			d := Dialer{Timeout: time.Second, Strategy: option.PreferIPv6, Concurrent: tc.concurrent}
			d.Resolver = answers(func(ctx context.Context, v6 bool) []netip.Addr {
				if !v6 {
					time.Sleep(tc.fallbackDNS)
					return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(tc.preferredDNS):
					return []netip.Addr{netip.MustParseAddr("2001:db8::1")}
				}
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
			conn, err := d.Dial(t.Context(), policy(t), rule.Query{Domain: "slow.example", Port: 443, Network: "tcp"})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if elapsed := time.Since(start); elapsed != tc.want {
				t.Errorf("concurrent=%t preferred DNS %s, fallback DNS %s: fallback after %s, want %s", tc.concurrent, tc.preferredDNS, tc.fallbackDNS, elapsed, tc.want)
			}
		})
	}
}

func TestPreferredFamilyCompetition(t *testing.T) {
	for _, tc := range []struct {
		concurrent         bool
		lookup, dial, want time.Duration
		attempts           int
	}{
		{true, 0, 320 * time.Millisecond, 320 * time.Millisecond, 2},
		{false, 0, 320 * time.Millisecond, 320 * time.Millisecond, 2},
		{true, 70 * time.Millisecond, 10 * time.Millisecond, 80 * time.Millisecond, 2},
		{false, 70 * time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			d := Dialer{Timeout: time.Second, Strategy: option.PreferIPv4, Concurrent: tc.concurrent}
			d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
				if v6 {
					return []netip.Addr{netip.MustParseAddr("2001:db8::1")}
				}
				time.Sleep(tc.lookup)
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
			})
			start := time.Now()
			d.Connect = func(ctx context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				delay := 50 * time.Millisecond
				if dst.Addr().Is4() {
					delay = tc.dial
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(delay):
					a, b := net.Pipe()
					b.Close()
					return a, nil
				}
			}
			conn, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Domain: "dual.example", Port: 443, Network: "tcp"})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if elapsed := time.Since(start); elapsed != tc.want || out.Attempts != tc.attempts {
				t.Fatalf("concurrent=%t: %d attempts in %s, want %d in %s", tc.concurrent, out.Attempts, elapsed, tc.attempts, tc.want)
			}
		})
	}
}

func TestPreferredFamilyLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Dialer{Timeout: time.Second, Strategy: option.PreferIPv4, Concurrent: true}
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
		conn, err := d.Dial(t.Context(), policy(t), rule.Query{Domain: "dual.example", Port: 443})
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
	q := rule.Query{Network: "udp", Domain: "demo.example", Port: 443}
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

func TestHappyEyeballs(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	x := netip.MustParseAddr("2001:db8::1")
	y := netip.MustParseAddr("2001:db8::2")
	type launch struct {
		ip netip.Addr
		ms int64
	}
	for _, tc := range []struct {
		strategy option.DialStrategy
		fail     netip.Addr
		want     []launch
	}{
		{option.PreferIPv4, netip.Addr{}, []launch{{a, 0}, {x, 300}, {b, 600}, {y, 900}}},
		{option.PreferIPv6, netip.Addr{}, []launch{{x, 0}, {a, 300}, {y, 600}, {b, 900}}},
		{"", netip.Addr{}, []launch{{x, 0}, {a, 300}, {y, 600}, {b, 900}}},
		{option.OnlyIPv4, netip.Addr{}, []launch{{a, 0}, {b, 300}}},
		{option.OnlyIPv6, netip.Addr{}, []launch{{x, 0}, {y, 300}}},
		{option.PreferIPv4, x, []launch{{a, 0}, {x, 300}, {b, 320}, {y, 620}}},
	} {
		synctest.Test(t, func(t *testing.T) {
			d := Dialer{Timeout: 2 * time.Second, Strategy: tc.strategy}
			d.Resolver = answers(func(_ context.Context, v6 bool) []netip.Addr {
				if v6 {
					return []netip.Addr{x, y}
				}
				if tc.strategy == "" {
					time.Sleep(10 * time.Millisecond)
				}
				return []netip.Addr{a, a, netip.MustParseAddr("127.0.0.1"), b}
			})
			start := time.Now()
			var count atomic.Int64
			d.Connect = func(ctx context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				i := int(count.Add(1)) - 1
				got := launch{dst.Addr(), time.Since(start).Milliseconds()}
				if i >= len(tc.want) || got != tc.want[i] {
					t.Errorf("%s: unexpected attempt %d: %+v, want %v", tc.strategy, i+1, got, tc.want)
				}
				if dst.Addr() == tc.fail {
					time.Sleep(20 * time.Millisecond)
					return nil, syscall.ECONNREFUSED
				}
				if i+1 < len(tc.want) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				c, peer := net.Pipe()
				peer.Close()
				return c, nil
			}
			conn, err := d.Dial(t.Context(), policy(t), rule.Query{Domain: "dual.example", Port: 443, Network: "tcp"})
			if err != nil {
				t.Fatal(tc.strategy, err)
			}
			conn.Close()
		})
	}
}

func TestImmediateFallback(t *testing.T) {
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
	c, err := d.Dial(t.Context(), policy(t), rule.Query{Domain: "demo.example", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if count.Load() != 2 {
		t.Fatal("missing retry")
	}
}

func TestConnectAddrPort(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dst := listener.Addr().(*net.TCPAddr).AddrPort()
	c, err := connect(t.Context(), dst, dst.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap() != dst.Addr() {
		t.Fatal(c.LocalAddr())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, err := connect(ctx, dst, netip.Addr{}); c != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(c, err)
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
		conn, err := d.Dial(ctx, policy(t), rule.Query{IP: netip.MustParseAddr("192.0.2.1"), Port: 443})
		cancel()
		if conn != nil || err == nil {
			t.Fatalf("unexpected result %v %v", conn, err)
		}
		if !errors.Is(a.SetDeadline(time.Now()), io.ErrClosedPipe) {
			t.Fatal("discarded socket still open")
		}
	}
}

func TestBackupDial(t *testing.T) {
	hang := time.Hour
	for _, tc := range []struct {
		name        string
		delays      []time.Duration
		errs        []error
		want        time.Duration
		attempts    int
		winner      int
		err         error
		dialTimeout time.Duration
	}{
		{name: "fast", delays: []time.Duration{499 * time.Millisecond}, want: 499 * time.Millisecond, attempts: 1},
		{name: "backup wins", delays: []time.Duration{hang, 80 * time.Millisecond}, want: 580 * time.Millisecond, attempts: 2, winner: 1},
		{name: "first wins late", delays: []time.Duration{600 * time.Millisecond, hang}, want: 600 * time.Millisecond, attempts: 2},
		{name: "early failure", delays: []time.Duration{10 * time.Millisecond}, errs: []error{syscall.ECONNREFUSED}, want: 10 * time.Millisecond, attempts: 1, err: syscall.ECONNREFUSED},
		{name: "backup fails", delays: []time.Duration{900 * time.Millisecond, 0}, errs: []error{nil, syscall.ENETUNREACH}, want: 900 * time.Millisecond, attempts: 2},
		{name: "first fails late", delays: []time.Duration{600 * time.Millisecond, 200 * time.Millisecond}, errs: []error{syscall.EHOSTUNREACH}, want: 700 * time.Millisecond, attempts: 2, winner: 1},
		{name: "both fail", delays: []time.Duration{700 * time.Millisecond, 0}, errs: []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH}, want: 700 * time.Millisecond, attempts: 2, err: syscall.EHOSTUNREACH},
		{name: "timeout", delays: []time.Duration{hang, hang}, want: 5 * time.Second, attempts: 2, err: context.DeadlineExceeded},
		{name: "short timeout", delays: []time.Duration{hang}, want: 300 * time.Millisecond, attempts: 1, err: context.DeadlineExceeded, dialTimeout: 300 * time.Millisecond},
		{name: "timeout before backup", delays: []time.Duration{hang}, want: backupInterval - 1, attempts: 1, err: context.DeadlineExceeded, dialTimeout: backupInterval - 1},
		{name: "timeout after backup", delays: []time.Duration{hang, hang}, want: backupInterval + time.Millisecond, attempts: 2, err: context.DeadlineExceeded, dialTimeout: backupInterval + time.Millisecond},
	} {
		for _, concurrent := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dst := netip.MustParseAddrPort("[2001:db8::1]:443")
					var count atomic.Int64
					var conns [2]net.Conn
					d := Dialer{Timeout: 5 * time.Second, Concurrent: concurrent}
					if tc.dialTimeout > 0 {
						d.Timeout = tc.dialTimeout
					}
					d.Connect = func(ctx context.Context, to netip.AddrPort, _ netip.Addr) (net.Conn, error) {
						i := int(count.Add(1)) - 1
						if to != dst || i >= len(tc.delays) {
							t.Error("unexpected dial", i, to)
							return nil, net.ErrClosed
						}
						select {
						case <-time.After(tc.delays[i]):
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						if i < len(tc.errs) && tc.errs[i] != nil {
							return nil, tc.errs[i]
						}
						a, b := net.Pipe()
						b.Close()
						conns[i] = a
						return a, nil
					}
					start := time.Now()
					conn, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Network: "tcp", IP: dst.Addr(), Port: dst.Port()})
					if elapsed := time.Since(start); elapsed != tc.want || out.Attempts != tc.attempts || out.Stage != "dial" {
						t.Fatal(elapsed, out)
					}
					if !errors.Is(err, tc.err) || (conn == nil) != (tc.err != nil) {
						t.Fatal(conn, err)
					}
					if conn != nil {
						if conn != conns[tc.winner] {
							t.Fatal("wrong connection returned")
						}
						conn.Close()
					}
					synctest.Wait()
					if n := int(count.Load()); n != tc.attempts {
						t.Fatal("unexpected dial count", n)
					}
				})
			})
		}
	}
}

func TestBackupDialAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int64
		d := Dialer{Timeout: backupInterval, Connect: func(ctx context.Context, _ netip.AddrPort, _ netip.Addr) (net.Conn, error) {
			count.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		for i := range int64(500) {
			start := time.Now()
			_, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Network: "tcp", IP: netip.MustParseAddr("192.0.2.1"), Port: 443})
			synctest.Wait()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != backupInterval || out.Attempts != 1 || count.Load() != i+1 {
				t.Fatal(i, out, count.Load(), time.Since(start), err)
			}
		}
	})
}

func TestBackupDialClosesLateConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late, peer := net.Pipe()
		defer peer.Close()
		var count atomic.Int64
		d := Dialer{Timeout: 5 * time.Second, Connect: func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error) {
			if count.Add(1) == 1 {
				time.Sleep(time.Second)
				return late, nil
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}}
		conn, err := d.Dial(t.Context(), policy(t), rule.Query{Network: "tcp", IP: netip.MustParseAddr("192.0.2.1"), Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err = peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("late connection not closed", err)
		}
	})
}

func TestBackupDialCancelled(t *testing.T) {
	for _, after := range []time.Duration{100 * time.Millisecond, backupInterval, 700 * time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(after, cancel)
			d := Dialer{Timeout: 5 * time.Second, Connect: func(ctx context.Context, _ netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			start := time.Now()
			conn, err := d.Dial(ctx, policy(t), rule.Query{Network: "tcp", IP: netip.MustParseAddr("192.0.2.1"), Port: 443})
			if conn != nil || !errors.Is(err, context.Canceled) || time.Since(start) != after {
				t.Fatal(conn, err, time.Since(start))
			}
		})
	}
}

func TestBackupDialSkipsProxy(t *testing.T) {
	var c option.Options
	c.Route.Final = "upstream"
	c.Outbounds = []option.Outbound{{Name: "upstream", Type: "socks", Proxy: option.Proxy{Host: "198.51.100.1", Port: 1080}}}
	table, err := rule.New(c)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		endpoint := netip.MustParseAddrPort("198.51.100.1:1080")
		target := netip.MustParseAddrPort("192.0.2.1:443")
		var dials, opens atomic.Int64
		d := Dialer{Timeout: 5 * time.Second}
		d.Clients = map[string]*adapter.Client{"upstream": {TCP: func(conn net.Conn, dst netip.AddrPort) (net.Conn, error) {
			opens.Add(1)
			if dst != target {
				t.Error("unexpected proxy target", dst)
			}
			return conn, nil
		}}}
		d.Connect = func(_ context.Context, to netip.AddrPort, _ netip.Addr) (net.Conn, error) {
			dials.Add(1)
			if to != endpoint {
				t.Error("unexpected dial", to)
			}
			time.Sleep(2 * time.Second)
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}
		start := time.Now()
		conn, out, err := d.DialResult(t.Context(), table, rule.Query{Network: "tcp", IP: target.Addr(), Port: target.Port()})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		elapsed := time.Since(start)
		time.Sleep(5 * time.Second)
		if elapsed != 2*time.Second || out.Action != "upstream" || out.Attempts != 1 || dials.Load() != 1 || opens.Load() != 1 {
			t.Fatal(elapsed, out, dials.Load(), opens.Load())
		}
	})
}

func TestBackupDialScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		q    rule.Query
		d    Dialer
	}{
		{"udp", rule.Query{Network: "udp", IP: netip.MustParseAddr("192.0.2.1"), Port: 443}, Dialer{}},
		{"domain", rule.Query{Network: "tcp", Domain: "single.example", Port: 443}, Dialer{Resolver: answers(func(_ context.Context, v6 bool) []netip.Addr {
			if v6 {
				return nil
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
		})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := tc.d
				d.Timeout = 5 * time.Second
				d.Connect = func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error) {
					time.Sleep(2 * time.Second)
					a, b := net.Pipe()
					b.Close()
					return a, nil
				}
				start := time.Now()
				conn, out, err := d.DialResult(t.Context(), policy(t), tc.q)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
				if elapsed := time.Since(start); elapsed != 2*time.Second || out.Attempts != 1 {
					t.Fatal(elapsed, out)
				}
			})
		})
	}
}

func TestMixedAnswersFollowRules(t *testing.T) {
	allowed := netip.MustParseAddr("100.101.102.103")
	var c option.Options
	c.Route.Final = "reject"
	c.Route.Rules = []option.Rule{{IP: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")}, Port: []uint16{443}, Action: "direct"}}
	table, err := rule.New(c)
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
		conn, err := d.Dial(t.Context(), table, rule.Query{Domain: "mixed.example", Port: 443})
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
	_, err := d.Dial(t.Context(), policy(t), rule.Query{Domain: "slow.example", Port: 443})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestDialResult(t *testing.T) {
	var logs bytes.Buffer
	l, err := logging.Open(option.Log{Level: "debug", Output: "stdout"}, &logs, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	previous := slog.Default()
	slog.SetDefault(l.Logger)
	defer slog.SetDefault(previous)
	ctx := logging.ID(41).Context(t.Context())
	q := rule.Query{Domain: "example.org", Port: 443, Network: "tcp"}
	tbl, err := policy(t).With([]option.Rule{{Action: "direct", IP: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}}}, nil)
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
	for _, part := range []string{"[41] [route] 127.0.0.1 match rule[0] reject", "match panel[0] using direct", "[41] [dial] failed", "reason=connection_refused", "attempt=2", "mode=happy_eyeballs", "[41] [dial] connected"} {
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

type streamAnswers func(context.Context, bool, func([]netip.Addr)) error

func (s streamAnswers) Lookup(ctx context.Context, host string, v6 bool) ([]netip.Addr, error) {
	return nil, errors.New("unexpected single lookup")
}

func (s streamAnswers) LookupBatches(ctx context.Context, host string, v6 bool, emit func([]netip.Addr)) error {
	return s(ctx, v6, emit)
}

func TestIncrementalDial(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	reject := netip.MustParseAddr("127.0.0.1")
	for _, concurrent := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			d := Dialer{Timeout: time.Second, MultiDNS: true, Strategy: option.PreferIPv4, Concurrent: concurrent}
			d.Resolver = streamAnswers(func(ctx context.Context, v6 bool, emit func([]netip.Addr)) error {
				if !v6 {
					emit([]netip.Addr{a})
					time.Sleep(30 * time.Millisecond)
					emit([]netip.Addr{a, reject, b})
				}
				<-ctx.Done()
				return ctx.Err()
			})
			start := time.Now()
			d.Connect = func(ctx context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
				switch dst.Addr() {
				case a:
					<-ctx.Done()
					return nil, ctx.Err()
				case b:
					want := dialInterval
					if concurrent {
						want = 30 * time.Millisecond
					}
					if elapsed := time.Since(start); elapsed != want {
						t.Errorf("second address after %v, want %v", elapsed, want)
					}
					conn, peer := net.Pipe()
					peer.Close()
					return conn, nil
				}
				t.Error(dst)
				return nil, syscall.ECONNREFUSED
			}
			conn, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Network: "tcp", Domain: "late.example", Port: 443})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if out.Attempts != 2 || out.Rejected != 1 {
				t.Fatal(out)
			}
		})
	}
}

func TestIncrementalLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Dialer{Timeout: time.Second, MultiDNS: true, Strategy: option.OnlyIPv4, Concurrent: true}
		d.Resolver = streamAnswers(func(ctx context.Context, v6 bool, emit func([]netip.Addr)) error {
			emit([]netip.Addr{netip.MustParseAddr("192.0.2.1")})
			var extra []netip.Addr
			for i := byte(2); i < 24; i++ {
				extra = append(extra, netip.AddrFrom4([4]byte{192, 0, 2, i}))
			}
			emit(extra)
			return nil
		})
		var active atomic.Int32
		d.Connect = func(ctx context.Context, dst netip.AddrPort, _ netip.Addr) (net.Conn, error) {
			if active.Add(1) > 9 {
				t.Error("too many simultaneous attempts")
			}
			defer active.Add(-1)
			time.Sleep(10 * time.Millisecond)
			return nil, syscall.ECONNREFUSED
		}
		_, out, err := d.DialResult(t.Context(), policy(t), rule.Query{Network: "tcp", Domain: "many.example", Port: 443})
		if !errors.Is(err, syscall.ECONNREFUSED) || out.Attempts != 23 {
			t.Fatal(out, err)
		}
	})
}
