package dialer

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/adapter"
	logging "mio/log"
	"mio/option"
	"mio/route/rule"
)

const (
	preferredDNSWait = 50 * time.Millisecond
	dialInterval     = 300 * time.Millisecond
	backupInterval   = 500 * time.Millisecond
	maxExtraAttempts = 8
)

type Resolver interface {
	Lookup(context.Context, string, bool) ([]netip.Addr, error)
}

type batchResolver interface {
	LookupBatches(context.Context, string, bool, func([]netip.Addr)) error
}

type Dialer struct {
	Clients     map[string]*adapter.Client
	Resolver    Resolver
	Timeout     time.Duration
	Strategy    option.DialStrategy
	Concurrent  bool
	MultiDNS    bool
	EarlyData   bool
	Sockets     *atomic.Int64
	SocketLimit int64
	Connect     func(context.Context, netip.AddrPort, netip.Addr) (net.Conn, error)
	proxied     bool
}

type countedConn struct {
	net.Conn
	sockets *atomic.Int64
	once    sync.Once
	err     error
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.sockets.Add(-1)
	})
	return c.err
}

func (d Dialer) open(ctx context.Context, dst netip.AddrPort, bind netip.Addr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fn := d.Connect
	if fn == nil {
		fn = connect
	}
	if d.Sockets == nil {
		return fn(ctx, dst, bind)
	}
	for {
		n := d.Sockets.Load()
		if n >= d.SocketLimit {
			return nil, logging.NewError("udp_limit", "UDP socket limit")
		}
		if d.Sockets.CompareAndSwap(n, n+1) {
			break
		}
	}
	conn, err := fn(ctx, dst, bind)
	if conn == nil {
		d.Sockets.Add(-1)
		return nil, err
	}
	return &countedConn{Conn: conn, sockets: d.Sockets}, err
}

func connect(ctx context.Context, to netip.AddrPort, bind netip.Addr) (net.Conn, error) {
	var local netip.AddrPort
	if bind.IsValid() {
		if bind.Is4() != to.Addr().Is4() {
			return nil, logging.NewError("incompatible_source", "incompatible source address")
		}
		local = netip.AddrPortFrom(bind, 0)
	}
	var d net.Dialer
	conn, err := d.DialTCP(ctx, "tcp", local, to)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func ConnectUDP(ctx context.Context, to netip.AddrPort, bind netip.Addr) (net.Conn, error) {
	d := net.Dialer{}
	if bind.IsValid() {
		if bind.Is4() != to.Addr().Is4() {
			return nil, logging.NewError("incompatible_source", "incompatible UDP source address")
		}
		d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(bind, 0))
	}
	return d.DialContext(ctx, "udp", to.String())
}

var (
	ErrRejected  = errors.New("destination rejected")
	ErrNoRecords = logging.NewError("no_records", "no DNS records")
	errWinner    = errors.New("another address connected")
)

type Outcome struct {
	rule.Decision
	Stage              string
	Attempts, Rejected int
}

type attempt struct {
	addr     netip.AddrPort
	decision rule.Decision
	number   int
	started  time.Time
	extra    bool
}

type attemptQueue struct {
	ipv4, ipv6 []attempt
	next6      bool
}

func (q *attemptQueue) add(a attempt) {
	if a.addr.Addr().Is6() {
		q.ipv6 = append(q.ipv6, a)
	} else {
		q.ipv4 = append(q.ipv4, a)
	}
}

func (q *attemptQueue) empty() bool {
	return len(q.ipv4) == 0 && len(q.ipv6) == 0
}

func (q *attemptQueue) take(concurrent bool, available int) []attempt {
	use6 := len(q.ipv4) == 0 || q.next6 && len(q.ipv6) > 0

	family := &q.ipv4
	if use6 {
		family = &q.ipv6
	}
	attempts := *family
	if !concurrent {
		attempts = attempts[:1]
	} else {
		for i, a := range attempts {
			if a.extra {
				if available == 0 {
					attempts = attempts[:i]
					break
				}
				available--
			}
		}
	}
	q.next6 = !use6
	*family = (*family)[len(attempts):]
	return attempts
}

func (a attempt) start(ctx context.Context, network, mode string) attempt {
	if logging.DebugEnabled() {
		a.started = time.Now()
		logging.FromContext(ctx).Debug("dial.connecting", slog.Int("attempt", a.number), slog.String("mode", mode), slog.String("network", network), slog.String("destination", a.addr.String()))
	}
	return a
}

func (a attempt) finish(ctx context.Context, conn net.Conn, err error, lost bool) {
	if !logging.DebugEnabled() {
		return
	}
	fields := []slog.Attr{slog.Int("attempt", a.number), slog.String("destination", a.addr.String())}
	if !a.started.IsZero() {
		fields = append(fields, slog.Int64("duration_ms", time.Since(a.started).Milliseconds()))
	}
	msg := "dial.connected"
	if lost {
		msg = "dial.cancelled"
		reason := logging.Reason(ctx.Err())
		if errors.Is(context.Cause(ctx), errWinner) {
			reason = "winner_selected"
		}
		fields = append(fields, slog.String("reason", reason))
	} else if err != nil {
		msg = "dial.failed"
		fields = append(fields, slog.String("reason", logging.Reason(err)))
	} else if conn != nil && conn.LocalAddr() != nil {
		fields = append(fields, slog.String("local", conn.LocalAddr().String()))
	}
	logging.FromContext(ctx).Debug(msg, fields...)
}

type dialFunc func(context.Context, attempt) (net.Conn, error)

type dialResult struct {
	attempt
	conn net.Conn
	err  error
}

func (a attempt) run(ctx context.Context, dial dialFunc, results chan<- dialResult) {
	conn, err := dial(ctx, a)
	if err != nil && conn != nil {
		conn.Close()
		conn = nil
	}
	select {
	case results <- dialResult{a, conn, err}:
	case <-ctx.Done():
		if conn != nil {
			conn.Close()
		}
		a.finish(ctx, nil, err, true)
	}
}

func (r dialResult) settle(ctx context.Context, cancel context.CancelCauseFunc) (net.Conn, bool, error) {
	if err := ctx.Err(); err != nil {
		if r.conn != nil {
			r.conn.Close()
		}
		r.finish(ctx, nil, r.err, true)
		return nil, true, err
	}
	r.finish(ctx, r.conn, r.err, false)
	if r.err != nil {
		return nil, false, r.err
	}
	cancel(errWinner)
	return r.conn, true, nil
}

func (a attempt) runWithBackup(ctx context.Context, dial dialFunc, network string, attempts *int) (net.Conn, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	results := make(chan dialResult)
	go a.start(ctx, network, "serial").run(ctx, dial, results)
	var backup <-chan time.Time
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > backupInterval {
		backup = time.After(backupInterval)
	}
	running := 1
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-backup:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			running++
			*attempts++
			a.number = *attempts
			go a.start(ctx, network, "backup").run(ctx, dial, results)
		case r := <-results:
			running--
			if conn, done, err := r.settle(ctx, cancel); done || running == 0 {
				return conn, err
			}
		}
	}
}

func (d Dialer) allows(ipv6 bool) bool {
	if ipv6 {
		return d.Strategy != option.OnlyIPv4
	}
	return d.Strategy != option.OnlyIPv6
}

func (d Dialer) decision(ctx context.Context, t *rule.Table, q rule.Query) rule.Decision {
	match := t.Decision(q)
	if q.IP.IsValid() && !d.allows(q.IP.Unmap().Is6()) {
		match = rule.Decision{Action: "reject", Rule: "route.strategy"}
	}
	if logging.DebugEnabled() && (q.IP.IsValid() || match.Action == "reject") {
		name := q.IP.String()
		if !q.IP.IsValid() {
			name = logging.Domain(q.Domain)
		}
		if match.Action == "reject" {
			logging.FromContext(ctx).Debug("route.skipped", slog.String("destination", name), slog.String("rule", match.Rule))
		} else {
			logging.FromContext(ctx).Debug("route.selected", slog.String("destination", name), slog.String("rule", match.Rule), slog.String("outbound", match.Action))
		}
	}
	return match
}

func (d Dialer) Dial(ctx context.Context, t *rule.Table, q rule.Query) (net.Conn, error) {
	conn, _, err := d.DialResult(ctx, t, q)
	return conn, err
}

func (d Dialer) DialResult(ctx context.Context, t *rule.Table, q rule.Query) (net.Conn, Outcome, error) {
	out := Outcome{Stage: "route"}
	if q.Port == 0 || q.Domain == "" && !q.IP.IsValid() {
		return nil, out, ErrRejected
	}
	out.Decision = d.decision(ctx, t, q)
	if out.Action == "reject" {
		return nil, out, ErrRejected
	}
	ctx, stop := context.WithTimeout(ctx, d.Timeout)
	defer stop()
	dial := func(ctx context.Context, a attempt) (net.Conn, error) {
		via := a.decision.Action
		if o := t.Proxy(via); o.Name != "" {
			return d.proxy(ctx, t, o, q.Network, a.addr)
		}
		return d.open(ctx, a.addr, t.Bind(via))
	}
	if q.IP.IsValid() {
		out.Stage = "dial"
		if err := ctx.Err(); err != nil {
			return nil, out, err
		}
		out.Attempts = 1
		a := attempt{addr: netip.AddrPortFrom(q.IP.Unmap(), q.Port), decision: out.Decision, number: 1}
		if q.Network == "tcp" && !d.proxied && t.Proxy(out.Action).Name == "" {
			conn, err := a.runWithBackup(ctx, dial, q.Network, &out.Attempts)
			return conn, out, err
		}
		a = a.start(ctx, q.Network, "serial")
		conn, err := dial(ctx, a)
		if err == nil {
			err = ctx.Err()
		}
		if err != nil && conn != nil {
			conn.Close()
			conn = nil
		}
		a.finish(ctx, conn, err, false)
		return conn, out, err
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	type batch struct {
		more, extra bool
		ipv6        bool
		ips         []netip.Addr
		err         error
	}
	prefer6 := d.Strategy == option.PreferIPv6
	prefer := prefer6 || d.Strategy == option.PreferIPv4
	mode := "happy_eyeballs"
	if d.Concurrent {
		mode = "concurrent"
	}
	batches := make(chan batch, 2)
	stream, streaming := d.Resolver.(batchResolver)
	streaming = streaming && d.MultiDNS && q.Network == "tcp"
	pending := 0
	for _, ipv6 := range []bool{false, true} {
		if !d.allows(ipv6) {
			continue
		}
		pending++
		go func() {
			if streaming {
				extra := false
				err := stream.LookupBatches(ctx, q.Domain, ipv6, func(ips []netip.Addr) {
					if len(ips) == 0 {
						return
					}
					select {
					case batches <- batch{ipv6: ipv6, ips: ips, more: true, extra: extra}:
						extra = true
					case <-ctx.Done():
					}
				})
				select {
				case batches <- batch{ipv6: ipv6, err: err}:
				case <-ctx.Done():
				}
				return
			}
			ips, err := d.Resolver.Lookup(ctx, q.Domain, ipv6)
			batches <- batch{ipv6: ipv6, ips: ips, err: err}
		}()
	}
	out.Stage = "dns"
	seen := make(map[netip.Addr]bool)
	waitingForPreferred := prefer
	queue := attemptQueue{next6: prefer6}
	var delay <-chan time.Time
	var dnsErr, dialErr error
	var rejected rule.Decision
	results := make(chan dialResult)
	running, extraRunning := 0, 0
	preferenceStarted := false
	for pending > 0 || running > 0 || !queue.empty() {
		for !queue.empty() {
			if delay != nil {
				if !d.Concurrent || waitingForPreferred || !prefer || prefer6 && len(queue.ipv6) == 0 || !prefer6 && len(queue.ipv4) == 0 {
					break
				}
				queue.next6 = prefer6
			}
			if waitingForPreferred {
				delay = time.After(preferredDNSWait)
				break
			}
			attempts := queue.take(d.Concurrent, maxExtraAttempts-extraRunning)
			if len(attempts) == 0 {
				if delay != nil {
					break
				}
				attempts = queue.take(d.Concurrent, maxExtraAttempts-extraRunning)
				if len(attempts) == 0 {
					break
				}
			}
			stagger := !d.Concurrent || prefer && !preferenceStarted && attempts[0].addr.Addr().Is6() == prefer6
			preferenceStarted = true
			if stagger && (!queue.empty() || pending > 0) {
				delay = time.After(dialInterval)
			}
			for _, a := range attempts {
				if err := ctx.Err(); err != nil {
					return nil, out, err
				}
				running++
				if a.extra {
					extraRunning++
				}
				out.Attempts++
				out.Stage = "dial"
				out.Decision = a.decision
				a.number = out.Attempts
				go a.start(ctx, q.Network, mode).run(ctx, dial, results)
			}
		}
		select {
		case <-ctx.Done():
			return nil, out, ctx.Err()
		case <-delay:
			delay = nil
			waitingForPreferred = false
		case b := <-batches:
			if !b.more {
				pending--
			}
			added := false
			if b.err != nil && logging.Reason(b.err) != "no_records" && (dnsErr == nil || logging.Reason(b.err) == "timeout") {
				dnsErr = b.err
			}
			for _, ip := range b.ips {
				ip = ip.Unmap()
				if !ip.IsValid() || seen[ip] {
					continue
				}
				seen[ip] = true
				item := q
				item.IP = ip
				match := d.decision(ctx, t, item)
				if match.Action == "reject" {
					rejected = match
					out.Rejected++
					continue
				}
				queue.add(attempt{addr: netip.AddrPortFrom(ip, q.Port), decision: match, extra: b.extra})
				added = true
			}
			if waitingForPreferred && b.ipv6 == prefer6 && (added || !b.more) {
				waitingForPreferred = false
				delay = nil
			}
		case r := <-results:
			running--
			if r.extra {
				extraRunning--
			}
			out.Decision = r.decision
			conn, done, err := r.settle(ctx, cancel)
			if done {
				return conn, out, err
			}
			if !d.Concurrent || running == 0 {
				delay = nil
			}
			if !errors.Is(err, context.Canceled) {
				dialErr = err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, out, err
	}
	if dialErr != nil {
		return nil, out, dialErr
	}
	if out.Rejected > 0 && out.Attempts == 0 && dnsErr == nil {
		out.Stage = "route"
		out.Decision = rejected
		return nil, out, ErrRejected
	}
	if dnsErr != nil {
		return nil, out, dnsErr
	}
	return nil, out, ErrNoRecords
}
