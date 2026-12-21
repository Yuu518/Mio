package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

type Lookup func(context.Context, string, bool) ([]netip.Addr, error)

type dialDeadline struct{}

func dialResolved[T any](ctx context.Context, lookup Lookup, addr string, dial func(context.Context, string) (T, error), closeConn func(T)) (T, error) {
	if lookup == nil {
		return dial(ctx, addr)
	}
	var zero T
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return zero, err
	}
	if deadline, ok := ctx.Value(dialDeadline{}).(time.Time); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn T
		err  error
	}
	results := make(chan result)
	for _, ipv6 := range []bool{false, true} {
		go func() {
			ips, err := lookup(ctx, host, ipv6)
			for i, ip := range ips {
				if ctx.Err() != nil {
					return
				}
				if !ip.IsValid() {
					continue
				}
				attempt := ctx
				var stop context.CancelFunc
				if deadline, ok := ctx.Deadline(); ok && i+1 < len(ips) {
					attempt, stop = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
				}
				var conn T
				conn, err = dial(attempt, net.JoinHostPort(ip.String(), port))
				if stop != nil {
					stop()
				}
				if err == nil {
					select {
					case results <- result{conn: conn}:
					case <-ctx.Done():
						closeConn(conn)
					}
					return
				}
			}
			if err == nil {
				err = &net.DNSError{Name: host, Err: "no records", IsNotFound: true}
			}
			select {
			case results <- result{err: err}:
			case <-ctx.Done():
			}
		}()
	}
	var failure error
	for range 2 {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case r := <-results:
			if r.err == nil {
				return r.conn, nil
			}
			failure = errors.Join(failure, r.err)
		}
	}
	return zero, failure
}

func dialNetwork(ctx context.Context, lookup Lookup, network, addr string) (net.Conn, error) {
	return dialResolved(ctx, lookup, addr, func(ctx context.Context, target string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, target)
	}, func(conn net.Conn) { conn.Close() })
}

func closeQUIC(conn *quic.Conn) { conn.CloseWithError(0, "") }
