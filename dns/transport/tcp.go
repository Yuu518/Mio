package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type tcpPool struct {
	lookup Lookup
	addr   string
	client dns.Client
	slots  chan struct{}
	mu     sync.Mutex
	idle   map[*dns.Conn]*time.Timer
	closed bool
}

func newTCP(addr, name string, secure bool) *tcpPool {
	p := &tcpPool{addr: addr, slots: make(chan struct{}, 8), idle: make(map[*dns.Conn]*time.Timer)}
	p.client.Net = "tcp"
	if secure {
		p.client.Net = "tcp-tls"
		p.client.TLSConfig = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	}
	return p
}

func (p *tcpPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for conn, timer := range p.idle {
		timer.Stop()
		conn.Close()
		delete(p.idle, conn)
	}
}

func (p *tcpPool) acquire(ctx context.Context, client *dns.Client, fresh bool) (*dns.Conn, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	if !fresh {
		for conn, timer := range p.idle {
			delete(p.idle, conn)
			timer.Stop()
			p.mu.Unlock()
			return conn, true, nil
		}
	}
	p.mu.Unlock()
	conn, err := dialResolved(ctx, p.lookup, p.addr, func(ctx context.Context, target string) (*dns.Conn, error) {
		return client.DialContext(ctx, target)
	}, func(conn *dns.Conn) { conn.Close() })
	return conn, false, err
}

func (p *tcpPool) release(conn *dns.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.idle) >= 4 || conn.SetDeadline(time.Time{}) != nil {
		conn.Close()
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Minute, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.idle[conn] == timer {
			delete(p.idle, conn)
			conn.Close()
		}
	})
	p.idle[conn] = timer
}

func (p *tcpPool) exchange(ctx context.Context, q *dns.Msg, report func(bool)) (*dns.Msg, error) {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	client := p.client
	for attempt := 0; ; attempt++ {
		if end, ok := ctx.Deadline(); ok {
			client.Timeout = time.Until(end)
		}
		conn, reused, err := p.acquire(ctx, &client, attempt > 0)
		if err != nil {
			return nil, err
		}
		if report != nil {
			report(reused)
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		reply, _, err := client.ExchangeWithConnContext(ctx, q, conn)
		if !stop() {
			return nil, ctx.Err()
		}
		if err == nil && valid(reply) && (&Message{reply}).Key() == (&Message{q}).Key() {
			p.release(conn)
			return reply, nil
		}
		conn.Close()
		if errors.Is(err, dns.ErrId) || !reused || err == nil || ctx.Err() != nil {
			return reply, err
		}
	}
}
