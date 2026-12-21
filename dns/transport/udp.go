package transport

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type udpClient struct {
	lookup  Lookup
	addr    string
	mu      sync.Mutex
	socket  *udpSocket
	sockets map[*udpSocket]struct{}
	opening chan struct{}
	closed  bool
	readers sync.WaitGroup
}

type udpSocket struct {
	conn    net.Conn
	used    [1024]uint64
	count   int
	pending map[uint16]*udpRequest
	idle    *time.Timer
}

type udpRequest struct {
	key    Question
	reused bool
	done   chan struct{}
	answer *dns.Msg
	err    error
}

func (c *udpClient) close() {
	c.mu.Lock()
	c.closed = true
	for s := range c.sockets {
		c.drop(s, net.ErrClosed)
	}
	c.mu.Unlock()
	c.readers.Wait()
}

func (c *udpClient) drop(s *udpSocket, err error) {
	delete(c.sockets, s)
	if c.socket == s {
		c.socket = nil
	}
	if s.idle != nil {
		s.idle.Stop()
	}
	s.conn.Close()
	for id, r := range s.pending {
		delete(s.pending, id)
		r.err = err
		close(r.done)
	}
}

func (c *udpClient) read(s *udpSocket) {
	buf := make([]byte, 65535)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			c.mu.Lock()
			c.drop(s, err)
			c.mu.Unlock()
			return
		}
		m := new(dns.Msg)
		if m.Unpack(buf[:n]) != nil || !m.Response || len(m.Question) != 1 || m.Opcode != dns.OpcodeQuery {
			continue
		}
		c.mu.Lock()
		if r := s.pending[m.Id]; r != nil && r.key == (&Message{m}).Key() {
			r.answer = m
			c.remove(s, m.Id)
			close(r.done)
		}
		c.mu.Unlock()
	}
}

func (c *udpClient) remove(s *udpSocket, id uint16) {
	delete(s.pending, id)
	if len(s.pending) != 0 {
		return
	}
	if c.socket != s {
		c.drop(s, net.ErrClosed)
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Minute, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.socket == s && s.idle == timer {
			c.drop(s, net.ErrClosed)
		}
	})
	s.idle = timer
}

func (c *udpClient) assign(s *udpSocket, r *udpRequest) uint16 {
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	id := dns.Id()
	for s.used[id/64]&(1<<(id%64)) != 0 {
		id = dns.Id()
	}
	s.used[id/64] |= 1 << (id % 64)
	r.reused = s.count > 0
	s.count++
	s.pending[id] = r
	if s.count >= 4096 {
		c.socket = nil
	}
	return id
}

func (c *udpClient) reserve(ctx context.Context, r *udpRequest) (*udpSocket, uint16, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, 0, net.ErrClosed
		}
		if s := c.socket; s != nil {
			id := c.assign(s, r)
			c.mu.Unlock()
			return s, id, nil
		}
		if opening := c.opening; opening != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			case <-opening:
				continue
			}
		}
		c.opening = make(chan struct{})
		c.mu.Unlock()
		conn, err := dialNetwork(ctx, c.lookup, "udp", c.addr)
		c.mu.Lock()
		defer c.mu.Unlock()
		close(c.opening)
		c.opening = nil
		if err != nil {
			return nil, 0, err
		}
		if c.closed || ctx.Err() != nil {
			conn.Close()
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			return nil, 0, net.ErrClosed
		}
		s := &udpSocket{conn: conn, pending: make(map[uint16]*udpRequest)}
		c.socket = s
		if c.sockets == nil {
			c.sockets = make(map[*udpSocket]struct{})
		}
		c.sockets[s] = struct{}{}
		c.readers.Go(func() { c.read(s) })
		return s, c.assign(s, r), nil
	}
}

func (c *udpClient) exchange(ctx context.Context, q *dns.Msg, report func(bool)) (*dns.Msg, error) {
	r := &udpRequest{key: (&Message{q}).Key(), done: make(chan struct{})}
	s, id, err := c.reserve(ctx, r)
	if err != nil {
		return nil, err
	}
	if report != nil {
		report(r.reused)
	}
	original := q.Id
	q.Id = id
	data, err := q.Pack()
	q.Id = original
	if err == nil {
		_, err = s.conn.Write(data)
	}
	if err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-r.done:
			if r.err != nil {
				return nil, r.err
			}
			r.answer.Id = original
			return r.answer, nil
		}
	}
	c.mu.Lock()
	if s.pending[id] == r {
		c.remove(s, id)
	}
	c.mu.Unlock()
	return nil, err
}
