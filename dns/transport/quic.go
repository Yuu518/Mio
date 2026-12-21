package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

type quicClient struct {
	lookup Lookup
	addr   string
	tls    *tls.Config
	mu     sync.Mutex
	conn   *quic.Conn
	dial   *quicDial
	closed bool
}

type quicDial struct {
	done chan struct{}
	err  error
}

func newQUIC(addr, name string) *quicClient {
	return &quicClient{addr: addr, tls: &tls.Config{NextProtos: []string{"doq"}, ServerName: name}}
}

func (c *quicClient) connection(ctx context.Context) (*quic.Conn, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		if conn := c.conn; conn != nil && conn.Context().Err() == nil {
			c.mu.Unlock()
			return conn, true, nil
		}
		if d := c.dial; d != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-d.done:
				if d.err != nil && !errors.Is(d.err, context.Canceled) && !errors.Is(d.err, context.DeadlineExceeded) {
					return nil, false, d.err
				}
				continue
			}
		}
		d := &quicDial{done: make(chan struct{})}
		c.dial = d
		c.mu.Unlock()
		conn, err := dialResolved(ctx, c.lookup, c.addr, func(ctx context.Context, target string) (*quic.Conn, error) {
			return quic.DialAddr(ctx, target, c.tls, &quic.Config{MaxIdleTimeout: time.Minute})
		}, closeQUIC)
		c.mu.Lock()
		if c.closed && err == nil {
			conn.CloseWithError(0, "")
			conn = nil
			err = net.ErrClosed
		}
		c.conn = conn
		d.err = err
		c.dial = nil
		close(d.done)
		c.mu.Unlock()
		return conn, false, err
	}
}

func (c *quicClient) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn != nil {
		c.conn.CloseWithError(0, "")
		c.conn = nil
	}
}

func (c *quicClient) exchange(ctx context.Context, q *dns.Msg, report func(bool)) (*dns.Msg, error) {
	for attempt := 0; ; attempt++ {
		conn, reused, err := c.connection(ctx)
		if err != nil {
			return nil, err
		}
		if report != nil {
			report(reused)
		}
		m, err := doq(ctx, conn, q)
		if err == nil || attempt > 0 || !reused || ctx.Err() != nil || conn.Context().Err() == nil {
			return m, err
		}
	}
}

func doq(ctx context.Context, conn *quic.Conn, q *dns.Msg) (*dns.Msg, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if end, ok := ctx.Deadline(); ok {
		stream.SetDeadline(end)
	}
	stop := context.AfterFunc(ctx, func() { stream.CancelRead(0); stream.CancelWrite(0) })
	defer stop()
	defer stream.CancelRead(0)
	msg := q.Copy()
	msg.Id = 0
	raw, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	if _, err = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		return nil, err
	}
	if err = stream.Close(); err != nil {
		return nil, err
	}
	var size uint16
	if err = binary.Read(stream, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	raw = make([]byte, size)
	if _, err = io.ReadFull(stream, raw); err != nil {
		return nil, err
	}
	if err = msg.Unpack(raw); err != nil {
		return nil, err
	}
	if msg.Id != 0 {
		return nil, errors.New("invalid DoQ ID")
	}
	msg.Id = q.Id
	return msg, nil
}
