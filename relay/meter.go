package relay

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/ratelimit"
)

func (b *Bandwidth) Wait(ctx context.Context, upload bool, n int) error {
	l := b.down.Load()
	if upload {
		l = b.up.Load()
	}
	if l == nil {
		return nil
	}
	return waitN(ctx, l, n)
}

func waitN(ctx context.Context, l *ratelimit.Limiter, n int) error {
	for n > 0 {
		size := min(n, Large)
		if err := l.WaitN(ctx, size); err != nil {
			return err
		}
		n -= size
	}
	return nil
}

type metered struct {
	active           sync.RWMutex
	cancel           context.CancelCauseFunc
	upload, download atomic.Uint64
	net.Conn
	ctx       context.Context
	counter   *accounting.Counter
	bandwidth *Bandwidth
	idle      time.Duration
	timer     *time.Timer
	once      sync.Once
	release   func(Totals, error)
}

func Meter(ctx context.Context, c net.Conn, counter *accounting.Counter, b *Bandwidth, idle time.Duration, release func(Totals, error)) net.Conn {
	ctx, cancel := context.WithCancelCause(ctx)
	m := &metered{cancel: cancel, Conn: c, ctx: ctx, counter: counter, bandwidth: b, idle: idle, release: release}
	m.timer = time.AfterFunc(idle, func() { cancel(context.DeadlineExceeded) })
	c.SetDeadline(time.Now().Add(idle))
	context.AfterFunc(ctx, func() { m.Close() })
	return m
}

func (m *metered) Write(data []byte) (int, error) {
	m.active.RLock()
	defer m.active.RUnlock()
	if m.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if err := m.bandwidth.Wait(m.ctx, true, len(data)); err != nil {
		return 0, err
	}
	n, err := m.Conn.Write(data)
	if n > 0 {
		m.counter.Upload.Add(uint64(n))
		m.upload.Add(uint64(n))
		m.timer.Reset(m.idle)
		m.Conn.SetDeadline(time.Now().Add(m.idle))
	}
	return n, err
}
func (m *metered) Read(data []byte) (int, error) {
	m.active.RLock()
	defer m.active.RUnlock()
	if m.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	n, err := m.Conn.Read(data)
	if n > 0 {
		if e := m.bandwidth.Wait(m.ctx, false, n); e != nil {
			return 0, e
		}
		m.counter.Download.Add(uint64(n))
		m.download.Add(uint64(n))
		m.timer.Reset(m.idle)
		m.Conn.SetDeadline(time.Now().Add(m.idle))
	}
	return n, err
}
func (m *metered) Close() error {
	var err error
	m.once.Do(func() {
		m.cancel(net.ErrClosed)
		err = m.Conn.Close()
		m.active.Lock()
		defer m.active.Unlock()
		m.timer.Stop()
		m.release(Totals{m.upload.Load(), m.download.Load()}, context.Cause(m.ctx))
	})
	return err
}
