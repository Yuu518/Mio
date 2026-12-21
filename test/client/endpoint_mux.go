package testclient

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type muxBaseDialer struct {
	N.Dialer
	endpoint *Endpoint
	baseCtx  context.Context
	mu       sync.Mutex
	closed   bool
	closers  []func()
}

func (d *muxBaseDialer) DialContext(ctx context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	parent := d.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	carrierCtx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, cancel)
	carrier, cleanup, err := d.endpoint.dialCarrier(carrierCtx)
	if err != nil {
		stop()
		cancel()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	c, err := d.endpoint.dialStreamProtocol(carrier, dst)
	stop()
	if err != nil {
		cancel()
		cleanup()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	fullCleanup := func() {
		cancel()
		cleanup()
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = c.Close()
		fullCleanup()
		return nil, net.ErrClosed
	}
	d.closers = append(d.closers, fullCleanup)
	d.mu.Unlock()
	return c, nil
}

func (d *muxBaseDialer) closeAll() {
	d.mu.Lock()
	d.closed = true
	list := slices.Clone(d.closers)
	d.closers = nil
	d.mu.Unlock()
	for _, fn := range list {
		fn()
	}
}
