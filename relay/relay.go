package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/ratelimit"
)

type Totals struct{ Upload, Download uint64 }

type Bandwidth struct {
	up, down atomic.Pointer[ratelimit.Limiter]
}

func (b *Bandwidth) Update(up, down int64) {
	b.up.Store(ratelimit.New(up, Large))
	b.down.Store(ratelimit.New(down, Large))
}

func (b *Bandwidth) Share(other *Bandwidth) {
	b.up.Store(other.up.Load())
	b.down.Store(other.down.Load())
}

type direction struct {
	count  *atomic.Uint64
	rates  *atomic.Pointer[ratelimit.Limiter]
	active *atomic.Int64
	total  *uint64
}

func (d direction) received(ctx context.Context, n int) error {
	d.active.Store(time.Now().UnixNano())
	if limit := d.rates.Load(); limit != nil {
		return waitN(ctx, limit, n)
	}
	return nil
}

func (d direction) sent(n int) {
	d.count.Add(uint64(n))
	*d.total += uint64(n)
}

var spliceTCP func(context.Context, *net.TCPConn, *net.TCPConn, direction) (bool, error)

func (buffers *Buffers) pump(ctx context.Context, from, to net.Conn, d direction, buf []byte, frameSize int) error {
	defer func() { buffers.release(buf) }()
	src, _ := from.(*net.TCPConn)
	dst, plainTCP := to.(*net.TCPConn)
	direct := spliceTCP != nil && src != nil && plainTCP && frameSize == 0
	transferred := 0
	for {
		size := len(buf)
		if frameSize > 0 && frameSize <= size {
			size -= size % frameSize
		}
		n, err := from.Read(buf[:size])
		if n > 0 {
			if e := d.received(ctx, n); e != nil {
				return e
			}
			written, e := to.Write(buf[:n])
			d.sent(written)
			if e != nil {
				return e
			}
			if written != n {
				return io.ErrShortWrite
			}
			if direct && err == nil && n >= Small {
				direct = false
				if d.rates.Load() == nil && buffers.claim(Bulk, buffers.promotionReserve) {
					handled, e := spliceTCP(ctx, src, dst, d)
					buffers.spare.Add(Bulk)
					if handled {
						return e
					}
				}
			}
			switch len(buf) {
			case Small:
				transferred += n
				if transferred >= Large {
					buf = buffers.promote(buf)
					transferred = 0
				}
			case medium, Large:
				if len(buf) == Large && (!plainTCP || d.rates.Load() != nil) {
					break
				}
				transferred = min(512<<10, transferred+n)
				if transferred >= 512<<10 && n >= len(buf)/2 {
					buf = buffers.promote(buf)
					transferred = 0
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (buffers *Buffers) TCP(ctx context.Context, local, remote net.Conn, c *accounting.Counter, b *Bandwidth, idle, half time.Duration) error {
	return buffers.Transfer(ctx, local, remote, c, b, idle, half, 0, &Totals{})
}

func (buffers *Buffers) Transfer(ctx context.Context, local, remote net.Conn, c *accounting.Counter, b *Bandwidth, idle, half time.Duration, frameSize int, total *Totals) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var active atomic.Int64
	active.Store(time.Now().UnixNano())
	type result struct {
		dst net.Conn
		err error
	}
	results := make(chan result, 2)
	go func() {
		up := direction{&c.Upload, &b.up, &active, &total.Upload}
		results <- result{remote, buffers.pump(ctx, local, remote, up, take(buffers.small, Small), 0)}
	}()
	go func() {
		down := direction{&c.Download, &b.down, &active, &total.Download}
		results <- result{local, buffers.pump(ctx, remote, local, down, buffers.download(), frameSize)}
	}()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	left := 2
	var reason error
loop:
	for left > 0 {
		select {
		case r := <-results:
			left--
			if r.err != nil {
				reason = r.err
				break loop
			}
			if w, ok := r.dst.(interface{ CloseWrite() error }); ok {
				w.CloseWrite()
			}
			timer.Reset(half)
		case <-timer.C:
			if left == 2 {
				if remaining := idle - time.Since(time.Unix(0, active.Load())); remaining > 0 {
					timer.Reset(remaining)
					continue
				}
			}
			reason = context.DeadlineExceeded
			break loop
		case <-ctx.Done():
			reason = ctx.Err()
			break loop
		}
	}
	cancel()
	remote.Close()
	if left > 0 {
		if local.SetDeadline(time.Now()) != nil {
			local.Close()
		}
	}
	for ; left > 0; left-- {
		<-results
	}
	return reason
}
