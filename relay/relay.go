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

func (buffers *Buffers) pump(ctx context.Context, from, to net.Conn, count *atomic.Uint64, rates *atomic.Pointer[ratelimit.Limiter], active *atomic.Int64, frameSize int, total *uint64) error {
	buf := buffers.start(frameSize)
	defer func() { buffers.release(buf) }()
	_, plainTCP := to.(*net.TCPConn)
	transferred := 0
	for {
		size := len(buf)
		if frameSize > 0 && frameSize <= size {
			size -= size % frameSize
		}
		n, err := from.Read(buf[:size])
		if n > 0 {
			active.Store(time.Now().UnixNano())
			limit := rates.Load()
			if limit != nil {
				if e := waitN(ctx, limit, n); e != nil {
					return e
				}
			}
			written, e := to.Write(buf[:n])
			count.Add(uint64(written))
			*total += uint64(written)
			if e != nil {
				return e
			}
			if written != n {
				return io.ErrShortWrite
			}
			switch len(buf) {
			case Small:
				transferred += n
				if transferred >= Large {
					buf = buffers.promote(buf)
					transferred = 0
				}
			case medium, Large:
				if len(buf) == Large && (!plainTCP || limit != nil) {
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
		results <- result{remote, buffers.pump(ctx, local, remote, &c.Upload, &b.up, &active, 0, &total.Upload)}
	}()
	go func() {
		results <- result{local, buffers.pump(ctx, remote, local, &c.Download, &b.down, &active, frameSize, &total.Download)}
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
