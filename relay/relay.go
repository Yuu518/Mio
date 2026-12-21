package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/ratelimit"
	"mio/protocol"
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

func (d direction) write(ctx context.Context, write func([]byte) (int, error), data []byte) error {
	if err := d.received(ctx, len(data)); err != nil {
		return err
	}
	n, err := write(data)
	d.sent(n)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

type chunkSchedule struct {
	last int64
	busy bool
}

func (s *chunkSchedule) active(now int64, small bool) bool {
	if !small {
		*s = chunkSchedule{}
		return false
	}
	recent := s.last != 0 && now-s.last < int64(4*time.Millisecond)
	active := recent || s.busy
	s.last, s.busy = now, recent
	return active
}

func (buffers *Buffers) forwardChunks(ctx context.Context, src protocol.StreamReader, dst net.Conn, d direction) error {
	buffers.chunkReaders.Add(1)
	defer buffers.chunkReaders.Add(-1)
	policy, ok := src.(interface{ YieldAfterChunk(bool) bool })
	var schedule chunkSchedule
	var yieldAt int64
	if ok {
		yieldAt = int64(16 * runtime.GOMAXPROCS(0))
	}
	write := dst.Write
	for {
		b, err := src.ReadChunk()
		if b != nil {
			var writeErr error
			data := b.Bytes()
			if len(data) > 0 {
				writeErr = d.write(ctx, write, data)
			}
			b.Release()
			if writeErr != nil {
				return writeErr
			}
			if ok && err == nil {
				small := len(data) > 0 && len(data) <= 2048 && buffers.chunkReaders.Load() >= yieldAt
				if policy.YieldAfterChunk(schedule.active(d.active.Load(), small)) {
					runtime.Gosched()
				}
			}
		} else if err == nil {
			return io.ErrNoProgress
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

var spliceTCP func(context.Context, *net.TCPConn, *net.TCPConn, direction) (bool, error)

func prepareWrite(to net.Conn, buf []byte, frameSize int) ([]byte, func([]byte) (int, error)) {
	write := to.Write
	if w, ok := to.(protocol.StreamWriter); ok {
		buf, write = w.PrepareWrite(buf)
	}
	if frameSize > 0 && frameSize <= len(buf) {
		buf = buf[:len(buf)-len(buf)%frameSize]
	}
	return buf, write
}

func (buffers *Buffers) writeBuffer(w protocol.BufferedStreamWriter, current, size int, reserve int64) protocol.Buffer {
	if buffers.spare.Load() < reserve+int64(size-current) {
		return nil
	}
	b := w.WriteBuffer(size)
	if !buffers.claim(len(b.Bytes())-current, reserve) {
		b.Release()
		return nil
	}
	return b
}

func (buffers *Buffers) pump(ctx context.Context, from, to net.Conn, d direction, buf []byte, frameSize int) error {
	if buf == nil {
		if w, ok := to.(protocol.BufferedStreamWriter); ok {
			if frame := buffers.writeBuffer(w, Small, medium, buffers.promotionReserve); frame != nil {
				return buffers.pumpFrames(ctx, from, w, d, frame)
			}
		}
		buf = buffers.download()
	}
	defer func() { buffers.release(buf) }()
	src, _ := from.(*net.TCPConn)
	dst, plainTCP := to.(*net.TCPConn)
	direct := spliceTCP != nil && src != nil && plainTCP && frameSize == 0
	policy, ok := to.(interface{ PreferLargeBuffer() bool })
	early := ok && policy.PreferLargeBuffer()
	transferred := 0
	data, write := prepareWrite(to, buf, frameSize)
	for {
		n, err := from.Read(data)
		if n > 0 {
			if e := d.write(ctx, write, data[:n]); e != nil {
				return e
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
			size := len(buf)
			switch size {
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
				if (transferred >= 512<<10 || early && size == medium) && n >= size/2 {
					buf = buffers.promote(buf)
					early = false
					transferred = 0
				}
			}
			if size != len(buf) {
				data, write = prepareWrite(to, buf, frameSize)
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

func (buffers *Buffers) pumpFrames(ctx context.Context, from net.Conn, to protocol.BufferedStreamWriter, d direction, b protocol.Buffer) error {
	defer func() {
		buffers.spare.Add(int64(len(b.Bytes()) - Small))
		b.Release()
	}()
	data, write := to.PrepareWrite(b.Bytes())
	transferred, full := 0, 0
	large := false
	for {
		n, err := from.Read(data)
		if n > 0 {
			if e := d.write(ctx, write, data[:n]); e != nil {
				return e
			}
			if !large {
				transferred = min(512<<10, transferred+n)
				if n == len(data) {
					full++
				} else {
					full = 0
				}
				if full >= 2 || transferred >= 512<<10 && n >= medium/2 {
					if next := buffers.writeBuffer(to, len(b.Bytes()), Large, 0); next != nil {
						b.Release()
						b = next
						data, write = to.PrepareWrite(b.Bytes())
						large = true
					}
					full, transferred = 0, 0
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
	var upload, download atomic.Int64
	upload.Store(time.Now().UnixNano())
	type result struct {
		dst net.Conn
		err error
	}
	results := make(chan result, 2)
	go func() {
		up := direction{&c.Upload, &b.up, &upload, &total.Upload}
		if reader, ok := local.(protocol.StreamReader); ok {
			results <- result{remote, buffers.forwardChunks(ctx, reader, remote, up)}
		} else {
			results <- result{remote, buffers.pump(ctx, local, remote, up, take(buffers.small, Small), 0)}
		}
	}()
	go func() {
		down := direction{&c.Download, &b.down, &download, &total.Download}
		results <- result{local, buffers.pump(ctx, remote, local, down, nil, frameSize)}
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
				last := max(upload.Load(), download.Load())
				if remaining := idle - time.Since(time.Unix(0, last)); remaining > 0 {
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
