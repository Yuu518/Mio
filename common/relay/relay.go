package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"mio/adapter"
	"mio/common/bittorrent"
	"mio/common/ratelimit"
	"mio/common/tcpio"
	"mio/service/accounting"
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

type uploadFilter struct {
	prefix  *bittorrent.Prefix
	dst     net.Conn
	cancel  context.CancelCauseFunc
	allowed bool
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

func (f *uploadFilter) inspect(ctx context.Context, d direction, data []byte) (bool, error) {
	if f.prefix == nil {
		if !bittorrent.IsPrefix(data) {
			f.allowed = true
			return true, nil
		}
		dst := f.dst
		f.prefix = bittorrent.NewPrefix(func(p []byte) error {
			return d.write(ctx, dst.Write, p)
		}, f.cancel)
	}
	forward, err := f.prefix.Forward(data)
	f.allowed = f.prefix.Allowed()
	return forward, err
}

func (d direction) forward(ctx context.Context, write func([]byte) (int, error), data []byte, filter *uploadFilter) error {
	if filter != nil && !filter.allowed {
		if forward, err := filter.inspect(ctx, d, data); err != nil || !forward {
			return err
		}
	}
	return d.write(ctx, write, data)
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

func (d direction) writeBuffers(ctx context.Context, dst io.Writer, vec *net.Buffers, slices [][]byte, total int) error {
	if err := d.received(ctx, total); err != nil {
		return err
	}
	*vec = slices
	var n int64
	var err error
	if w, ok := dst.(interface {
		WriteBuffers(*net.Buffers) (int64, error)
	}); ok {
		n, err = w.WriteBuffers(vec)
	} else {
		n, err = vec.WriteTo(dst)
	}
	*vec = nil
	d.sent(int(n))
	if err == nil && int(n) != total {
		return io.ErrShortWrite
	}
	return err
}

func readTCPConn(c net.Conn) *net.TCPConn {
	if tcp, ok := c.(*net.TCPConn); ok {
		return tcp
	}
	if r, ok := c.(adapter.TCPReader); ok {
		return r.ReadTCPConn()
	}
	return nil
}

func writeTCPConn(c net.Conn) *net.TCPConn {
	if tcp, ok := c.(*net.TCPConn); ok {
		return tcp
	}
	if w, ok := c.(adapter.TCPWriter); ok {
		return w.WriteTCPConn()
	}
	return nil
}

func vectorWriter(c net.Conn) io.Writer {
	switch c.(type) {
	case *net.TCPConn, *net.UnixConn:
		return c
	}
	if tcp := writeTCPConn(c); tcp != nil {
		return tcp
	}
	return nil
}

func prefersLargeBuffer(c net.Conn) bool {
	policy, ok := c.(interface{ PreferLargeBuffer() bool })
	return ok && policy.PreferLargeBuffer()
}

const maxChunkBatch = 8

type chunkBatch struct {
	chunks [maxChunkBatch]adapter.Buffer
	slices [maxChunkBatch][]byte
	vec    net.Buffers
}

func releaseChunks(chunks []adapter.Buffer) {
	for i, b := range chunks {
		if b != nil {
			b.Release()
			chunks[i] = nil
		}
	}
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

func (buffers *Buffers) forwardChunks(ctx context.Context, src adapter.StreamReader, dst net.Conn, d direction, filter *uploadFilter) error {
	buffers.chunkReaders.Add(1)
	defer buffers.chunkReaders.Add(-1)
	policy, ok := src.(interface{ YieldAfterChunk(bool) bool })
	var schedule chunkSchedule
	var yieldAt int64
	if ok {
		yieldAt = int64(16 * runtime.GOMAXPROCS(0))
	}
	buffered, hasBuffered := src.(adapter.BufferedStreamReader)
	var rawDst io.Writer
	if hasBuffered {
		rawDst = vectorWriter(dst)
		_, dynamic := dst.(adapter.TCPWriter)
		hasBuffered = rawDst != nil || dynamic
	}
	var batch *chunkBatch
	write := dst.Write
	if _, ok := src.(adapter.FramedConn); ok {
		writer := tcpio.New(dst)
		write = writer.Write
		if _, ok := dst.(*net.TCPConn); ok {
			rawDst = writer
		}
	}
	for {
		b, err := src.ReadChunk()
		if b != nil {
			data := b.Bytes()
			total, count := len(data), 1
			if hasBuffered && err == nil && total > 0 && (filter == nil || filter.allowed) && d.rates.Load() == nil {
				if rawDst == nil {
					rawDst = vectorWriter(dst)
				}
				for rawDst != nil && count < maxChunkBatch && total < Bulk {
					var next adapter.Buffer
					next, err = buffered.TryReadChunk()
					if next == nil {
						break
					}
					chunk := next.Bytes()
					if len(chunk) == 0 {
						next.Release()
						break
					}
					if batch == nil {
						batch = new(chunkBatch)
					}
					batch.chunks[count] = next
					batch.slices[count] = chunk
					total += len(chunk)
					count++
					if err != nil {
						break
					}
				}
			}
			var writeErr error
			if count > 1 {
				batch.chunks[0], batch.slices[0] = b, data
				if first, ok := b.(interface{ AppendTail([]byte) bool }); count == 2 && ok && first.AppendTail(batch.slices[1]) {
					writeErr = d.write(ctx, write, b.Bytes())
				} else {
					writeErr = d.writeBuffers(ctx, rawDst, &batch.vec, batch.slices[:count], total)
				}
				releaseChunks(batch.chunks[:count])
				clear(batch.slices[:count])
			} else {
				if total > 0 {
					writeErr = d.forward(ctx, write, data, filter)
				}
				b.Release()
			}
			if writeErr != nil {
				return writeErr
			}
			if ok && err == nil {
				small := total > 0 && total/count <= 2048 && buffers.chunkReaders.Load() >= yieldAt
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
var tryWriteTCP func(*net.TCPConn, []byte) int
var waitReadTCP func(*net.TCPConn) error

func (buffers *Buffers) idleReader(from net.Conn, to any, n int, schedule *chunkSchedule, active *atomic.Int64) *net.TCPConn {
	if waitReadTCP == nil || n > 2048 || buffers.chunkReaders.Load() < 64 {
		return nil
	}
	if _, ok := to.(adapter.FramedConn); !ok || schedule.active(active.Load(), true) {
		return nil
	}
	tcp, _ := from.(*net.TCPConn)
	return tcp
}

func prepareWrite(to net.Conn, buf []byte, frameSize int) ([]byte, func([]byte) (int, error)) {
	write := to.Write
	if w, ok := to.(adapter.StreamWriter); ok {
		buf, write = w.PrepareWrite(buf)
	}
	if frameSize > 0 && frameSize <= len(buf) {
		buf = buf[:len(buf)-len(buf)%frameSize]
	}
	return buf, write
}

func (buffers *Buffers) writeBuffer(w adapter.BufferedStreamWriter, current, size int, reserve int64) adapter.Buffer {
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

func (buffers *Buffers) pump(ctx context.Context, from, to net.Conn, d direction, buf []byte, frameSize int, filter *uploadFilter) error {
	if buf == nil {
		if w, ok := to.(adapter.BufferedStreamWriter); ok {
			if frame := buffers.writeBuffer(w, Small, medium, buffers.promotionReserve); frame != nil {
				return buffers.pumpFrames(ctx, from, w, d, frame)
			}
		}
		buf = buffers.download()
	}
	defer func() { buffers.release(buf) }()
	src := readTCPConn(from)
	_, dynamicSrc := from.(adapter.TCPReader)
	dst := writeTCPConn(to)
	_, dynamicDst := to.(adapter.TCPWriter)
	plainTCP := dst != nil
	spliced := spliceTCP == nil || frameSize != 0 || (src == nil && !dynamicSrc) || (!plainTCP && !dynamicDst)
	early := prefersLargeBuffer(to) || prefersLargeBuffer(from)
	transferred, full := 0, 0
	var schedule chunkSchedule
	data, write := prepareWrite(to, buf, frameSize)
	read := from.Read
	if _, ok := to.(adapter.FramedConn); ok {
		read = tcpio.New(from).Read
	}
	for {
		n, err := read(data)
		if n > 0 {
			if e := d.forward(ctx, write, data[:n], filter); e != nil {
				return e
			}
			if !plainTCP && dynamicDst {
				dst = writeTCPConn(to)
				plainTCP = dst != nil
			}
			if !spliced && err == nil && n >= Small && (filter == nil || filter.allowed) {
				if src == nil && dynamicSrc {
					src = readTCPConn(from)
				}
				if src != nil && plainTCP {
					spliced = true
					if d.rates.Load() == nil && buffers.claim(Bulk, buffers.promotionReserve) {
						handled, e := spliceTCP(ctx, src, dst, d)
						buffers.spare.Add(Bulk)
						if handled {
							return e
						}
					}
				}
			}
			size := len(buf)
			switch size {
			case Small:
				transferred += n
				if n == len(data) {
					full++
				} else {
					full = 0
				}
				if full >= 2 || transferred >= Large {
					buf = buffers.promote(buf)
					full, transferred = 0, 0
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
			} else if err == nil && frameSize > 0 && size == medium {
				if tcp := buffers.idleReader(from, to, n, &schedule, d.active); tcp != nil {
					buffers.recycle(buf)
					buf, data, write = nil, nil, nil
					err = waitReadTCP(tcp)
					buf = take(buffers.medium, size)
					data, write = prepareWrite(to, buf, frameSize)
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

func (buffers *Buffers) pumpFrames(ctx context.Context, from net.Conn, to adapter.BufferedStreamWriter, d direction, b adapter.Buffer) error {
	defer func() {
		buffers.spare.Add(int64(len(b.Bytes()) - Small))
		b.Release()
	}()
	data, write := to.PrepareWrite(b.Bytes())
	transferred, full := 0, 0
	var schedule chunkSchedule
	large := false
	reader := tcpio.New(from)
	for {
		n, err := reader.Read(data)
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
			if err == nil {
				if tcp := buffers.idleReader(from, to, n, &schedule, d.active); tcp != nil {
					size := medium
					if large {
						size = Large
					}
					b.Release()
					b, data, write = nil, nil, nil
					err = waitReadTCP(tcp)
					b = to.WriteBuffer(size)
					data, write = to.PrepareWrite(b.Bytes())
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
	return buffers.Transfer(ctx, local, remote, c, b, idle, half, 0, false, &Totals{})
}

func (buffers *Buffers) Transfer(ctx context.Context, local, remote net.Conn, c *accounting.Counter, b *Bandwidth, idle, half time.Duration, frameSize int, blockBitTorrent bool, total *Totals) error {
	if dst, ok := remote.(*net.TCPConn); ok && !blockBitTorrent {
		if src, ok := local.(adapter.FramedConn); ok {
			return buffers.transferFrames(ctx, src, dst, c, b, idle, half, frameSize, total)
		}
	}
	return buffers.transfer(ctx, local, remote, c, b, idle, half, frameSize, blockBitTorrent, total, nil)
}

func (buffers *Buffers) transferFrames(ctx context.Context, local adapter.FramedConn, remote *net.TCPConn, c *accounting.Counter, b *Bandwidth, idle, half time.Duration, frameSize int, total *Totals) error {
	var upload, download atomic.Int64
	up := direction{&c.Upload, &b.up, &upload, &total.Upload}
	if data := local.InitialPayload(); len(data) > 0 && tryWriteTCP != nil && b.up.Load() == nil && ctx.Err() == nil {
		if n := tryWriteTCP(remote, data); n > 0 {
			local.DiscardInitialPayload(n)
			up.sent(n)
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer remote.Close()
	upload.Store(time.Now().UnixNano())
	var mu sync.Mutex
	var timer *time.Timer
	var deadline time.Time
	mu.Lock()
	timer = time.AfterFunc(idle, func() {
		mu.Lock()
		defer mu.Unlock()
		if timer == nil {
			return
		}
		remaining := time.Until(deadline)
		if deadline.IsZero() {
			remaining = idle - time.Since(time.Unix(0, max(upload.Load(), download.Load())))
		}
		if remaining > 0 {
			timer.Reset(remaining)
		} else {
			cancel(context.DeadlineExceeded)
		}
	})
	mu.Unlock()
	var done sync.WaitGroup
	done.Add(1)
	stop := context.AfterFunc(ctx, func() {
		defer done.Done()
		remote.Close()
		if local.SetDeadline(time.Now()) != nil {
			local.Close()
		}
	})
	finish := func(dst net.Conn, err error) {
		if err != nil {
			cancel(err)
			return
		}
		if w, ok := dst.(interface{ CloseWrite() error }); ok {
			w.CloseWrite()
		}
		mu.Lock()
		if deadline.IsZero() {
			deadline = time.Now().Add(half)
			timer.Reset(half)
		}
		mu.Unlock()
	}
	var worker sync.WaitGroup
	worker.Go(func() {
		down := direction{&c.Download, &b.down, &download, &total.Download}
		finish(local, buffers.pump(ctx, remote, local, down, nil, frameSize, nil))
	})
	finish(remote, buffers.forwardChunks(ctx, local, remote, up, nil))
	worker.Wait()
	mu.Lock()
	timer.Stop()
	timer = nil
	mu.Unlock()
	if stop() {
		done.Done()
	}
	done.Wait()
	return context.Cause(ctx)
}

func (buffers *Buffers) transfer(ctx context.Context, local, remote net.Conn, c *accounting.Counter, b *Bandwidth, idle, half time.Duration, frameSize int, blockBitTorrent bool, total *Totals, pending *pendingDial) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var upload, download atomic.Int64
	upload.Store(time.Now().UnixNano())
	type result struct {
		dst net.Conn
		err error
	}
	results := make(chan result, 2)
	initial := remote
	go func() {
		remote := initial
		up := direction{&c.Upload, &b.up, &upload, &total.Upload}
		var filter *uploadFilter
		var err error
		if pending != nil {
			remote, err = pending.inspect(ctx, local, up, cancel)
			if err != nil {
				if remote != nil && errors.Is(err, io.EOF) {
					err = nil
				}
				results <- result{remote, err}
				return
			}
		} else if blockBitTorrent {
			filter = &uploadFilter{dst: remote, cancel: cancel}
		}
		if reader, ok := local.(adapter.StreamReader); ok {
			err = buffers.forwardChunks(ctx, reader, remote, up, filter)
		} else {
			var uploadBuf []byte
			if prefersLargeBuffer(local) {
				uploadBuf = buffers.download()
			} else {
				uploadBuf = take(buffers.small, Small)
			}
			err = buffers.pump(ctx, local, remote, up, uploadBuf, 0, filter)
		}
		if filter != nil && filter.prefix != nil {
			if flushErr := filter.prefix.Flush(); err == nil {
				err = flushErr
			}
		}
		results <- result{remote, err}
	}()
	startDownload := func(remote net.Conn) {
		go func() {
			down := direction{&c.Download, &b.down, &download, &total.Download}
			results <- result{local, buffers.pump(ctx, remote, local, down, nil, frameSize, nil)}
		}()
	}
	var ready <-chan net.Conn
	left := 1
	if pending != nil {
		ready = pending.ready
	} else {
		left++
		startDownload(remote)
	}
	timer := time.NewTimer(idle)
	defer timer.Stop()
	var reason error
loop:
	for left > 0 {
		select {
		case remote = <-ready:
			ready = nil
			left++
			startDownload(remote)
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
			if left == 2 || ready != nil {
				last := max(upload.Load(), download.Load())
				if remaining := idle - time.Since(time.Unix(0, last)); remaining > 0 {
					timer.Reset(remaining)
					continue
				}
			}
			reason = context.DeadlineExceeded
			break loop
		case <-ctx.Done():
			reason = context.Cause(ctx)
			break loop
		}
	}
	cancel(nil)
	if ready != nil {
		pending.cancel()
	} else {
		remote.Close()
	}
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
