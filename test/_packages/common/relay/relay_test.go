package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"mio/adapter"
	"mio/service/accounting"
	"mio/test/testutil"
)

func pair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestShutdownAndIdle(t *testing.T) {
	buffers, _ := NewBuffers(1, 1<<20, 1<<18)
	for _, interrupt := range []bool{true, false} {
		a, b := pair(t)
		c, d := pair(t)
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan error, 1)
		go func() {
			ready <- buffers.TCP(ctx, b, c, &accounting.Counter{}, &Bandwidth{}, 50*time.Millisecond, time.Second)
			b.Close()
		}()
		if interrupt {
			cancel()
		}
		select {
		case err := <-ready:
			if err == nil {
				t.Error("unexpected nil error")
			}
		case <-time.After(time.Second):
			t.Error("pump not stopped")
		}
		cancel()
		a.Close()
		d.Close()
	}
}

func TestChunkSchedule(t *testing.T) {
	var schedule chunkSchedule
	now := time.Second
	for i, step := range []struct {
		gap           time.Duration
		small, active bool
	}{
		{0, true, false},
		{time.Millisecond, true, true},
		{4 * time.Millisecond, true, true},
		{4 * time.Millisecond, true, false},
		{time.Millisecond, true, true},
		{time.Millisecond, false, false},
		{time.Millisecond, true, false},
		{time.Millisecond, true, true},
	} {
		now += step.gap
		if got := schedule.active(int64(now), step.small); got != step.active {
			t.Fatalf("step %d: active = %t", i, got)
		}
	}
}

func TestTransferActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		buffers, err := NewBuffers(1, 1<<20, 1<<18)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		c, d := net.Pipe()
		defer a.Close()
		defer b.Close()
		defer c.Close()
		defer d.Close()
		done := make(chan error, 1)
		go func() {
			done <- buffers.TCP(t.Context(), b, c, &accounting.Counter{}, &Bandwidth{}, time.Minute, time.Second)
		}()
		go io.Copy(io.Discard, a)
		go io.Copy(io.Discard, d)
		synctest.Wait()
		for _, peer := range []net.Conn{a, d, a, d} {
			time.Sleep(40 * time.Second)
			if _, err := peer.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case err := <-done:
			if err != context.DeadlineExceeded {
				t.Fatal(err)
			}
		default:
			t.Fatal("idle transfer did not stop")
		}
	})
}

func TestBitTorrentPrefix(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, want string
		delay              time.Duration
		blocked            bool
	}{
		{"fragmented", "Torrent protocol", "", 0, true},
		{"slow", "Torrent protocol", "\x13Bit", time.Second, true},
		{"mismatch", "coin", "\x13Bitcoin", 0, false},
		{"timeout", "coin", "\x13Bitcoin", time.Second, false},
		{"eof", "", "\x13Bit", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				buffers, err := NewBuffers(1, 1<<20, 0)
				if err != nil {
					t.Fatal(err)
				}
				client, local := net.Pipe()
				remote, server := net.Pipe()
				defer local.Close()
				defer server.Close()
				defer client.Close()
				var count accounting.Counter
				var total Totals
				done := make(chan error, 1)
				go func() {
					done <- buffers.Transfer(t.Context(), local, remote, &count, &Bandwidth{}, time.Minute, time.Second, 0, true, &total)
				}()
				var got bytes.Buffer
				read := make(chan error, 1)
				go func() {
					if tc.blocked {
						_, err := io.Copy(&got, server)
						read <- err
						return
					}
					_, err := io.CopyN(&got, server, int64(len(tc.want)))
					server.Close()
					read <- err
				}()
				if _, err := io.WriteString(client, "\x13Bit"); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if count.Upload.Load() != 0 {
					t.Fatal("pending prefix counted before delivery")
				}
				time.Sleep(tc.delay)
				synctest.Wait()
				if tc.delay > 0 && count.Upload.Load() != 4 {
					t.Fatal("prefix not flushed on timeout")
				}
				if tc.suffix != "" {
					if _, err := io.WriteString(client, tc.suffix); err != nil {
						t.Fatal(err)
					}
				}
				client.Close()
				err = <-done
				if (err != nil) != tc.blocked {
					t.Fatal(err)
				}
				if err := <-read; err != nil || got.String() != tc.want || total.Upload != uint64(got.Len()) || count.Upload.Load() != total.Upload {
					t.Fatal(err, got.Bytes(), total, count.Upload.Load())
				}
			})
		})
	}
}

func TestBitTorrentPendingDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		wait time.Duration
		want error
	}{
		{"canceled", 299 * time.Millisecond, context.Canceled},
		{"failed", 300 * time.Millisecond, net.ErrClosed},
		{"stalled", time.Second, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				buffers, err := NewBuffers(1, 1<<20, 0)
				if err != nil {
					t.Fatal(err)
				}
				client, local := net.Pipe()
				defer local.Close()
				defer client.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls int
				dial := func() (net.Conn, error) {
					calls++
					if tc.name == "stalled" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, net.ErrClosed
				}
				var count accounting.Counter
				var total Totals
				done := make(chan error, 1)
				go func() {
					done <- buffers.TransferPending(ctx, local, dial, cancel, &count, &Bandwidth{}, time.Second, time.Second, 0, &total)
				}()
				if _, err := io.WriteString(client, "\x13Bit"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(tc.wait)
				synctest.Wait()
				if tc.name == "canceled" {
					cancel()
				}
				if err := <-done; !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				time.Sleep(time.Second)
				if calls > 1 || (calls == 0) != (tc.name == "canceled") || total.Upload != 0 || count.Upload.Load() != 0 {
					t.Fatal(calls, total, count.Upload.Load())
				}
			})
		})
	}
}

type failedWriteConn struct{ net.Conn }

func (c failedWriteConn) Write([]byte) (int, error) { return 1, io.ErrShortWrite }

func TestBitTorrentPrefixWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		buffers, err := NewBuffers(1, 1<<20, 0)
		if err != nil {
			t.Fatal(err)
		}
		client, local := net.Pipe()
		remote, server := net.Pipe()
		defer client.Close()
		defer local.Close()
		defer server.Close()
		var count accounting.Counter
		var total Totals
		done := make(chan error, 1)
		go func() {
			done <- buffers.Transfer(t.Context(), local, failedWriteConn{remote}, &count, &Bandwidth{}, time.Minute, time.Second, 0, true, &total)
		}()
		if _, err := io.WriteString(client, "\x13Bit"); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, io.ErrShortWrite) || count.Upload.Load() != 1 || total.Upload != 1 {
				t.Fatal(err, total, count.Upload.Load())
			}
		case <-time.After(time.Second):
			t.Fatal("prefix write failure did not stop the transfer")
		}
	})
}

func TestBufferBudget(t *testing.T) {
	if _, err := NewBuffers(3, Small, 0); err == nil {
		t.Fatal("underfunded buffer budget")
	}
	b, err := NewBuffers(2, 4*Small+Large, 2*Small)
	if err != nil {
		t.Fatal(err)
	}
	first := b.promote(take(b.small, Small))
	second := b.promote(take(b.small, Small))
	if len(first) != Large || len(second) != Small {
		t.Fatal("buffer budget exceeded")
	}
	b.release(first)
	second = b.promote(second)
	if len(second) != Large {
		t.Fatal("buffer allowance leaked")
	}
	b.release(second)
	if len(b.small)*Small+len(b.large)*Large > 2*Small {
		t.Fatal("idle pool exceeds budget")
	}
}

func TestDownloadBufferBudget(t *testing.T) {
	const extra = 96 << 10
	b, err := NewBuffers(4, 8*Small+extra, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		first, second, third := b.download(), b.download(), b.download()
		if len(first) != 32<<10 || len(second) != 32<<10 || len(third) != Small {
			t.Fatal("unexpected initial buffers", len(first), len(second), len(third))
		}
		first, second = b.promote(first), b.promote(second)
		if len(first) != Large || len(second) != 32<<10 || b.spare.Load() < 0 {
			t.Fatal("promotion exceeded budget or lost the reserve")
		}
		b.release(first)
		b.release(second)
		b.release(third)
		if b.spare.Load() != extra {
			t.Fatal("download allowance leaked")
		}
	}
}

func TestMeterReleasesIdleConnection(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan struct{})
	c := Meter(t.Context(), a, &accounting.Counter{}, &Bandwidth{}, 60*time.Millisecond, func(Totals, error) { close(done) })
	defer c.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle metered connection was not released")
	}
	if _, err := c.Write([]byte{1}); err == nil {
		t.Fatal("write after idle timeout")
	}
}

func TestMeterIdleDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		done := make(chan error, 1)
		c := Meter(t.Context(), a, &accounting.Counter{}, &Bandwidth{}, time.Minute, func(total Totals, err error) {
			if total.Upload != 3 || total.Download != 0 {
				t.Error(total)
			}
			done <- err
		})
		defer c.Close()
		go io.Copy(io.Discard, b)
		go c.Read(make([]byte, 1))
		for range 3 {
			time.Sleep(40 * time.Second)
			if n, err := c.Write([]byte{1}); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case err := <-done:
			if err != context.DeadlineExceeded {
				t.Fatal(err)
			}
		default:
			t.Fatal("idle connection still blocked in Read")
		}
	})
}

func TestBulkAndPacketBudgets(t *testing.T) {
	const idle = 2 << 20
	b, err := NewBuffers(128, 256*Small+Bulk, idle)
	if err != nil {
		t.Fatal(err)
	}
	first := b.promote(b.promote(take(b.small, Small)))
	second := b.promote(take(b.small, Small))
	if len(first) != Bulk || len(second) != Small || b.spare.Load() != Small {
		t.Fatal("promotion exceeded active budget")
	}
	b.release(first)
	b.release(second)
	if b.spare.Load() != Bulk {
		t.Fatal("bulk allowance not reclaimed")
	}
	pooled := cap(b.small)*Small + cap(b.medium)*medium + cap(b.large)*Large + cap(b.bulk)*Bulk
	for i := range b.packets {
		p := &b.packets[i]
		pooled += cap(p.small)*smallPacket + cap(p.large)*largePacket
	}
	if pooled > idle {
		t.Fatal("idle budget exceeded", pooled)
	}
	p := b.Packets()
	for _, size := range []int{0, 1, 256, 257, 1200, 1536, 1537, 65535} {
		data := p.Take(size)
		if len(data) != size || cap(data) != PacketSize(size) {
			t.Fatal(size, len(data), cap(data))
		}
		p.Put(data)
		if size <= largePacket {
			next := p.Take(size)
			if &next[:cap(next)][0] != &data[:cap(data)][0] {
				t.Fatal("packet buffer not reused")
			}
			p.Put(next)
		}
	}
}

type sizedConn struct {
	net.Conn
	left, largest, writes int
}

type chunkSource struct {
	data     []byte
	released int
}

func (s *chunkSource) Bytes() []byte { return s.data }
func (s *chunkSource) Release()      { s.released++ }
func (s *chunkSource) ReadChunk() (adapter.Buffer, error) {
	return s, io.EOF
}

type shortWriter struct{ net.Conn }

func (shortWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

type initialConn struct {
	*net.TCPConn
	pending []byte
}

func (c *initialConn) InitialPayload() []byte      { return c.pending }
func (c *initialConn) DiscardInitialPayload(n int) { c.pending = c.pending[n:] }
func (c *initialConn) ReadChunk() (adapter.Buffer, error) {
	if len(c.pending) > 0 {
		b := &chunkSource{data: c.pending}
		c.pending = nil
		return b, nil
	}
	var data [128]byte
	n, err := c.Read(data[:])
	if n == 0 {
		return nil, err
	}
	return &chunkSource{data: data[:n]}, err
}

type bufferedInitialConn struct{ *initialConn }

func (c bufferedInitialConn) WriteBuffer(size int) adapter.Buffer {
	return &chunkSource{data: make([]byte, size)}
}

func (c bufferedInitialConn) PrepareWrite(p []byte) ([]byte, func([]byte) (int, error)) {
	return p, c.Write
}

func TestIdleReader(t *testing.T) {
	if waitReadTCP == nil {
		t.Skip("TCP read readiness unavailable")
	}
	b, _ := NewBuffers(128, 4<<20, 1<<20)
	from, to := new(net.TCPConn), new(initialConn)
	var schedule chunkSchedule
	var active atomic.Int64
	for _, tc := range []struct {
		readers, size, ms int
		wait              bool
	}{{63, 32, 1, false}, {64, 2049, 2, false}, {64, 32, 3, true}, {64, 32, 4, false}, {64, 32, 5, false}, {64, 32, 15, false}, {64, 32, 25, true}} {
		b.chunkReaders.Store(int64(tc.readers))
		active.Store(int64(tc.ms) * int64(time.Millisecond))
		if (b.idleReader(from, to, tc.size, &schedule, &active) != nil) != tc.wait {
			t.Fatal(tc)
		}
	}
}

func TestIdleReaderReset(t *testing.T) {
	if waitReadTCP == nil {
		t.Skip("TCP read readiness unavailable")
	}
	for _, buffered := range []bool{false, true} {
		buffers, _ := NewBuffers(128, 4<<20, 1<<20)
		buffers.chunkReaders.Store(64)
		spare := buffers.spare.Load()
		remote, target := pair(t)
		local, client := pair(t)
		remote.SetReadDeadline(time.Now().Add(3 * time.Second))
		client.SetReadDeadline(time.Now().Add(3 * time.Second))
		if err := target.(*net.TCPConn).SetLinger(0); err != nil {
			t.Fatal(err)
		}
		if _, err := target.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if err := target.Close(); err != nil {
			t.Fatal(err)
		}
		dst := &initialConn{TCPConn: local.(*net.TCPConn)}
		var to net.Conn = dst
		if buffered {
			to = bufferedInitialConn{dst}
		}
		var count atomic.Uint64
		var active atomic.Int64
		var bw Bandwidth
		down := direction{&count, &bw.down, &active, new(uint64)}
		err := buffers.pump(t.Context(), remote, to, down, nil, 16383, nil)
		if !errors.Is(err, syscall.ECONNRESET) || count.Load() != 2 || buffers.spare.Load() != spare {
			t.Fatal(buffered, err, count.Load(), buffers.spare.Load(), spare)
		}
		var got [2]byte
		if _, err := io.ReadFull(client, got[:]); err != nil || string(got[:]) != "ok" {
			t.Fatal(err, got)
		}
	}
}

func TestFramedTransfer(t *testing.T) {
	for _, mode := range []string{"normal", "buffered", "partial", "limited", "idle", "cancel", "half"} {
		t.Run(mode, func(t *testing.T) {
			buffers, _ := NewBuffers(128, 4<<20, 1<<20)
			buffers.chunkReaders.Store(64)
			spare := buffers.spare.Load()
			client, local := pair(t)
			remote, target := pair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client.SetDeadline(time.Now().Add(3 * time.Second))
			target.SetDeadline(time.Now().Add(3 * time.Second))
			var src adapter.FramedConn = &initialConn{local.(*net.TCPConn), []byte("hello")}
			frameSize := 16383
			var c accounting.Counter
			var bw Bandwidth
			var total Totals
			idle, half := time.Second, time.Second
			switch mode {
			case "buffered":
				src = bufferedInitialConn{src.(*initialConn)}
				frameSize = 65535
			case "partial", "limited":
				original := tryWriteTCP
				defer func() { tryWriteTCP = original }()
				if mode == "limited" {
					bw.Update(1<<20, 0)
				}
				tryWriteTCP = func(dst *net.TCPConn, data []byte) int {
					if mode == "limited" {
						t.Error("bypassed limiter")
					}
					n, _ := dst.Write(data[:2])
					return n
				}
			case "idle":
				idle = 50 * time.Millisecond
			case "half":
				half = 50 * time.Millisecond
			}
			done := make(chan error, 1)
			go func() { done <- buffers.Transfer(ctx, src, remote, &c, &bw, idle, half, frameSize, false, &total) }()
			var want error
			switch mode {
			case "cancel":
				cancel()
				want = context.Canceled
			case "idle", "half":
				if mode == "half" {
					client.(*net.TCPConn).CloseWrite()
				}
				want = context.DeadlineExceeded
			default:
				client.Write([]byte("!"))
				client.(*net.TCPConn).CloseWrite()
				if data, err := io.ReadAll(target); err != nil || string(data) != "hello!" {
					t.Fatal(string(data), err)
				}
				for _, msg := range []string{"ok", "again"} {
					target.Write([]byte(msg))
					data := make([]byte, len(msg))
					if _, err := io.ReadFull(client, data); err != nil || string(data) != msg {
						t.Fatal(string(data), err)
					}
				}
				target.(*net.TCPConn).CloseWrite()
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) || buffers.spare.Load() != spare {
					t.Fatal(err, want, buffers.spare.Load(), spare)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("transfer stalled")
			}
			if want == nil && (total.Upload != 6 || total.Download != 7 || c.Upload.Load() != 6 || c.Download.Load() != 7) {
				t.Fatal(total, c.Upload.Load(), c.Download.Load())
			}
		})
	}
}

func TestChunkAccounting(t *testing.T) {
	for _, tc := range []struct {
		dst  net.Conn
		want uint64
		err  error
	}{{new(sizedConn), 16384, nil}, {shortWriter{}, 16383, io.ErrShortWrite}} {
		var count atomic.Uint64
		var active atomic.Int64
		var bw Bandwidth
		up := direction{&count, &bw.up, &active, new(uint64)}
		source := &chunkSource{data: make([]byte, 16384)}
		var buffers Buffers
		err := buffers.forwardChunks(t.Context(), source, tc.dst, up, nil)
		if err != tc.err || count.Load() != tc.want || *up.total != tc.want || source.released != 1 || buffers.chunkReaders.Load() != 0 {
			t.Fatal(err, count.Load(), *up.total, source.released)
		}
	}
}

func TestChunkCanceledWhileLimited(t *testing.T) {
	var count atomic.Uint64
	var active atomic.Int64
	var bw Bandwidth
	bw.Update(1, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	up := direction{&count, &bw.up, &active, new(uint64)}
	source := &chunkSource{data: make([]byte, 128)}
	dst := new(sizedConn)
	err := new(Buffers).forwardChunks(ctx, source, dst, up, nil)
	if err != context.Canceled || dst.writes != 0 || count.Load() != 0 || *up.total != 0 || source.released != 1 {
		t.Fatal(err, dst.writes, count.Load(), *up.total, source.released)
	}
}

func (c *sizedConn) Read(data []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	n := min(c.left, len(data))
	c.left -= n
	return n, nil
}

func (c *sizedConn) Write(data []byte) (int, error) {
	c.writes++
	c.largest = max(c.largest, len(data))
	return len(data), nil
}

func TestInitialDownloadSize(t *testing.T) {
	for _, tc := range []struct{ frame, extra, writes int }{
		{0, Bulk, 4}, {15000, Bulk, 5}, {0, 0, 16}, {15000, 0, 16},
	} {
		b, err := NewBuffers(1, int64(2*Small+tc.extra), 0)
		if err != nil {
			t.Fatal(err)
		}
		var count atomic.Uint64
		var active atomic.Int64
		var bw Bandwidth
		dst := &sizedConn{}
		down := direction{&count, &bw.down, &active, new(uint64)}
		if err = b.pump(t.Context(), &sizedConn{left: Bulk}, dst, down, b.download(), tc.frame, nil); err != nil {
			t.Fatal(err)
		}
		if dst.writes != tc.writes || count.Load() != Bulk || b.spare.Load() != int64(tc.extra) {
			t.Fatal(tc, dst.writes, count.Load(), b.spare.Load())
		}
	}
}

type largeBufferConn struct{ sizedConn }

type recordRelay struct {
	largeBufferConn
	chunkSource
	prepared int
}

func (c *recordRelay) PrepareWrite(data []byte) ([]byte, func([]byte) (int, error)) {
	c.prepared++
	return data, c.Write
}

func TestBitTorrentRecordRelay(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		b, err := NewBuffers(1, 2*Small+Bulk, 0)
		if err != nil {
			t.Fatal(err)
		}
		local := &recordRelay{chunkSource: chunkSource{data: []byte("upload")}}
		remote := &sizedConn{left: Bulk}
		remote.Conn, local.Conn = net.Pipe()
		defer local.Close()
		var c accounting.Counter
		var total Totals
		err = b.Transfer(t.Context(), local, remote, &c, &Bandwidth{}, time.Minute, time.Second, 0, enabled, &total)
		if err != nil || local.released != 1 || local.prepared != 2 || local.largest != Large || b.spare.Load() != Bulk {
			t.Fatal(enabled, err, local.released, local.prepared, local.largest, b.spare.Load())
		}
		if total.Upload != 6 || total.Download != Bulk || c.Upload.Load() != 6 || c.Download.Load() != Bulk {
			t.Fatal(enabled, total)
		}
	}
}

type framedConn struct {
	sizedConn
	sizes    []int
	released int
}

type relayFrame struct {
	owner *framedConn
	data  []byte
}

func (f *relayFrame) Bytes() []byte { return f.data }
func (f *relayFrame) Release()      { f.owner.released++ }

func (c *framedConn) WriteBuffer(size int) adapter.Buffer {
	c.sizes = append(c.sizes, size)
	return &relayFrame{c, make([]byte, size)}
}

func (c *framedConn) PrepareWrite(p []byte) ([]byte, func([]byte) (int, error)) {
	return p, c.Write
}

func TestFramedDownloadBudget(t *testing.T) {
	for _, tc := range []struct{ extra, payload, largest, frames int }{
		{0, 2 * Large, Small, 0},
		{2 * (medium - Small), 3 * Large, medium, 1},
		{Bulk, medium + 1, medium, 1},
		{Bulk, 2 * Large, Large, 2},
	} {
		b, err := NewBuffers(1, int64(2*Small+tc.extra), 0)
		if err != nil {
			t.Fatal(err)
		}
		var active atomic.Int64
		var count atomic.Uint64
		var bw Bandwidth
		down := direction{&count, &bw.down, &active, new(uint64)}
		dst := new(framedConn)
		if err = b.pump(t.Context(), &sizedConn{left: tc.payload}, dst, down, nil, 65535, nil); err != nil {
			t.Fatal(err)
		}
		if dst.largest != tc.largest || len(dst.sizes) != tc.frames || dst.released != tc.frames || b.spare.Load() != int64(tc.extra) || int(count.Load()) != tc.payload {
			t.Fatal(tc, dst.largest, dst.sizes, dst.released, b.spare.Load(), count.Load())
		}
	}
}

func (*largeBufferConn) PreferLargeBuffer() bool { return true }

func TestEarlyBufferPromotion(t *testing.T) {
	for _, tc := range []struct{ extra, largest int }{{Bulk, Large}, {2 * (medium - Small), medium}, {0, Small}} {
		b, err := NewBuffers(1, int64(2*Small+tc.extra), 0)
		if err != nil {
			t.Fatal(err)
		}
		var count atomic.Uint64
		var active atomic.Int64
		var bw Bandwidth
		dst := new(largeBufferConn)
		down := direction{&count, &bw.down, &active, new(uint64)}
		if err = b.pump(t.Context(), &sizedConn{left: Bulk}, dst, down, b.download(), 0, nil); err != nil {
			t.Fatal(err)
		}
		if dst.largest != tc.largest || count.Load() != Bulk || b.spare.Load() != int64(tc.extra) {
			t.Fatal(tc, dst.largest, count.Load(), b.spare.Load())
		}
	}
}

func TestWrappedWriteSizeAndRateBurst(t *testing.T) {
	b, err := NewBuffers(1, 2*Small+Bulk, 0)
	if err != nil {
		t.Fatal(err)
	}
	const size = 4 << 20
	var active atomic.Int64
	var bw Bandwidth
	for _, tc := range []struct{ frame, want int }{{0, Large}, {65535, 65535}, {16383, 65532}, {15000, 60000}} {
		var count atomic.Uint64
		dst := &sizedConn{}
		down := direction{&count, &bw.down, &active, new(uint64)}
		if err = b.pump(t.Context(), &sizedConn{left: size}, dst, down, b.download(), tc.frame, nil); err != nil {
			t.Fatal(err)
		}
		if dst.largest != tc.want || count.Load() != size || b.spare.Load() != Bulk {
			t.Fatal(tc.frame, dst.largest, count.Load(), b.spare.Load())
		}
	}
	bw.Update(1<<30, 0)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err = bw.Wait(ctx, true, Bulk); err != nil {
		t.Fatal(err)
	}
}

func TestPromoteFallbackAndUploadPreference(t *testing.T) {
	b, err := NewBuffers(1, 2*Small+(medium-Small)+Small, 0)
	if err != nil {
		t.Fatal(err)
	}
	buf := b.promote(take(b.small, Small))
	if len(buf) != medium || b.spare.Load() != Small {
		t.Fatalf("got %d spare %d", len(buf), b.spare.Load())
	}
	b.release(buf)
	if b.spare.Load() != (medium-Small)+Small {
		t.Fatalf("spare leaked: %d", b.spare.Load())
	}

	b2, err := NewBuffers(1, 2*Small+Bulk, 0)
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Uint64
	var active atomic.Int64
	var bw Bandwidth
	dst := &sizedConn{}
	up := direction{&count, &bw.up, &active, new(uint64)}
	if err = b2.pump(t.Context(), &sizedConn{left: Bulk}, dst, up, take(b2.small, Small), 0, nil); err != nil {
		t.Fatal(err)
	}
	if dst.largest != Large || dst.writes != 4 || count.Load() != Bulk || b2.spare.Load() != Bulk {
		t.Fatalf("fast small promotion failed: largest=%d writes=%d spare=%d", dst.largest, dst.writes, b2.spare.Load())
	}

	var c accounting.Counter
	var total Totals
	local := &largeBufferConn{sizedConn: sizedConn{left: Bulk}}
	remote := &sizedConn{}
	local.Conn, remote.Conn = net.Pipe()
	defer local.Close()
	if err = b2.Transfer(t.Context(), local, remote, &c, &Bandwidth{}, time.Minute, time.Second, 0, false, &total); err != nil {
		t.Fatal(err)
	}
	if (remote.largest != medium && remote.largest != Large) || total.Upload != Bulk || c.Upload.Load() != Bulk || b2.spare.Load() != Bulk {
		t.Fatalf("upload large buffer preference failed: largest=%d total=%d spare=%d", remote.largest, total.Upload, b2.spare.Load())
	}

	b3, err := NewBuffers(1, 2*Small+2*Bulk, 0)
	if err != nil {
		t.Fatal(err)
	}
	c = accounting.Counter{}
	total = Totals{}
	local2 := &largeBufferConn{sizedConn: sizedConn{left: Bulk}}
	remote2 := &sizedConn{}
	local2.Conn, remote2.Conn = net.Pipe()
	defer local2.Close()
	if err = b3.Transfer(t.Context(), local2, remote2, &c, &Bandwidth{}, time.Minute, time.Second, 0, false, &total); err != nil {
		t.Fatal(err)
	}
	if remote2.largest != Large || total.Upload != Bulk || c.Upload.Load() != Bulk || b3.spare.Load() != 2*Bulk {
		t.Fatalf("upload funded large buffer preference failed: largest=%d total=%d spare=%d", remote2.largest, total.Upload, b3.spare.Load())
	}
}

type vectorChunk struct {
	data     []byte
	released *atomic.Int32
}

func (c *vectorChunk) Bytes() []byte { return c.data }
func (c *vectorChunk) Release()      { c.released.Add(1) }

func (c *vectorChunk) AppendTail(p []byte) bool {
	if cap(c.data)-len(c.data) < len(p) {
		return false
	}
	c.data = append(c.data, p...)
	return true
}

type batchChunkReader struct {
	batches  [][][]byte
	index    int
	queue    [][]byte
	released atomic.Int32
	tryCalls atomic.Int32
}

func (r *batchChunkReader) ReadChunk() (adapter.Buffer, error) {
	if len(r.queue) > 0 {
		d := r.queue[0]
		r.queue = r.queue[1:]
		return &vectorChunk{d, &r.released}, nil
	}
	if r.index >= len(r.batches) {
		return nil, io.EOF
	}
	batch := r.batches[r.index]
	r.index++
	r.queue = batch[1:]
	return &vectorChunk{batch[0], &r.released}, nil
}

func (r *batchChunkReader) TryReadChunk() (adapter.Buffer, error) {
	r.tryCalls.Add(1)
	if len(r.queue) == 0 {
		return nil, nil
	}
	d := r.queue[0]
	r.queue = r.queue[1:]
	return &vectorChunk{d, &r.released}, nil
}

func TestForwardChunksTail(t *testing.T) {
	for _, size := range []int{3, 6} {
		dst, peer := pair(t)
		head := make([]byte, 3, size)
		copy(head, "abc")
		src := &batchChunkReader{batches: [][][]byte{{head, []byte("def")}}}
		var count atomic.Uint64
		var active atomic.Int64
		var bw Bandwidth
		up := direction{&count, &bw.up, &active, new(uint64)}
		if err := new(Buffers).forwardChunks(t.Context(), src, dst, up, nil); err != nil {
			t.Fatal(err)
		}
		var got [6]byte
		if _, err := io.ReadFull(peer, got[:]); err != nil || string(got[:]) != "abcdef" || !bytes.Equal(head[:size], got[:size]) {
			t.Fatal(err, got, head[:size])
		}
		if count.Load() != 6 || *up.total != 6 || src.released.Load() != 2 {
			t.Fatal(count.Load(), *up.total, src.released.Load())
		}
	}
}

func TestForwardChunksVectorized(t *testing.T) {
	dst, peer := pair(t)
	src := &batchChunkReader{
		batches: [][][]byte{
			{[]byte("alpha-"), []byte("beta-"), []byte("gamma-")},
			{[]byte("delta")},
		},
	}
	var count atomic.Uint64
	var active atomic.Int64
	var bw Bandwidth
	total := new(uint64)
	up := direction{&count, &bw.up, &active, total}
	done := make(chan error, 1)
	go func() {
		err := new(Buffers).forwardChunks(t.Context(), src, dst, up, nil)
		dst.(*net.TCPConn).CloseWrite()
		done <- err
	}()
	got, err := io.ReadAll(peer)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	want := "alpha-beta-gamma-delta"
	if string(got) != want || count.Load() != uint64(len(want)) || *total != uint64(len(want)) || src.released.Load() != 4 {
		t.Fatalf("got=%q count=%d total=%d released=%d", got, count.Load(), *total, src.released.Load())
	}

	limited := &batchChunkReader{
		batches: [][][]byte{{make([]byte, 64), make([]byte, 64)}},
	}
	bw.Update(1, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dst2, _ := pair(t)
	count.Store(0)
	*total = 0
	err = new(Buffers).forwardChunks(ctx, limited, dst2, up, nil)
	if !errors.Is(err, context.Canceled) || count.Load() != 0 || *total != 0 || limited.released.Load() != 1 || limited.tryCalls.Load() != 0 {
		t.Fatalf("limited batch leak: err=%v count=%d released=%d tryCalls=%d", err, count.Load(), limited.released.Load(), limited.tryCalls.Load())
	}

	btSrc := &batchChunkReader{
		batches: [][][]byte{{[]byte("\x13Bit"), []byte("Torrent protocol"), []byte("extra")}},
	}
	dst3, _ := pair(t)
	var bwNone Bandwidth
	count.Store(0)
	*total = 0
	ctx3, cancel3 := context.WithCancelCause(t.Context())
	defer cancel3(nil)
	filter := &uploadFilter{dst: dst3, cancel: cancel3}
	err = new(Buffers).forwardChunks(ctx3, btSrc, dst3, direction{&count, &bwNone.up, &active, total}, filter)
	if err == nil || count.Load() != 0 || *total != 0 || btSrc.released.Load() != 2 || btSrc.tryCalls.Load() != 0 {
		t.Fatalf("bittorrent batch bypass: err=%v count=%d total=%d released=%d tryCalls=%d", err, count.Load(), *total, btSrc.released.Load(), btSrc.tryCalls.Load())
	}
}

type delayedTCPConn struct {
	net.Conn
	prefix []byte
}

func (c *delayedTCPConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *delayedTCPConn) ReadTCPConn() *net.TCPConn {
	if len(c.prefix) > 0 {
		return nil
	}
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func (c *delayedTCPConn) WriteTCPConn() *net.TCPConn {
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func TestDynamicTCPConnSpliceUpgrade(t *testing.T) {
	b, err := NewBuffers(1, 2*Small+4*Bulk, 0)
	if err != nil {
		t.Fatal(err)
	}
	client, localRaw := pair(t)
	remote, server := pair(t)
	original := spliceTCP
	defer func() { spliceTCP = original }()
	var spliceCalls atomic.Int32
	spliceTCP = func(_ context.Context, src, dst *net.TCPConn, _ direction) (bool, error) {
		if src == nil || dst == nil {
			t.Error("nil TCPConn passed to splice")
		}
		spliceCalls.Add(1)
		return false, nil
	}
	wrapped := &delayedTCPConn{Conn: localRaw, prefix: []byte("HEAD")}
	var c accounting.Counter
	var total Totals
	done := make(chan error, 1)
	go func() {
		done <- b.Transfer(t.Context(), wrapped, remote, &c, &Bandwidth{}, time.Minute, time.Second, 0, false, &total)
	}()
	payload := bytes.Repeat([]byte("z"), 2*Small)
	go func() {
		client.Write(payload)
		client.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(server)
	server.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	want := append([]byte("HEAD"), payload...)
	if !bytes.Equal(got, want) || spliceCalls.Load() != 1 || total.Upload != uint64(len(want)) {
		t.Fatalf("got=%d want=%d spliceCalls=%d total=%d", len(got), len(want), spliceCalls.Load(), total.Upload)
	}
}

func TestMeterConcurrentReadWrite(t *testing.T) {
	a, b := pair(t)
	var counter accounting.Counter
	released := make(chan Totals, 1)
	m := Meter(t.Context(), a, &counter, &Bandwidth{}, 80*time.Millisecond, func(tot Totals, _ error) {
		released <- tot
	})
	defer m.Close()
	const chunks = 32
	block := bytes.Repeat([]byte{9}, 1024)
	errCh := make(chan error, 3)
	go func() {
		buf := make([]byte, len(block))
		for range chunks {
			if _, err := io.ReadFull(b, buf); err != nil {
				errCh <- err
				return
			}
			if _, err := b.Write(block); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		for range chunks {
			if _, err := m.Write(block); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		buf := make([]byte, len(block))
		for range chunks {
			if _, err := io.ReadFull(m, buf); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	for range 3 {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	select {
	case tot := <-released:
		want := uint64(chunks * len(block))
		if tot.Upload != want || tot.Download != want || counter.Upload.Load() != want || counter.Download.Load() != want {
			t.Fatalf("totals=%+v counter=%d/%d want=%d", tot, counter.Upload.Load(), counter.Download.Load(), want)
		}
	case <-time.After(time.Second):
		t.Fatal("metered connection did not expire after idle")
	}
}

func BenchmarkRelay(b *testing.B) {
	for _, mode := range []string{"memory", "default", "bbolt"} {
		b.Run(mode, func(b *testing.B) {
			c := &accounting.Counter{}
			var s *accounting.Store
			var done func()
			if mode != "memory" {
				var err error
				interval := 5 * time.Second
				if mode == "bbolt" {
					interval = 10 * time.Millisecond
				}
				s, err = accounting.Open(filepath.Join(testutil.Dir(b), "state.db"), interval, func(err error) { b.Error(err) })
				if err != nil {
					b.Fatal(err)
				}
				c, done, err = s.Acquire("bench", 1)
				if err != nil {
					b.Fatal(err)
				}
			}
			a, x := pair(b)
			y, d := pair(b)
			ctx, cancel := context.WithCancel(b.Context())
			defer cancel()
			finished := make(chan struct{})
			buffers, _ := NewBuffers(1, 1<<20, 1<<18)
			go func() { buffers.TCP(ctx, x, y, c, &Bandwidth{}, time.Minute, time.Second); x.Close(); close(finished) }()
			payload := make([]byte, 1<<20)
			drained := make(chan error, 1)
			go func() {
				ack := []byte{1}
				for {
					_, err := io.CopyN(io.Discard, d, int64(len(payload)))
					if err != nil {
						drained <- err
						return
					}
					if _, err = d.Write(ack); err != nil {
						drained <- err
						return
					}
				}
			}()
			ack := make([]byte, 1)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := a.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(a, ack); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			cancel()
			<-finished
			if err := <-drained; err != nil && err != io.EOF {
				b.Log(err)
			}
			if s != nil {
				done()
				if err := s.Checkpoint(); err != nil {
					b.Fatal(err)
				}
				up, down, err := s.Usage("bench", 1)
				if err != nil || up != uint64(b.N)*uint64(len(payload)) || down != uint64(b.N) {
					b.Fatal(up, down, err)
				}
				if err = s.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
