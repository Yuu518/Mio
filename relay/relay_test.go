package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"mio/accounting"
	"mio/protocol"
	"mio/testutil"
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
func (s *chunkSource) ReadChunk() (protocol.Buffer, error) {
	return s, io.EOF
}

type shortWriter struct{ net.Conn }

func (shortWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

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

func (c *framedConn) WriteBuffer(size int) protocol.Buffer {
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
