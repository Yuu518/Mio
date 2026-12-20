package relay

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"mio/accounting"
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
		if err = b.pump(t.Context(), &sizedConn{left: Bulk}, dst, down, b.download(), tc.frame); err != nil {
			t.Fatal(err)
		}
		if dst.writes != tc.writes || count.Load() != Bulk || b.spare.Load() != int64(tc.extra) {
			t.Fatal(tc, dst.writes, count.Load(), b.spare.Load())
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
		if err = b.pump(t.Context(), &sizedConn{left: size}, dst, down, b.download(), tc.frame); err != nil {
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
