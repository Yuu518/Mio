package relay

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mio/service/accounting"
	"mio/test/testutil"
)

func BenchmarkParallelRelay(b *testing.B) {
	benchmarkParallelRelay(b, 0)
}

func BenchmarkBusyRelay(b *testing.B) {
	benchmarkParallelRelay(b, 4080)
}

func benchmarkParallelRelay(b *testing.B, extra int) {
	const streams = 16
	for _, mode := range []string{"memory", "default", "stress"} {
		b.Run(mode, func(b *testing.B) {
			ctx, cancel := context.WithCancel(b.Context())
			defer cancel()
			var store *accounting.Store
			if mode != "memory" {
				interval := 5 * time.Second
				if mode == "stress" {
					interval = 10 * time.Millisecond
					if extra > 0 {
						interval = 100 * time.Millisecond
					}
				}
				var err error
				store, err = accounting.Open(filepath.Join(testutil.Dir(b), "state.db"), interval, func(err error) { b.Error(err) })
				if err != nil {
					b.Fatal(err)
				}
				defer func() {
					if err := store.Close(); err != nil {
						b.Error(err)
					}
				}()
			}
			buffers, err := NewBuffers(streams, 8<<20, 2<<20)
			if err != nil {
				b.Fatal(err)
			}
			payload := make([]byte, 1<<20)
			var clients [streams]net.Conn
			var counters [streams]*accounting.Counter
			var workers sync.WaitGroup
			for i := range streams {
				c := new(accounting.Counter)
				if store != nil {
					var release func()
					c, release, err = store.Acquire("bench", int64(i+1))
					if err != nil {
						b.Fatal(err)
					}
					defer release()
				}
				counters[i] = c
				a, x := pair(b)
				y, d := pair(b)
				clients[i] = a
				workers.Go(func() {
					defer x.Close()
					buffers.TCP(ctx, x, y, c, &Bandwidth{}, time.Minute, time.Second)
				})
				workers.Go(func() {
					data := make([]byte, 64<<10)
					ack := []byte{1}
					for {
						for range len(payload) / len(data) {
							if _, err := io.ReadFull(d, data); err != nil {
								return
							}
						}
						if _, err := d.Write(ack); err != nil {
							return
						}
					}
				})
			}
			var background []*accounting.Counter
			const node = "xboard:main:0000000000000000000000000000000000000000000000000000000000000000:7:42"
			var ticks uint64
			if extra > 0 {
				rate := accounting.NewRate()
				background = make([]*accounting.Counter, extra)
				for i := range background {
					if store == nil {
						background[i] = new(accounting.Counter)
						continue
					}
					var release func()
					background[i], release, err = store.AcquireWithRate(node, int64(i+1), rate)
					if err != nil {
						b.Fatal(err)
					}
					defer release()
				}
				workers.Go(func() {
					timer := time.NewTicker(50 * time.Millisecond)
					defer timer.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-timer.C:
							for _, c := range background {
								c.Upload.Add(1500)
								c.Download.Add(4096)
							}
							ticks++
						}
					}
				})
			}
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			var send sync.WaitGroup
			b.ResetTimer()
			for i, client := range clients {
				send.Go(func() {
					ack := make([]byte, 1)
					client.SetDeadline(time.Now().Add(2 * time.Minute))
					for j := i; j < b.N; j += streams {
						if _, err := client.Write(payload); err != nil {
							b.Error(err)
							return
						}
						if _, err := io.ReadFull(client, ack); err != nil {
							b.Error(err)
							return
						}
					}
				})
			}
			send.Wait()
			b.StopTimer()
			cancel()
			workers.Wait()
			if store != nil {
				if extra > 0 {
					up, _, err := store.Usage(node, 1)
					if err != nil {
						b.Fatal(err)
					}
					b.ReportMetric(float64(up/1500), "persisted-ticks")
				}
				if err := store.Checkpoint(); err != nil {
					b.Fatal(err)
				}
				if extra > 0 {
					for _, id := range []int64{1, int64(extra / 2), int64(extra)} {
						up, down, err := store.Usage(node, id)
						if err != nil || up != ticks*1500 || down != ticks*4096 {
							b.Fatal(id, up, down, ticks, err)
						}
					}
				}
			}
			for i, c := range counters {
				n := uint64((b.N + streams - 1 - i) / streams)
				up, down := c.Upload.Load(), c.Download.Load()
				if store != nil {
					up, down, err = store.Usage("bench", int64(i+1))
				}
				if err != nil || up != n*uint64(len(payload)) || down != n {
					b.Fatal(i, up, down, n, err)
				}
			}
		})
	}
}
