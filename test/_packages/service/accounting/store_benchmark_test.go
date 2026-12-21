package accounting

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mio/test/testutil"
)

const benchNode = "xboard:main:0000000000000000000000000000000000000000000000000000000000000000:7:42"

func benchmarkStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(filepath.Join(testutil.Dir(b), "state.db"), time.Hour, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	})
	return s
}

func BenchmarkAcquire(b *testing.B) {
	for _, users := range []int64{1, 4096} {
		b.Run(fmt.Sprint(users), func(b *testing.B) {
			s := benchmarkStore(b)
			r := NewRate()
			var start atomic.Int64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := start.Add(193)
				for pb.Next() {
					c, release, err := s.AcquireWithRate(benchNode, i%users+1, r)
					if err != nil {
						b.Error(err)
						return
					}
					c.Upload.Add(1500)
					release()
					i++
				}
			})
		})
	}
}

func BenchmarkCheckpoint(b *testing.B) {
	for _, users := range []int{512, 4096} {
		b.Run(fmt.Sprint(users), func(b *testing.B) {
			s := benchmarkStore(b)
			r := NewRate()
			cs := make([]*Counter, users)
			for i := range cs {
				c, release, err := s.AcquireWithRate(benchNode, int64(i+1), r)
				if err != nil {
					b.Fatal(err)
				}
				cs[i] = c
				b.Cleanup(release)
			}
			write := func() {
				for _, c := range cs {
					c.Upload.Add(1500)
					c.Download.Add(4096)
				}
				if err := s.Checkpoint(); err != nil {
					b.Fatal(err)
				}
			}
			write()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				write()
			}
			b.StopTimer()
			for _, id := range []int64{1, int64(users / 2), int64(users)} {
				up, down, err := s.Usage(benchNode, id)
				if err != nil || up != uint64(b.N+1)*1500 || down != uint64(b.N+1)*4096 {
					b.Fatal(id, up, down, err)
				}
			}
		})
	}
}
