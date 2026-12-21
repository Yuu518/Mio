package accounting

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mio/common/kv"
	"mio/test/testutil"
)

func TestCheckpointFailureAndRecovery(t *testing.T) {
	s, err := Open(filepath.Join(testutil.Dir(t), "state.db"), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, done, err := s.Acquire("a", 1)
	if err != nil {
		t.Fatal(err)
	}
	c.Upload.Add(20)
	locked, unlock := make(chan struct{}), make(chan struct{})
	write := make(chan error, 1)
	go func() {
		write <- s.db.Update(func(tx *kv.Tx) error {
			close(locked)
			<-unlock
			return tx.Bucket(totals).Put([]byte("a/1"), []byte{1})
		})
	}()
	<-locked
	resume := sync.OnceFunc(func() { close(unlock) })
	defer resume()
	result := make(chan error, 1)
	go func() { result <- s.Checkpoint() }()
	deadline := time.Now().Add(time.Second)
	for c.Upload.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("checkpoint never began")
		}
		time.Sleep(time.Millisecond)
	}
	continued := make(chan error, 1)
	go func() {
		other, release, err := s.Acquire("a", 1)
		if err == nil {
			other.Upload.Add(4)
			other.Download.Add(10)
			release()
		}
		continued <- err
	}()
	select {
	case err := <-continued:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("database writer blocked accounting")
	}
	resume()
	if err := <-write; err != nil {
		t.Fatal(err)
	}
	if <-result == nil || c.Upload.Load() != 24 || c.Download.Load() != 10 {
		t.Fatal("failed batch was not restored")
	}
	if _, _, err := s.Acquire("a", 2); err == nil {
		t.Fatal("unhealthy checkpoint admitted new sessions")
	}
	done()
	if err := s.db.Update(func(tx *kv.Tx) error { return tx.Bucket(totals).Delete([]byte("a/1")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	up, down, err := s.Usage("a", 1)
	if err != nil || up != 24 || down != 10 {
		t.Fatal(up, down, err)
	}
	_, release, err := s.Acquire("a", 2)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestStoreClosed(t *testing.T) {
	s, err := Open(filepath.Join(testutil.Dir(t), "state.db"), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Acquire("a", 1); err == nil {
		t.Fatal("closed store accepted a new counter")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentCheckpoint(t *testing.T) {
	path := filepath.Join(testutil.Dir(t), "state.db")
	s, err := Open(path, time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			for range 80 {
				c, done, err := s.Acquire("main", int64(i%3+1))
				if err != nil {
					t.Error(err)
					return
				}
				for range 200 {
					c.Upload.Add(3)
					c.Download.Add(9)
				}
				done()
			}
		})
	}
	wg.Wait()
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	for i := range s.shards {
		if len(s.shards[i].live) != 0 {
			t.Fatal("inactive counters not released")
		}
	}
	s, err = Open(path, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id := int64(1); id <= 3; id++ {
		up, down, err := s.Usage("main", id)
		if err != nil || up != 4*80*200*3 || down != up*3 {
			t.Fatal(id, up, down, err)
		}
	}
}

func TestPartialCheckpointRecovery(t *testing.T) {
	s, err := Open(filepath.Join(testutil.Dir(t), "state.db"), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := NewRate()
	for id := int64(10000); id < 11024; id++ {
		c, done, err := s.AcquireWithRate("test", id, r)
		if err != nil {
			t.Fatal(err)
		}
		c.Upload.Add(3)
		c.Download.Add(8)
		done()
	}
	bad := []byte("test/10520")
	if err = s.db.Update(func(tx *kv.Tx) error { return tx.Bucket(totals).Put(bad, []byte{1}) }); err != nil {
		t.Fatal(err)
	}
	if err = s.Checkpoint(); err == nil {
		t.Fatal("expected second batch to fail")
	}
	if r.up != 512*3 || r.down != 512*8 {
		t.Fatal("unexpected rate", r.up, r.down)
	}
	if err = s.db.Update(func(tx *kv.Tx) error { return tx.Bucket(totals).Delete(bad) }); err != nil {
		t.Fatal(err)
	}
	if err = s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if r.up != 1024*3 || r.down != 1024*8 {
		t.Fatal("incorrect retry totals", r.up, r.down)
	}
	for batch := range 2 {
		b, err := s.Next("test")
		if err != nil || len(b.Traffic) != 512 {
			t.Fatal(err, len(b.Traffic))
		}
		for i := range 512 {
			id := int64(10000 + 512*batch + i)
			if b.Traffic[id] != [2]uint64{3, 8} {
				t.Fatal(id, b.Traffic[id])
			}
		}
		if err = s.Confirm("test", b.Stream, b.Seq); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range s.pending[:cap(s.pending)] {
		if v.c != nil || v.rate != nil {
			t.Fatal("checkpoint scratch retains inactive counters")
		}
	}
}

func TestConcurrentShardRetirement(t *testing.T) {
	s, err := Open(filepath.Join(testutil.Dir(t), "state.db"), time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			name := fmt.Sprintf("node-%d", i%3)
			for j := range 4096 {
				c, done, err := s.Acquire(name, int64(j%128+1))
				if err != nil {
					t.Error(err)
					return
				}
				c.Upload.Add(1)
				c.Download.Add(2)
				done()
			}
		})
	}
	wg.Wait()
	if err = s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		for id := int64(1); id <= 128; id++ {
			up, down, err := s.Usage(fmt.Sprintf("node-%d", i), id)
			if err != nil || up != 256 || down != 512 {
				t.Fatal(i, id, up, down, err)
			}
		}
	}
}

func BenchmarkMemoryCounters(b *testing.B) {
	var c Counter
	b.ReportAllocs()
	b.SetBytes(16 << 10)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.Upload.Add(16 << 10)
		}
	})
}
