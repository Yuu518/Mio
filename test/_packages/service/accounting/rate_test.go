package accounting

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"mio/test/testutil"
)

func TestRateWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRate()
		r.record(100, 400)
		r.record(50, 100)
		time.Sleep(2 * time.Second)
		if up, down := r.Sample(); up != 75 || down != 250 {
			t.Fatal(up, down)
		}
		time.Sleep(time.Second)
		if up, down := r.Sample(); up != 0 || down != 0 {
			t.Fatal(up, down)
		}
	})
}

func TestRateAfterCheckpoint(t *testing.T) {
	s, err := Open(filepath.Join(testutil.Dir(t), "state.db"), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rate := NewRate()
	c, release, err := s.AcquireWithRate("node", 7, rate)
	if err != nil {
		t.Fatal(err)
	}
	c.Upload.Add(300)
	c.Download.Add(800)
	release()
	if err = s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if rate.up != 300 || rate.down != 800 {
		t.Fatal(rate.up, rate.down)
	}
	up, down, err := s.Usage("node", 7)
	if err != nil || up != 300 || down != 800 {
		t.Fatal(up, down, err)
	}
}
