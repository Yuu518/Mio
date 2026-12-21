package accounting

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"mio/common/kv"
	"mio/test/testutil"
)

func TestReportRecovery(t *testing.T) {
	path := filepath.Join(testutil.Dir(t), "state.db")
	open := func() *Store {
		s, err := Open(path, time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	add := func(n uint64) {
		c, done, err := s.Acquire("panel", 4)
		if err != nil {
			t.Fatal(err)
		}
		c.Upload.Add(n)
		done()
		if err = s.Checkpoint(); err != nil {
			t.Fatal(err)
		}
	}
	add(11)
	first, err := s.Next("panel")
	if err != nil || first.Traffic[4][0] != 11 {
		t.Fatal(first, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	add(12)
	if s.Confirm("panel", first.Stream, first.Seq+1) == nil {
		t.Fatal("invalid receipt accepted")
	}
	retried, err := s.Next("panel")
	if err != nil || !reflect.DeepEqual(first, retried) {
		t.Fatal(retried, err)
	}
	if err = s.Confirm("panel", first.Stream, first.Seq); err != nil {
		t.Fatal(err)
	}
	next, err := s.Next("panel")
	if err != nil || next.Seq != 2 || next.Stream != first.Stream || next.Traffic[4][0] != 12 {
		t.Fatal(next, err)
	}
	if err = s.MarkAttempt("panel", next); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.Close()
	if _, err = s.Next("panel"); err == nil || s.MarkAttempt("panel", next) == nil {
		t.Fatal("ambiguous legacy batch retried after restart")
	}
}

func TestReportWindowAcrossRestarts(t *testing.T) {
	path := filepath.Join(testutil.Dir(t), "state.db")
	s, err := Open(path, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	c, done, err := s.Acquire("panel", 4)
	if err != nil {
		t.Fatal(err)
	}
	c.Download.Add(321)
	done()
	if err = s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	first, err := s.Next("panel")
	if err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{28, 29} {
		first.Created = time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
		raw, e := json.Marshal(first)
		if e != nil {
			t.Fatal(e)
		}
		if err = s.db.Update(func(tx *kv.Tx) error { return tx.Bucket(reports).Put([]byte("panel"), raw) }); err != nil {
			t.Fatal(err)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		next, e := Open(path, time.Hour, nil)
		if e != nil {
			t.Fatal(e)
		}
		s = next
		b, e := s.Next("panel")
		if (e != nil) != (days >= 29) || !reflect.DeepEqual(b, first) {
			t.Fatalf("after %d days: %+v %v", days, b, e)
		}
	}
	if err = s.Confirm("panel", first.Stream, first.Seq); err != nil {
		t.Fatal("pending batch missing", err)
	}
}
