package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mio/common/kv"
	"mio/dns/transport"
	logging "mio/log"
	"mio/option"
	"mio/test/testdns"
	"mio/test/testutil"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func settings(t *testing.T, handler func(string, uint16) testdns.Reply) option.DNS {
	t.Helper()
	var cfg option.DNS
	cfg.Servers = []option.DNSServer{{Address: testdns.Serve(t, handler)}}
	cfg.Cache.Enabled = true
	cfg.Cache.NegativeTTL = 30 * time.Second
	cfg.Cache.Optimistic.MaxStale = 5 * time.Minute
	cfg.Cache.Optimistic.Retry = time.Minute
	cfg.Cache.Prefetch.Ratio = 0.1
	cfg.Cache.Prefetch.Retry = time.Minute
	cfg.Timeout = time.Second
	return cfg
}

func openTest(t *testing.T, cfg option.DNS) *Resolver {
	t.Helper()
	return openWithStore(t, cfg, nil, option.DNSStore{})
}

func openWithStore(t *testing.T, cfg option.DNS, db *kv.DB, store option.DNSStore) *Resolver {
	t.Helper()
	r, err := New(cfg)
	check(t, err)
	t.Cleanup(func() { check(t, r.Close()) })
	check(t, r.Start(db, store))
	return r
}

func lookup(t *testing.T, r *Resolver, name string) string {
	t.Helper()
	ips, err := r.Lookup(t.Context(), name, false)
	check(t, err)
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func testDB(t *testing.T) *kv.DB {
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	check(t, err)
	t.Cleanup(func() { check(t, db.Close()) })
	return db
}

func TestSharedQueryAndCancellation(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		hits.Add(1)
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
		return testdns.Reply{Address: "192.0.2.1", TTL: 60}
	})
	r := openTest(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := r.Lookup(ctx, "host.example", false); first <- err }()
	waitFor(t, func() bool { return hits.Load() > 0 })
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			ips, err := r.Lookup(t.Context(), "HOST.example", false)
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
				t.Error(ips, err)
			}
		})
	}
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		f := r.flights[transport.Address("host.example", false).Key()]
		return f != nil && f.waiters == 33
	})
	cancel()
	if !errors.Is(<-first, context.Canceled) {
		t.Error("waiter did not cancel")
	}
	close(release)
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatal("duplicate upstream requests", hits.Load())
	}
}

func TestSystemLookupAfterClose(t *testing.T) {
	r := openTest(t, option.DNS{Timeout: time.Second})
	check(t, r.Close())
	if _, err := r.Lookup(t.Context(), "127.0.0.1", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed resolver returned %v", err)
	}
}

func TestPrefetchAndOptimistic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		replies bool
	}{
		{"prefetch", 56 * time.Second, true}, {"optimistic", 61 * time.Second, true}, {"failed-refresh", 61 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			release := make(chan struct{})
			cfg := settings(t, func(string, uint16) testdns.Reply {
				if hits.Add(1) == 1 {
					return testdns.Reply{Address: "192.0.2.7", TTL: 60}
				}
				select {
				case <-release:
				case <-time.After(2 * time.Second):
				}
				if !tc.replies {
					return testdns.Reply{Code: testdns.Failure}
				}
				if tc.name == "prefetch" {
					return testdns.Reply{Address: "192.0.2.8", TTL: 60}
				}
				return testdns.Reply{Code: testdns.NXDomain, TTL: 45}
			})
			cfg.Cache.Prefetch.Enabled = tc.name == "prefetch"
			cfg.Cache.Optimistic.Enabled = tc.name != "prefetch"
			r := openTest(t, cfg)
			q := transport.Address("host.example", false)
			m, err := r.exchange(t.Context(), q)
			check(t, err)
			old := r.entry(m, time.Now().Add(-tc.age))
			r.cache.Set(q.Key(), old, old.until)
			for range 16 {
				if lookup(t, r, "host.example") != "192.0.2.7" {
					t.Fatal("missing immediate answer")
				}
			}
			waitFor(t, func() bool { return hits.Load() == 2 })
			close(release)
			waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.flights) == 0 })
			v, ok := r.cache.Get(q.Key())
			if !ok {
				t.Fatal("record lost")
			}
			switch tc.name {
			case "prefetch":
				if lookup(t, r, "host.example") != "192.0.2.8" {
					t.Fatal("not refreshed")
				}
			case "optimistic":
				if v.reply.Success() || !v.expires.Equal(v.until) || lookup(t, r, "host.example") != "" {
					t.Fatal("stale result survived NXDOMAIN")
				}
			case "failed-refresh":
				if v != old || lookup(t, r, "host.example") != "192.0.2.7" {
					t.Fatal("unexpected refresh change")
				}
				expired := r.entry(m, time.Now().Add(-7*time.Minute))
				r.cache.Set(q.Key(), expired, expired.until)
				if _, err = r.exchange(t.Context(), q); err == nil {
					t.Fatal("stale answer after grace period")
				}
			}
		})
	}
}

func TestPersistenceAndDeadline(t *testing.T) {
	db := testDB(t)
	var hits atomic.Int32
	cfg := settings(t, func(string, uint16) testdns.Reply { hits.Add(1); return testdns.Reply{Address: "192.0.2.7", TTL: 60} })
	store := option.DNSStore{Enabled: true, Flush: time.Hour, Pending: 1 << 20}
	r := openWithStore(t, cfg, db, store)
	q := transport.Address("host.example", false)
	m, err := r.exchange(t.Context(), q)
	check(t, err)
	v := r.entry(m, time.Now().Add(-40*time.Second))
	r.disk.enqueue(q.Key(), v)
	check(t, r.Close())
	next := openWithStore(t, cfg, db, store)
	got, ok := next.cache.Get(q.Key())
	if !ok || !got.expires.Equal(v.expires) || lookup(t, next, "host.example") != "192.0.2.7" || hits.Load() != 1 {
		t.Fatal("invalid restore", got, hits.Load())
	}
	check(t, next.Close())
	other := cfg
	other.Servers = []option.DNSServer{{Address: "udp://127.0.0.1:1"}}
	changed := openWithStore(t, other, db, store)
	if _, ok = changed.cache.Get(q.Key()); ok {
		t.Fatal("reused answer from previous server")
	}
	check(t, changed.Close())
	store.Enabled = false
	disabled := openWithStore(t, cfg, db, store)
	if _, ok = disabled.cache.Get(q.Key()); ok {
		t.Fatal("restored while disabled")
	}
	waitFor(t, func() bool {
		empty := true
		check(t, db.View(func(tx *kv.Tx) error {
			for _, name := range [][]byte{records, expiry} {
				for range tx.Bucket(name).Prefix(nil) {
					empty = false
					break
				}
			}
			return nil
		}))
		return empty
	})
}

func TestDatabaseBackpressure(t *testing.T) {
	db := testDB(t)
	cfg := settings(t, func(string, uint16) testdns.Reply { return testdns.Reply{Address: "192.0.2.7", TTL: 60} })
	store := option.DNSStore{Enabled: true, Flush: 5 * time.Millisecond, Pending: 256}
	r := openWithStore(t, cfg, db, store)
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- db.Update(func(*kv.Tx) error { close(held); <-release; return nil })
	}()
	<-held
	defer func() { close(release); check(t, <-done) }()
	lookup(t, r, "one.example")
	time.Sleep(30 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, name := range []string{"two.example", "three.example", "four.example"} {
		ips, err := r.Lookup(ctx, name, false)
		if err != nil || len(ips) != 1 {
			t.Fatal(ips, err)
		}
	}
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	if r.disk.used > r.disk.limit || len(r.disk.pending) != 1 {
		t.Fatal("unbounded write queue", r.disk.used)
	}
}

func TestFinalWaiterReleasesQuery(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		close(started)
		<-release
		return testdns.Reply{Address: "192.0.2.1", TTL: 60}
	})
	defer close(release)
	cfg.Timeout = time.Minute
	r := openTest(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.Lookup(ctx, "cancel.example", false); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("query did not start")
	}
	r.mu.Lock()
	f := r.flights[transport.Address("cancel.example", false).Key()]
	r.mu.Unlock()
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("query was not canceled")
	}
	select {
	case <-f.done:
	case <-time.After(time.Second):
		t.Fatal("upstream still running after cancellation")
	}
	if _, ok := r.cache.Get(transport.Address("cancel.example", false).Key()); ok {
		t.Fatal("canceled response cached")
	}
}

func TestExpiryIndex(t *testing.T) {
	db := testDB(t)
	cfg := settings(t, func(string, uint16) testdns.Reply { return testdns.Reply{Address: "192.0.2.7", TTL: 60} })
	store := option.DNSStore{Enabled: true, Flush: time.Hour, Pending: 1 << 20}
	r := openWithStore(t, cfg, db, store)
	q := transport.Address("host.example", false)
	_, err := r.exchange(t.Context(), q)
	check(t, err)
	check(t, r.disk.flush())
	check(t, db.Update(func(tx *kv.Tx) error {
		b := tx.Bucket(records)
		key := keyBytes(q.Key())
		data := append([]byte(nil), b.Get(key)...)
		if err := tx.Bucket(expiry).Delete(append(append([]byte(nil), data[:8]...), key...)); err != nil {
			return err
		}
		clear(data[:8])
		if err := tx.Bucket(expiry).Put(append(append([]byte(nil), data[:8]...), key...), nil); err != nil {
			return err
		}
		return b.Put(key, data)
	}))
	check(t, r.disk.prune(t.Context()))
	check(t, db.View(func(tx *kv.Tx) error {
		if tx.Bucket(records).Get(keyBytes(q.Key())) != nil {
			t.Error("expired record retained")
		}
		for range tx.Bucket(expiry).Prefix(nil) {
			t.Error("expired index retained")
			break
		}
		return nil
	}))
}

func TestDNSLog(t *testing.T) {
	var output bytes.Buffer
	logger, err := logging.Open(option.Log{Level: "debug", Format: "json", Output: "stderr"}, &output, false)
	check(t, err)
	defer logger.Close()
	previous := slog.Default()
	slog.SetDefault(logger.Logger)
	defer slog.SetDefault(previous)
	release := make(chan struct{})
	cfg := settings(t, func(string, uint16) testdns.Reply {
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
		return testdns.Reply{Address: "192.0.2.11", TTL: 60}
	})
	r := openTest(t, cfg)
	key := transport.Address("demo.example", false).Key()
	done := make(chan error, 2)
	for i := 1; i <= 2; i++ {
		go func() {
			_, err := r.Lookup(logging.ID(i).Context(t.Context()), "demo.example", false)
			done <- err
		}()
		waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); f := r.flights[key]; return f != nil && f.waiters == i })
	}
	close(release)
	check(t, <-done)
	check(t, <-done)
	_, err = r.Lookup(logging.ID(3).Context(t.Context()), "demo.example", false)
	check(t, err)
	check(t, r.Close())
	cfg.Cache.Enabled = false
	r = openTest(t, cfg)
	_, err = r.Lookup(logging.ID(4).Context(t.Context()), "demo.example", false)
	check(t, err)
	check(t, r.Close())
	apply, err := logging.PrepareLevel(logger.Handler(), "info")
	check(t, err)
	apply()
	r = openTest(t, cfg)
	lookup(t, r, "not-logged.example")
	check(t, r.Close())
	check(t, logger.Close())
	query := ""
	upstream, results := 0, 0
	if strings.Contains(output.String(), "not-logged.example") {
		t.Fatal("DNS emitted at info")
	}
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		var m struct {
			Msg, ID, Cache, Query, Type, Domain, Rcode, Transport string
			IPs                                                   []string
		}
		check(t, json.Unmarshal([]byte(line), &m))
		if m.Domain != "demo.example" || m.Type != "A" {
			t.Fatal(line)
		}
		if m.ID == "1" || m.ID == "2" {
			if query == "" {
				query = m.Query
			}
			if query == "" || query != m.Query {
				t.Fatal("different query ids", output.String())
			}
		}
		switch m.Msg {
		case "dns.upstream":
			upstream++
			if m.Rcode != "NOERROR" || m.Transport == "" {
				t.Fatal(line)
			}
		case "dns.result":
			results++
			if m.Cache != map[string]string{"1": "miss", "2": "shared", "3": "hit", "4": "bypass"}[m.ID] || len(m.IPs) != 1 || m.IPs[0] != "192.0.2.11" {
				t.Fatal(line)
			}
		}
	}
	if upstream != 2 || results != 4 {
		t.Fatal(output.String())
	}
}

func TestMemoryBudget(t *testing.T) {
	cfg := settings(t, func(name string, typ uint16) testdns.Reply {
		if strings.HasPrefix(name, "negative") {
			return testdns.Reply{Code: testdns.NXDomain, TTL: 60}
		}
		return testdns.Reply{Address: "192.0.2.7", TTL: 60}
	})
	cfg.Cache.MaxEntries = 3
	r := openTest(t, cfg)
	for _, name := range []string{"a", "b", "c", "a", "d", "negative1", "negative2"} {
		lookup(t, r, name)
	}
	has := func(r *Resolver, name string) bool {
		_, ok := r.cache.Get(transport.Address(name, false).Key())
		return ok
	}
	if !has(r, "a") || !has(r, "d") || !has(r, "negative2") || has(r, "negative1") || has(r, "b") || has(r, "c") {
		t.Fatal("unexpected eviction")
	}
	cfg.Cache.MaxMemory = 1
	r = openTest(t, cfg)
	if ip := lookup(t, r, "a"); ip == "" || has(r, "a") {
		t.Fatal("oversized record")
	}
}

func TestCapacityAfterRestart(t *testing.T) {
	cfg := settings(t, func(string, uint16) testdns.Reply { return testdns.Reply{Address: "192.0.2.7", TTL: 60} })
	db := testDB(t)
	store := option.DNSStore{Enabled: true, Pending: 1 << 20, Flush: time.Hour}
	r := openWithStore(t, cfg, db, store)
	for _, name := range []string{"a", "b", "c", "d"} {
		lookup(t, r, name)
	}
	check(t, r.Close())
	cfg.Cache.MaxEntries = 1
	store.Pending = 1
	r = openWithStore(t, cfg, db, store)
	r.cache.mu.Lock()
	n := len(r.cache.items)
	r.cache.mu.Unlock()
	if n != 1 {
		t.Fatal(n)
	}
	check(t, r.Close())
	check(t, db.View(func(tx *kv.Tx) error {
		for _, name := range [][]byte{records, expiry} {
			n := 0
			for range tx.Bucket(name).Prefix(nil) {
				n++
			}
			if n != 1 {
				t.Fatalf("%s left %d", name, n)
			}
		}
		return nil
	}))
}

func BenchmarkCacheCapacity(b *testing.B) {
	var cfg option.DNS
	cfg.Servers = []option.DNSServer{{Address: testdns.Serve(b, func(string, uint16) testdns.Reply { return testdns.Reply{TTL: 3600, Address: "192.0.2.2"} })}}
	cfg.Timeout = time.Second
	cfg.Cache.Enabled = true
	cfg.Cache.MaxEntries = 65536
	cfg.Cache.MaxMemory = 64 << 20
	r, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer r.Close()
	m, err := r.exchange(b.Context(), transport.Address("cache.example", false))
	if err != nil {
		b.Fatal(err)
	}
	key := m.Key()
	n := 0
	b.ReportAllocs()
	for b.Loop() {
		key.Name = strconv.Itoa(n) + ".example."
		r.store(key, m, nil)
		n++
	}
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	if len(r.cache.items) > cfg.Cache.MaxEntries || r.cache.used > int64(cfg.Cache.MaxMemory) {
		b.Fatal("cache limit exceeded")
	}
	b.ReportMetric(float64(len(r.cache.items)), "entries")
	b.ReportMetric(float64(r.cache.used), "estimated-bytes")
}
