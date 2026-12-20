package app

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter/dnswire/testdns"
	"mio/config"
	"mio/testutil"
)

func TestDNSRejectWithWarmCache(t *testing.T) {
	dir := testutil.Dir(t)
	var hits atomic.Int64
	upstream := testdns.Serve(t, func(string, uint16) testdns.Reply { hits.Add(1); return testdns.Reply{Address: "192.0.2.1", TTL: 30} })
	cfg, err := config.Decode([]byte(fmt.Sprintf(`dns:
  servers: [%s]
  listener:
    enabled: true
    listen: 127.0.0.1:0
`, upstream)), dir)
	check(t, err)
	path := filepath.Join(dir, "denied")
	check(t, os.WriteFile(path, []byte("other.example"), 0600))
	cfg.Route.Sets = []config.RuleSet{{Name: "denied", Type: "local", Format: "domain-suffix", Path: path}}
	cfg.Route.Rules = []config.Rule{{Sets: []string{"denied"}, Action: "reject"}}
	s, err := Start(cfg, nil)
	check(t, err)
	defer s.Close()
	query := func(typ uint16, expected int) {
		for _, ns := range s.dns {
			code, err := testdns.Query(ns.Addr, "sub.denied.example.", typ)
			check(t, err)
			if code != expected {
				t.Fatal(code)
			}
		}
	}
	query(testdns.A, testdns.Success)
	check(t, os.WriteFile(path, []byte("denied.example"), 0600))
	eventually(t, func() bool {
		code, err := testdns.Query(s.dns[0].Addr, "sub.denied.example.", testdns.A)
		check(t, err)
		return code == testdns.NXDomain
	})
	for _, typ := range []uint16{testdns.A, testdns.AAAA, testdns.TXT, testdns.HTTPS} {
		query(typ, testdns.NXDomain)
	}
	if hits.Load() != 1 {
		t.Fatalf("unexpected upstream queries %d", hits.Load())
	}
}

func TestStoreDNSRestart(t *testing.T) {
	var hits atomic.Int64
	upstream := testdns.Serve(t, func(string, uint16) testdns.Reply {
		hits.Add(1)
		return testdns.Reply{Address: "192.0.2.1", TTL: 60}
	})
	dir := testutil.Dir(t)
	query := func(store string, want int64) {
		t.Helper()
		cfg, err := config.Decode([]byte(fmt.Sprintf(`state:
  store-dns: %s
dns:
  servers: [%s]
  listener: {enabled: true, listen: '127.0.0.1:0'}
`, store, upstream)), dir)
		check(t, err)
		s, err := Start(cfg, nil)
		check(t, err)
		defer func() { check(t, s.Close()) }()
		for _, ns := range s.dns {
			code, err := testdns.Query(ns.Addr, "host.example.", testdns.A)
			check(t, err)
			if code != testdns.Success || hits.Load() != want {
				t.Fatalf("store-dns %s: code %d, upstream hits %d, want %d", store, code, hits.Load(), want)
			}
		}
	}
	query("true", 1)
	query("{enabled: true, flush-interval: 1m, max-pending-bytes: 64KiB}", 1)
	query("false", 2)
}

func TestAutomaticRuleReload(t *testing.T) {
	dir := testutil.Dir(t)
	path := filepath.Join(dir, "denied")
	check(t, os.WriteFile(path, []byte("old.example"), 0600))
	url := testdns.Serve(t, func(string, uint16) testdns.Reply { return testdns.Reply{Address: "192.0.2.1", TTL: 60} })
	cfg, err := config.Decode([]byte(fmt.Sprintf("dns:\n  listener: {enabled: true, listen: '127.0.0.1:0'}\n  servers: [%s]\n", url)), dir)
	check(t, err)
	cfg.Route.Sets = []config.RuleSet{{Name: "denied", Type: "local", Format: "domain", Path: path}}
	cfg.Route.Rules = []config.Rule{{Sets: []string{"denied"}, Action: "reject"}}
	s, err := Start(cfg, nil)
	check(t, err)
	defer s.Close()
	query := func(name string) int {
		code, err := testdns.Query(s.dns[0].Addr, name, testdns.A)
		check(t, err)
		return code
	}
	if query("new.example") != testdns.Success || query("old.example") != testdns.NXDomain {
		t.Fatal("initial rules not active")
	}
	check(t, os.WriteFile(path, []byte("new.example\n"), 0600))
	end := time.Now().Add(5 * time.Second)
	for query("new.example") != testdns.NXDomain {
		if time.Now().After(end) {
			t.Fatal("old DNS policy retained")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if query("old.example") != testdns.Success {
		t.Fatal("previous policy still in use")
	}
}
