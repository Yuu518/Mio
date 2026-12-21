package rule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mio/common/kv"
	"mio/option"
	"mio/test/testutil"
)

func TestRuleSetFormats(t *testing.T) {
	data := []byte("rules:\n  - domain-suffix: [video.example]\n  - network: tcp\n    port: [443]\n    domain: [stream.example]\n  - ip-cidr: [192.0.2.0/24]\n")
	set, err := parseSet("yaml", data)
	if err != nil {
		t.Fatal(err)
	}
	if set.match(Query{Domain: "cdn.video.example"}) != yes || set.match(Query{Domain: "stream.example", Port: 443, Network: "tcp"}) != yes || set.match(Query{Domain: "stream.example", Port: 80, Network: "tcp"}) != pending || set.match(Query{IP: netip.MustParseAddr("192.0.2.2")}) != yes {
		t.Fatal("incorrect nested rule matching")
	}
	for _, body := range []string{"- action: direct", "- outbound: direct", "- rule-set: [other]", "- domain-regex: ['[']", "- {}", "[]"} {
		if _, err := parseSet("yaml", []byte("rules:\n  "+body)); err == nil {
			t.Fatal("accepted invalid external YAML", body)
		}
	}
	for _, tc := range []struct{ format, data string }{
		{"domain", "..example.org"}, {"domain-suffix", "bad value"}, {"ip-cidr", "1.2.3.4"}, {"domain", ""},
	} {
		if _, err := parseSet(tc.format, []byte(tc.data)); err == nil {
			t.Error(tc)
		}
	}
}

func TestLocalRuleSources(t *testing.T) {
	dir := testutil.Dir(t)
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("denied", "old.example\n")
	write("networks", "192.0.2.0/24\n2001:db8::/32")
	c, err := option.Decode([]byte(`dns:
  listener: {enabled: true}
  servers: [udp://127.0.0.1]
route:
  rule-sets:
    - {name: domains, type: local, format: domain-suffix, path: denied}
    - {name: network, type: local, format: ip-cidr, path: networks}
    - {name: unused, type: local, format: domain, path: missing}
  rules:
    - rule-set: [domains, network]
      action: reject
`), dir)
	if err != nil {
		t.Fatal(err)
	}
	table, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(table.sources) != 2 {
		t.Fatal("unreferenced set loaded")
	}
	if !table.Dynamic() {
		t.Fatal("rule set decisions cannot be cached across updates")
	}
	for _, q := range []Query{{Domain: "sub.OLD.example."}, {IP: netip.MustParseAddr("192.0.2.3")}, {IP: netip.MustParseAddr("2001:db8::1")}} {
		if table.Decide(q) != "reject" {
			t.Fatal(q)
		}
	}
	s := table.sources[0]
	modified := s.file.ModTime()
	write("denied", "wrong format")
	if err := os.Chtimes(s.cfg.Path, modified, modified); err != nil {
		t.Fatal(err)
	}
	if s.loadLocal() == nil || table.Decide(Query{Domain: "old.example"}) != "reject" {
		t.Fatal("invalid content replaced valid rules")
	}
	write("denied", "alt.example\n")
	if err := os.Chtimes(s.cfg.Path, modified, modified); err != nil {
		t.Fatal(err)
	}
	if err := s.loadLocal(); err != nil || table.Decide(Query{Domain: "alt.example"}) != "reject" {
		t.Fatal("same-size rule update was skipped", err)
	}
	write("replacement", "new.example\n")
	if err := os.Rename(filepath.Join(dir, "replacement"), s.cfg.Path); err != nil {
		t.Fatal(err)
	}
	if err := s.loadLocal(); err != nil {
		t.Fatal(err)
	}
	if table.Decide(Query{Domain: "alt.example"}) == "reject" || table.Decide(Query{Domain: "new.example"}) != "reject" {
		t.Fatal("replacement ignored")
	}
	c.Route.Rules[0].Sets = []string{"missing"}
	if _, err = New(c); err == nil {
		t.Fatal("accepted dangling reference")
	}
}

func TestRemoteUpdatesAndRecovery(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n > 1 && n <= 4 && (r.Header.Get("If-None-Match") != "v1" || r.Header.Get("If-Modified-Since") == "") {
			t.Error("missing conditional headers")
		}
		w.Header().Set("Last-Modified", time.Unix(0, 0).UTC().Format(http.TimeFormat))
		switch n {
		case 1:
			w.Header().Set("ETag", "v1")
			w.Write([]byte("old.example"))
		case 2:
			w.WriteHeader(http.StatusNotModified)
		case 3:
			w.Write([]byte("bad value"))
		default:
			w.Header().Set("ETag", "v2")
			w.Write([]byte("new.example"))
		}
	}))
	defer srv.Close()
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var c option.Options
	c.Route.Final = "direct"
	c.Route.Sets = []option.RuleSet{{Name: "remote", Type: "remote", Format: "domain", URL: srv.URL, Interval: time.Second}}
	c.Route.Rules = []option.Rule{{Sets: []string{"remote"}, Action: "reject"}}
	table, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	s := table.sources[0]
	s.client = srv.Client()
	if err = table.Prepare(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	before := s.current.Load()
	if err = s.fetch(t.Context(), db); err != nil || s.current.Load() != before {
		t.Fatal("304 changed index", err)
	}
	if s.fetch(t.Context(), db) == nil || s.current.Load() != before || table.Decide(Query{Domain: "old.example"}) != "reject" {
		t.Fatal("invalid content published")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); table.Watch(ctx, db) }()
	defer func() { cancel(); <-done }()
	end := time.Now().Add(5 * time.Second)
	for table.Decide(Query{Domain: "new.example"}) != "reject" {
		if time.Now().After(end) {
			t.Fatal("automatic refresh failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	srv.Close()
	other, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = other.Prepare(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if other.Decide(Query{Domain: "new.example"}) != "reject" || other.Decide(Query{Domain: "old.example"}) != "direct" {
		t.Fatal("wrong snapshot recovered")
	}
	c.Route.Sets[0].URL += "/other"
	changed, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if changed.sources[0].restore(db) {
		t.Fatal("applied cache to wrong source")
	}
}

func TestInterruptedSnapshot(t *testing.T) {
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	set := option.RuleSet{Format: "domain"}
	src := &source{cfg: set}
	data := bytes.Repeat([]byte("kept.example\n"), chunkSize/10)
	meta := snapshot{Size: len(data), Digest: sha256.Sum256(data)}
	if err = src.save(t.Context(), db, meta, data); err != nil {
		t.Fatal(err)
	}
	interrupted := snapshot{Size: chunkSize * 2, Digest: sha256.Sum256([]byte("next"))}
	err = db.Update(func(tx *kv.Tx) error {
		return tx.Bucket(ruleBucket).Put(src.chunkKey(interrupted, 0), data[:chunkSize])
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if src.save(ctx, db, interrupted, data) == nil {
		t.Fatal("canceled update published")
	}
	recovered := &source{cfg: set}
	if !recovered.restore(db) || recovered.current.Load().match(Query{Domain: "kept.example"}) != yes {
		t.Fatal("lost last complete version")
	}
}
