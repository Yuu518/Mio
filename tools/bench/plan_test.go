package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/testutil"
)

func localSettings() settings {
	ip := netip.MustParseAddr("127.0.0.1")
	return settings{ip, ip, bytes.Repeat([]byte{5}, 32), true}
}

func TestScope(t *testing.T) {
	s := localSettings()
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	s.Smoke = false
	s.A = netip.MustParseAddr("10.0.0.4")
	s.B = netip.MustParseAddr("10.0.0.2")
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.0.0.4", "127.0.0.1", "::1", "0.0.0.0", "192.0.2.2", "169.254.169.254"} {
		s.B = netip.MustParseAddr(ip)
		if s.validate() == nil {
			t.Fatal(ip)
		}
	}
	for _, name := range []string{"-F", "-oCommand", "a b", "a;echo", "user@", "user@-x"} {
		if sshName.MatchString(name) {
			t.Fatal(name)
		}
	}
	seen := map[string]bool{}
	var duration time.Duration
	for _, p := range plan(false) {
		if p.Connections > 2000 || p.Duration > time.Minute || p.Connections <= 0 || seen[p.Name] {
			t.Fatal(p)
		}
		duration += p.Duration
		seen[p.Name] = true
	}
	if duration > 30*time.Minute || !seen["db-default-3"] || !seen["hold-3"] {
		t.Fatal(duration)
	}
}

func TestLedgerAndPartialResults(t *testing.T) {
	dir := filepath.Join(testutil.Dir(t), "logs")
	j, err := openJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	p := stage{Name: "check", Protocol: "snell6", Direction: "up", Connections: 2}
	a := message{Name: p.Name, Cert: []byte("secret"), Result: &result{Connected: 2, Gbps: 1}}
	b := message{Name: p.Name, Result: &result{}}
	a.Result.Traffic[0].Up = 3
	b.Result.Traffic[1].Up = 3
	r := evaluate(p, a, b)
	if r.Status != "FAIL" {
		t.Fatal("misattributed traffic")
	}
	if err = j.record("A", a); err != nil {
		t.Fatal(err)
	}
	if err = j.add(r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil || !bytes.Contains(data, []byte("check")) || bytes.Contains(data, []byte("Cert")) {
		t.Fatal(err, string(data))
	}
	data, err = os.ReadFile(filepath.Join(dir, "summary.csv"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || len(records) != 2 || records[1][12] != "FAIL" {
		t.Fatal(err, records)
	}
	if err = j.report(false, errors.New("interrupted")); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "report.md"))
	if err != nil || !strings.Contains(string(data), "interrupted") {
		t.Fatal(err)
	}
	if _, err = openJournal(dir); err == nil {
		t.Fatal("overwrote run")
	}
	if err = render(".", dir); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil || !bytes.Contains(data, []byte("FAIL")) || bytes.Contains(data, []byte("ZgotmplZ")) {
		t.Fatal("report rendering failed", err)
	}
}

func TestSampleRecovery(t *testing.T) {
	path := filepath.Join(testutil.Dir(t), "events.jsonl")
	sample := `{"Time":"2026-12-18T01:00:00Z","Role":"B","Kind":"sample","Name":"hold","Values":{"hostCPU":10,"rss":2097152,"cpuSeconds":0.3,"retrans":3}}
{"Time":"2026-12-18T01:00:01Z","Role":"B","Kind":"sample","Name":"hold","Values":{"hostCPU":30,"rss":1048576,"cpuSeconds":2.3,"retrans":4}}
{"Time":`
	if err := os.WriteFile(path, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	values, err := readSamples(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := summarize(values["B/hold"])
	if v.Samples != 2 || v.MeanCPU != 20 || v.MaxRSS != 2 || v.Retrans != 1 || v.Cores < 1.99 || v.Cores > 2.01 || v.CPUChart == "" {
		t.Fatal(v)
	}
	if err = os.WriteFile(path, []byte("oops\n"+sample), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readSamples(path, nil); err == nil {
		t.Fatal("ignored mid-file failure")
	}
}

func TestCheckpointAndReleaseReport(t *testing.T) {
	dir := filepath.Join(testutil.Dir(t), "logs")
	j, err := openJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	for _, entry := range []struct {
		name  string
		speed float64
	}{
		{"db-deferred-1", 21}, {"db-default-1", 22},
		{"db-default-2", 19}, {"db-deferred-2", 18},
		{"db-deferred-3", 20}, {"db-pressure", 1},
	} {
		if err = j.add(row{Stage: stage{Name: entry.name}, Status: "OK", Result: result{Gbps: entry.speed}}); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := buildView(dir); err != nil || d.DB != nil {
		t.Fatal("incomplete comparison", err)
	}
	if err = j.add(row{Stage: stage{Name: "db-default-3"}, Status: "OK", Result: result{Gbps: 17}}); err != nil {
		t.Fatal(err)
	}
	if err = j.add(row{Stage: stage{Name: "hold-1", Direction: "hold"}, Status: "OK", Result: result{Connected: 2000}}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []message{
		{Kind: "sample", Name: "hold-1", Values: map[string]any{"heap": 20 << 20, "fd": 4009}},
		{Kind: "done", Name: "hold-1", Result: &result{Setup: &setupTiming{P99MS: 12.345, Count: 2000}}, Values: map[string]any{"heap": 2 << 20, "fd": 7}},
	} {
		if err = j.record("B", m); err != nil {
			t.Fatal(err)
		}
	}
	if err = render(".", dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"5.00%", "需要复测", "4009 → 7", "20.0 → 2.0", "12.345"} {
		if !bytes.Contains(data, []byte(want)) {
			t.Fatal(want)
		}
	}
}

func TestLabMetering(t *testing.T) {
	if os.Getenv("MIO_LAB_CHECK") != "1" {
		t.Skip("requires isolated loopback ports")
	}
	for _, p := range plan(true) {
		if p.Name != "hold-1" && p.Name != "udp-ss128" && p.Name != "db-pressure" {
			continue
		}
		t.Run(p.Name, func(t *testing.T) {
			s := localSettings()
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			log := &setupLog{samples: make([]setupSpan, 0, p.Connections)}
			stop, cert, err := s.serve(ctx, testutil.Dir(t), p, log)
			if err != nil {
				t.Fatal(err)
			}
			val, loadErr := s.load(ctx, p, cert, new(atomic.Uint64))
			ledger, err := stop()
			if err != nil || loadErr != nil {
				t.Fatal(val.Connected, err, loadErr)
			}
			if p.Direction == "hold" {
				auth := log.summary()
				if val.Setup == nil || auth == nil || val.Setup.Count != p.Connections || auth.Count != p.Connections || val.Setup.P99MS != val.P99MS || len(val.Setup.BatchP99MS) != 20 {
					t.Fatal(val.Setup, auth)
				}
			}
			if r := evaluate(p, message{Result: &val}, message{Result: &result{Traffic: ledger}}); r.Status == "FAIL" {
				t.Fatal(r.Detail)
			}
		})
	}
}
