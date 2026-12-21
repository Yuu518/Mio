package xboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/common/kv"
	"mio/common/metrics"
	"mio/service/accounting"
	"mio/test/testutil"
)

const oldPanelConfig = `{"protocol":"snell","listen_ip":"127.0.0.1","server_port":4000,"version":6,"multi_user_authentication":"psk","base_config":{"pull_interval":17,"push_interval":29}}`
const receiptConfig = `{"node_config":{"protocol":"snell","listen_ip":"127.0.0.1","server_port":4000,"version":6,"multi_user_authentication":"psk"},"sync":{"pull_interval":21,"push_interval":36},"capabilities":{"report_ack":true,"report_parts":true}}`
const tokenRequired = `{"message":"The token field is required.","errors":{"token":["The token field is required."]}}`

func TestV2AutoDetect(t *testing.T) {
	var probes, legacyRequests atomic.Int32
	var upgraded atomic.Bool
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("node_id") != "7" || q.Has("node_type") {
			t.Error("unexpected node parameters")
		}
		if upgraded.Load() {
			if q.Has("token") || r.Header.Get("Authorization") != "Bearer rotated" {
				t.Error("unexpected upgraded auth")
			}
		} else if !q.Has("token") {
			if r.Header.Get("Authorization") != "Bearer sample-test-token" {
				t.Error("missing initial authorization")
			}
			probes.Add(1)
			w.WriteHeader(422)
			fmt.Fprint(w, tokenRequired)
			return
		} else {
			if q.Get("token") != "sample-test-token" || r.Header.Get("Authorization") != "" {
				t.Error("invalid query auth")
			}
			legacyRequests.Add(1)
		}
		switch filepath.Base(r.URL.Path) {
		case "config":
			if upgraded.Load() {
				fmt.Fprint(w, receiptConfig)
				return
			}
			if r.Header.Get("If-None-Match") != "" {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", `"c1"`)
			fmt.Fprint(w, oldPanelConfig)
		case "user":
			if r.Header.Get("If-None-Match") != "" {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", `"u1"`)
			fmt.Fprint(w, `{"users":[{"id":1,"uuid":"`+uid+`"}]}`)
		case "report":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["report_parts"] != nil || body["report_seq"] != nil || body["report_stream"] != nil {
				t.Error("invalid report")
			}
			if body["traffic"] == nil && (body["metrics"] == nil || body["online"] == nil) {
				t.Error("missing legacy status info")
			}
			fmt.Fprint(w, `{"data":true}`)
		default:
			w.WriteHeader(404)
		}
	})
	p.AutoPull, p.AutoPush = true, true
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	m := Member{7, "snell"}
	snap, err := c.Fetch(ctx, m, nil, 12)
	if err != nil || !snap.Legacy || !snap.LegacyReport || !c.CanReport(snap) || snap.User(1).Auth.Key != uid {
		t.Fatal("legacy sync failed", err)
	}
	if pull, push := c.Intervals(); pull != 17*time.Second || push != 29*time.Second {
		t.Fatal("legacy policy", pull, push)
	}
	for i := range 2 {
		if i == 1 {
			auth := *c.auth.Load()
			auth.checked = time.Now().Add(-time.Hour)
			c.auth.Store(&auth)
		}
		next, e := c.Fetch(ctx, m, snap, 12)
		if e != nil || next != snap || !c.CanReport(next) {
			t.Fatal("304", e)
		}
	}
	if err = c.LegacyTraffic(ctx, 7, accounting.Batch{Traffic: map[int64][2]uint64{1: {12, 15}}}); err != nil {
		t.Fatal(err)
	}
	if err = c.LegacyStatus(ctx, 7, Payload{Metrics: map[string]any{"a": 1}, Online: map[int64]int{1: 1}}); err != nil {
		t.Fatal(err)
	}
	if probes.Load() != 2 || legacyRequests.Load() != 8 {
		t.Fatal("unexpected negotiation count", probes.Load(), legacyRequests.Load())
	}
	if _, failures, _ := c.Metrics(); failures != 0 {
		t.Fatal("successful negotiation counted as failure")
	}
	if err = os.WriteFile(p.TokenFile, []byte("rotated"), 0600); err != nil {
		t.Fatal(err)
	}
	if c.CanReport(snap) {
		t.Fatal("reporting using old token state")
	}
	upgraded.Store(true)
	next, err := c.Fetch(ctx, m, snap, 12)
	if err != nil || next.LegacyReport || !next.Legacy || c.CanReport(snap) {
		t.Fatal("independent receipt upgrade failed", err)
	}
}

func TestV2NoTokenFallback(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{401, tokenRequired}, {403, tokenRequired}, {500, tokenRequired}, {422, `{"message":"Invalid token","errors":{"token":["Invalid token"]}}`},
		{422, `{"errors":{"node_id":["required"]}}`}, {422, `{"message":"missing token","errors":{"node_id":["required"],"token":["validation.required"]}}`}, {422, `invalid`},
	} {
		var calls atomic.Int32
		p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Query().Has("token") {
				t.Error("unexpected token in query")
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Fetch(t.Context(), Member{7, "snell"}, nil, 10)
		if !errors.Is(err, HTTPError(tc.status)) || calls.Load() != 1 {
			t.Fatal("unexpected retry", err)
		}
		c.Close()
	}
	if !missingToken([]byte(`{"errors":{"token":["validation.required"]}}`)) || !missingToken([]byte(`{"errors":{"token":["token 不能为空。"]}}`)) {
		t.Fatal("localized token validation")
	}
	var count atomic.Int32
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(422)
		fmt.Fprint(w, tokenRequired)
	})
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Report(t.Context(), 7, accounting.Batch{Traffic: map[int64][2]uint64{1: {2, 3}}}); !errors.Is(err, HTTPError(422)) || count.Load() != 1 {
		t.Fatal("report replayed", err)
	}
}

func TestV2QueryTokenWithReceipts(t *testing.T) {
	var probes, reports atomic.Int32
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.Query().Has("token") {
			w.WriteHeader(422)
			fmt.Fprint(w, tokenRequired)
			return
		}
		if r.Header.Get("Authorization") != "" || r.URL.Query().Get("token") != "sample-test-token" {
			t.Error("unexpected auth")
		}
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			fmt.Fprint(w, `{"nodes":[{"id":7,"type":"snell"}],"sync":{"pull_interval":12,"push_interval":16}}`)
		case "/api/v2/server/config":
			fmt.Fprint(w, receiptConfig)
		case "/api/v2/server/user":
			fmt.Fprint(w, `{"users":[{"id":1,"uuid":"`+uid+`"}]}`)
		case "/api/v2/server/machine/report":
			var b struct {
				Nodes map[int64]Payload `json:"nodes"`
			}
			if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.Nodes) != 1 || len(b.Nodes[7].Traffic) != 0 {
				t.Error("unsafe probe")
			}
			probes.Add(1)
			w.WriteHeader(404)
		case "/api/v2/server/report":
			var b Payload
			if json.NewDecoder(r.Body).Decode(&b) != nil || b.Stream != "s" || b.Seq != 1 || !b.Parts || b.Traffic[1] != [2]uint64{2, 3} {
				t.Error("missing receipt metadata")
			}
			reports.Add(1)
			fmt.Fprint(w, `{"results":{"traffic":{"ok":true,"report_stream":"s","report_seq":1}}}`)
		default:
			w.WriteHeader(404)
		}
	})
	p.Mode, p.MachineID, p.NodeID = "machine", 8, 0
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	members, err := c.Members(t.Context())
	if err != nil || len(members) != 1 {
		t.Fatal(err)
	}
	snap, err := c.Fetch(t.Context(), members[0], nil, 10)
	if err != nil || snap.LegacyReport || !snap.Legacy {
		t.Fatal("expected a legacy user with receipts", err)
	}
	for range 2 {
		if ok, e := c.VerifyBatch(t.Context(), 7); ok || e != nil || !c.LegacyMachine {
			t.Fatal("unsupported machine batch", e)
		}
	}
	err = c.Report(t.Context(), 7, accounting.Batch{Stream: "s", Seq: 1, Traffic: map[int64][2]uint64{1: {2, 3}}})
	if err != nil || probes.Load() != 1 || reports.Load() != 1 {
		t.Fatal("unexpected retries", err)
	}
}

func TestV2LegacyMachine(t *testing.T) {
	var requests atomic.Int32
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("machine_id") != "8" {
			t.Error("missing machine id")
		}
		if r.URL.Query().Get("token") != "sample-test-token" {
			w.WriteHeader(422)
			fmt.Fprint(w, `{"errors":{"token":["validation.required"]}}`)
			return
		}
		requests.Add(1)
		switch filepath.Base(r.URL.Path) {
		case "nodes":
			fmt.Fprint(w, `{"nodes":[{"id":7,"type":"snell"}],"base_config":{"pull_interval":12,"push_interval":16}}`)
		case "status":
			fmt.Fprint(w, `{"data":true}`)
		default:
			w.WriteHeader(404)
		}
	})
	p.Mode, p.MachineID, p.NodeID, p.AutoPull, p.AutoPush = "machine", 8, 0, true, true
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	members, err := c.Members(t.Context())
	if err != nil || len(members) != 1 || c.MachineBatch || !c.LegacyMachine {
		t.Fatal(err)
	}
	if a, b := c.Intervals(); a != 12*time.Second || b != 16*time.Second {
		t.Fatal(a, b)
	}
	if err = c.MachineStatus(t.Context(), &metrics.Status{}); err != nil || requests.Load() != 2 {
		t.Fatal(err)
	}
}

func TestV2ReceiptUpgrade(t *testing.T) {
	for _, body := range []string{`{"node_config":{},"base_config":{"pull_interval":1,"push_interval":2}}`, strings.Replace(oldPanelConfig, `"base_config":{`, `"base_config":{"report_ack":true,`, 1), strings.Replace(receiptConfig, `"report_parts":true`, `"report_parts":false`, 1), `{"protocol":"snell"}`} {
		if _, _, err := decodeConfig(json.RawMessage(body), false); err == nil {
			t.Error("accepted partial config")
		}
	}
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var modern atomic.Bool
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if filepath.Base(r.URL.Path) == "config" {
			if modern.Load() {
				fmt.Fprint(w, receiptConfig)
			} else {
				fmt.Fprint(w, oldPanelConfig)
			}
			return
		}
		fmt.Fprint(w, `{"users":[{"id":1,"uuid":"`+uid+`"}]}`)
	})
	for i := range 3 {
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		a, err := c.Archive(db)
		if err != nil {
			t.Fatal(err)
		}
		items, err := a.Load(time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		prev := items[7].Snapshot
		if i == 1 && (prev == nil || !prev.LegacyReport || c.CanReport(prev)) {
			t.Fatal("legacy snapshot not isolated")
		}
		modern.Store(i == 1)
		snap, err := c.Fetch(t.Context(), Member{7, "snell"}, prev, 10)
		if i == 2 {
			if err == nil || prev != nil {
				t.Fatal("accepted downgraded response or stale snapshot")
			}
		} else if err != nil || snap.LegacyReport != (i == 0) {
			t.Fatal("sync", i, err)
		}
		if i == 0 {
			if e := a.Save(map[int64]Saved{7: {Snapshot: snap, Updated: time.Now()}}); e != nil {
				t.Fatal(e)
			}
		}
		c.Close()
	}
}
