package xboard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter"
	"mio/common/kv"
	"mio/option"
	"mio/service/accounting"
	"mio/test/client"
	"mio/test/testutil"
)

const uid = "bd0b7bfb-7a42-40f5-8dc4-62946ff87a5d"

func fixturePanel(t *testing.T, handler http.HandlerFunc) option.Panel {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dir := testutil.Dir(t)
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("sample-test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	return option.Panel{Name: "demo", URL: srv.URL, Type: "xboard", Version: 2, NodeID: 7, Mode: "node", Protocol: "snell", TokenFile: token, Timeout: 2 * time.Second, Protocols: []string{"snell"}, Ports: []uint16{4000}}
}
func TestLegacyAndDelta(t *testing.T) {
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("token") != "sample-test-token" || q.Get("node_type") != "snell" || q.Get("node_id") != "7" {
			t.Error("wrong V1 credentials")
		}
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			fmt.Fprint(w, `{"protocol":"snell","listen_ip":"::","server_port":4000,"version":5,"multi_user_authentication":"psk"}`)
		case "/api/v1/server/UniProxy/user":
			fmt.Fprintf(w, `{"credential_protocol":"snell","users":[{"id":2,"revision":1,"credential":{"psk":"%s"}}]}`, uid)
		case "/api/v1/server/UniProxy/push":
			var body map[string][2]uint64
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["2"] != [2]uint64{12, 16} {
				t.Error(body)
			}
			fmt.Fprint(w, `{"data":true}`)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	})
	p.Version = 1
	p.TokenFile, p.Token = "", "sample-test-token"
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	snap, err := c.Fetch(t.Context(), Member{7, "snell"}, nil, 100)
	if err != nil || snap.User(2).Auth.Key != uid {
		t.Fatal(snap, err)
	}
	if err = c.LegacyTraffic(t.Context(), 7, accounting.Batch{Traffic: map[int64][2]uint64{2: {12, 16}}}); err != nil {
		t.Fatal(err)
	}
	changed, err := c.Delta(Event{ID: 7, Data: []byte(`{"credential_protocol":"snell","action":"remove","users":[{"id":2,"revision":1}]}`)}, snap, 100)
	if err != nil || changed.Len() > 0 || snap.Len() != 1 {
		t.Fatal(err)
	}
	stale, err := c.Fetch(t.Context(), Member{7, "snell"}, changed, 100)
	if err != nil || stale.Len() != 0 {
		t.Fatal("stale user list undid revocation", err)
	}
	expired := stale.recent.Edit()
	change := stale.recent.Get(2)
	change.Until = time.Now().Add(-time.Second).UnixNano()
	expired.Set(2, change)
	stale.recent = expired.Finish()
	restored, err := c.Fetch(t.Context(), Member{7, "snell"}, stale, 100)
	if err != nil || restored.User(2).Auth.Key != uid {
		t.Fatal("re-authorization failed", err)
	}
	changed, err = c.Delta(Event{ID: 7, Data: []byte(fmt.Sprintf(`{"credential_protocol":"snell","action":"add","users":[{"id":5,"revision":1,"credential":{"psk":"%s"},"device_limit":3}]}`, uid))}, changed, 100)
	if err != nil || changed.User(5).Auth.Key != uid || changed.User(5).Limit != 3 {
		t.Fatal(err)
	}
}
func TestMachineBatchAndRoutes(t *testing.T) {
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample-test-token" || r.URL.Query().Get("machine_id") != "8" {
			t.Error("machine auth")
		}
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			fmt.Fprint(w, `{"nodes":[{"id":7,"type":"hysteria"}],"sync":{"pull_interval":12,"push_interval":13}}`)
		case "/api/v2/server/config":
			fmt.Fprint(w, `{"node_config":{"listen_ip":"::","protocol":"hysteria","version":2,"server_port":4000,"obfs":"salamander","obfs-password":"sample-obfs","up_mbps":8,"down_mbps":10,"routes":[{"match":["*.deny.example"],"action":"block"},{"match":["dns.example"],"action":"dns","action_value":"1.1.1.1"}]},"capabilities":{"report_parts":true,"report_ack":true}}`)
		case "/api/v2/server/user":
			fmt.Fprintf(w, `{"credential_protocol":"hysteria2","users":[{"id":4,"revision":1,"credential":{"password":"%s"}}]}`, uid)
		case "/api/v2/server/machine/report":
			var data struct{ Nodes map[int64]Payload }
			if json.NewDecoder(r.Body).Decode(&data) != nil {
				t.Error("malformed report")
				return
			}
			if data.Nodes[7].Metrics != nil && len(data.Nodes[7].Traffic) == 0 {
				fmt.Fprint(w, `{"results":{"nodes":{"7":{"status":{"ok":true}}}}}`)
				return
			}
			if data.Nodes[7].Traffic[4][1] != 21 {
				t.Error(data)
			}
			fmt.Fprintf(w, `{"results":{"nodes":{"7":{"traffic":{"ok":true,"report_stream":"%s","report_seq":12},"status":{"ok":false,"code":500}}}}}`, uid)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	})
	p.NodeID, p.MachineID, p.Mode = 0, 8, "machine"
	p.TokenFile, p.Token = "", "sample-test-token"
	p.TLS = &option.TLS{CertFile: "cert", KeyFile: "key"}
	p.Protocols = []string{"hysteria2"}
	p.AllowRoutes, p.AutoPull, p.AutoPush = true, true, true
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	members, err := c.Members(t.Context())
	if err != nil || len(members) != 1 || !c.MachineBatch {
		t.Fatal(members, err)
	}
	snap, err := c.Fetch(t.Context(), members[0], nil, 100)
	if err != nil || snap.Inbound.Protocol != "hysteria2" || snap.Inbound.UpMbps != 8 || snap.Credentials.Obfs != "sample-obfs" || snap.Rules[0].Action != "reject" || snap.DNS[0].Server != "udp://1.1.1.1:53" {
		t.Fatal(snap, err)
	}
	a, b := c.Intervals()
	if a != 12*time.Second || b != 13*time.Second {
		t.Fatal(a, b)
	}
	if verified, err := c.VerifyBatch(t.Context(), 7); err != nil || !verified {
		t.Fatal("machine batch probe failed")
	}
	node := Payload{Stream: uid, Seq: 12, Traffic: map[int64][2]uint64{4: {20, 21}}}
	ack, err := c.Batch(t.Context(), nil, map[int64]Payload{7: node})
	if err != nil || !node.Confirmed(ack[7]) || ack[7].Status.OK {
		t.Fatal(ack, err)
	}
	node.Seq++
	if node.Confirmed(ack[7]) {
		t.Fatal("accepted a mismatched receipt")
	}
}
func TestEncryptedSnapshot(t *testing.T) {
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	dir := testutil.Dir(t)
	p.TLS = &option.TLS{Allowed: []string{"self", "http", "dns"}, Domains: []string{"mio.example.org"}}
	p.Snapshot.Enabled = new(true)
	p.Snapshot.Key = filepath.Join(dir, "snapshot.key")
	if err := os.WriteFile(p.Snapshot.Key, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := kv.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a, err := c.Archive(db)
	if err != nil {
		t.Fatal(err)
	}
	node := nodeConfig{ServerName: "mio.example.org", Cert: map[string]any{"cert_mode": "self"}}
	cert, err := c.certificate(t.Context(), node)
	if err != nil || !cert.RenewAt.After(time.Now()) {
		t.Fatal(err)
	}
	stored, err := c.certificate(t.Context(), node)
	if err != nil || !bytes.Equal(cert.Key, stored.Key) {
		t.Fatal("identity not reused", err)
	}
	for _, mode := range []string{"http", "dns", "content", "self"} {
		node.Cert["cert_mode"] = mode
		if mode == "self" {
			node.ServerName = "other.example.org"
		}
		if _, err := c.certificate(t.Context(), node); err == nil {
			t.Fatal("unapproved certificate", mode)
		}
	}
	snap := &Snapshot{Member: Member{7, "snell"}}
	batch := snap.edit()
	batch.set(1, User{Account: account{ID: 1, Credential: credential{PSK: uid}, Revision: 1}, Auth: adapter.Credential{Key: uid}})
	batch.finish(snap)
	if err = a.Save(map[int64]Saved{7: {snap, time.Now().Add(-2 * time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	if err = db.View(func(tx *kv.Tx) error {
		raw := tx.Bucket(archiveBucket).Get(a.key[:])
		if bytes.Contains(raw, []byte(uid)) || len(raw) == 0 {
			t.Error("snapshot not encrypted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	items, err := a.Load(time.Hour)
	if err != nil || items[7].Snapshot.User(1).Auth.Key != uid {
		t.Fatal(err)
	}
	if items, err = a.Load(time.Minute); err != nil || len(items) != 0 {
		t.Fatal("expired snapshot restored")
	}
	a.aad[0] ^= 1
	if _, err = a.Load(time.Hour); err == nil {
		t.Fatal("wrong identity accepted")
	}
	if err = a.Save(nil); err != nil {
		t.Fatal(err)
	}
	if items, err = a.Load(time.Hour); err != nil || len(items) != 0 {
		t.Fatal("revoked snapshot restored")
	}
}
func TestTidalab(t *testing.T) {
	for _, kind := range []string{"trojan", "shadowsocks"} {
		p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
			switch filepath.Base(r.URL.Path) {
			case "config":
				if r.URL.Query().Get("local_port") != "0" {
					t.Error("missing Tidalab API port")
				}
				fmt.Fprint(w, `{"local_addr":"0.0.0.0","local_port":4000}`)
			case "user":
				if kind == "trojan" {
					fmt.Fprintf(w, `{"data":[{"id":10,"revision":1,"trojan_user":{"password":"%s"}}]}`, uid)
				} else {
					fmt.Fprintf(w, `{"data":[{"id":10,"revision":1,"port":4000,"cipher":"aes-128-gcm","secret":"%s"}]}`, uid)
				}
			case "submit":
				fmt.Fprint(w, `{"ret":1}`)
			}
		})
		p.Version, p.Variant, p.Protocol, p.Protocols = 1, "tidalab", kind, []string{kind}
		p.Ports = nil
		p.TLS = &option.TLS{CertFile: "cert", KeyFile: "key"}
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := c.Fetch(t.Context(), Member{7, kind}, nil, 100)
		if err != nil || snap.User(10).Auth.Key != uid || snap.Inbound.Listen != "0.0.0.0:4000" {
			t.Fatal(err)
		}
		if err := c.LegacyTraffic(context.Background(), 7, accounting.Batch{Traffic: map[int64][2]uint64{10: {1, 1}}}); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func TestWebSocketCapability(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		unsupported bool
	}{
		{"unsupported", 200, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws","sync_modes":["poll"]}}`, true},
		{"disabled", 200, `{"websocket":{"enabled":false,"reason":"disabled"}}`, true},
		{"unavailable", 200, `{"websocket":{"enabled":false,"reason":"unavailable"}}`, false},
		{"missing", 404, "", true},
		{"forbidden", 403, "", false},
		{"temporary", 503, "", false},
		{"unapproved", 200, `{"websocket":{"enabled":true,"ws_url":"ws://example.org/ws"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, strings.Replace(tc.body, "%s", r.Host, 1))
			})
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			events := make(chan Event, 4)
			err = c.listen(t.Context(), events)
			if err == nil || (err == errNoWebSocket) != tc.unsupported || len(events) != 0 {
				t.Fatalf("unexpected capability result: %v, events %d", err, len(events))
			}
		})
	}
}

func TestWebSocketModeRejection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		retry  bool
	}{
		{"mode", 0, `{"event":"error","data":{"code":"unsupported_sync_mode"}}`, true},
		{"authentication", 0, `{"event":"error","data":{"message":"invalid token"}}`, false},
		{"identity", 0, `{"event":"auth.success","data":{"node_id":8}}`, false},
		{"forbidden", 403, `{"code":"unsupported_sync_mode"}`, false},
		{"credentials", 422, `{"errors":{"token":["invalid"],"sync_mode":["invalid"]}}`, false},
		{"temporary", 503, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var retried atomic.Bool
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v2/server/handshake" {
					fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws","sync_modes":["delta","notify"]}}`, r.Host)
					return
				}
				if r.URL.Query().Get("sync_mode") == "notify" {
					retried.Store(true)
					w.WriteHeader(409)
					return
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
					return
				}
				if err := testclient.WebSocketEvents(t.Context(), w, r, nil, tc.body); err != nil {
					t.Error(err)
				}
			})
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			events := make(chan Event, 4)
			err = c.listen(t.Context(), events)
			if err == nil || len(events) != 0 || retried.Load() != tc.retry {
				t.Fatalf("unexpected session: %v, events %d, retried %t", err, len(events), retried.Load())
			}
		})
	}
}
