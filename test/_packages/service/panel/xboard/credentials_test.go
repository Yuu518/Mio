package xboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"mio/option"
)

func TestInvalidPanelCredentials(t *testing.T) {
	c := new(Client)
	for _, tc := range []struct {
		protocol, method string
		value            credential
	}{
		{"vmess", "", credential{UUID: "invalid"}},
		{"tuic", "", credential{UUID: uid}},
		{"socks", "", credential{Username: "alice"}},
		{"http", "", credential{Password: "secret"}},
		{"naive", "", credential{Username: "a:b", Password: "secret"}},
		{"mieru", "", credential{Username: "alice", Password: "secret", UUID: uid}},
		{"snell", "", credential{Password: "secret"}},
		{"trojan", "", credential{UUID: uid}},
		{"shadowsocks", "2022-blake3-aes-128-gcm", credential{Password: uid}},
		{"shadowsocks", "2022-blake3-aes-256-gcm", credential{Key: "QUJDREVGR0hJSktMTU5PUA=="}},
		{"shadowsocks", "2022-blake3-aes-128-gcm", credential{Key: "QUJDREVGR0hJSktMTU5PUA==\n"}},
	} {
		in := option.Inbound{Protocol: tc.protocol, Method: tc.method}
		if _, err := c.convert(&in, account{ID: 1, Revision: 1, Credential: tc.value}); err == nil {
			t.Error(tc.protocol)
		}
	}
	for _, raw := range []string{`{"id":1,"uuid":"` + uid + `"}`, `{"id":1,"credential":{"uuid":"` + uid + `"}}`, `{"id":1,"revision":1,"uuid":"` + uid + `"}`} {
		var a account
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			t.Fatal(err)
		}
		if _, err := c.convert(&option.Inbound{Protocol: "vmess"}, a); err == nil {
			t.Fatal("accepted legacy user")
		}
	}
}

func TestUnexpectedCredentialFields(t *testing.T) {
	for _, extra := range []string{`"token":"extra"`, `"username":""`, `"password":null`, `"PSK":"other"`, `"psk":"other"`} {
		user := fmt.Sprintf(`{"id":1,"revision":2,"credential":{"psk":"valid",%s}}`, extra)
		p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v2/server/config":
				fmt.Fprint(w, `{"node_config":{"listen_ip":"127.0.0.1","server_port":4000,"protocol":"snell","version":6,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`)
			case "/api/v2/server/user":
				fmt.Fprintf(w, `{"credential_protocol":"snell","users":[%s]}`, user)
			}
		})
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		m := Member{7, "snell"}
		if _, err := c.Fetch(t.Context(), m, nil, 10); err == nil {
			t.Error("full sync accepted", extra)
		}
		base := &Snapshot{Member: m, Inbound: option.Inbound{Protocol: "snell"}}
		raw := fmt.Sprintf(`{"credential_protocol":"snell","action":"add","users":[%s]}`, user)
		if _, err := c.Delta(Event{ID: 7, Data: []byte(raw)}, base, 10); err == nil {
			t.Error("delta accepted", extra)
		}
		c.Close()
	}
}

func TestFullListRevokesRecentDelta(t *testing.T) {
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprint(w, `{"node_config":{"listen_ip":"127.0.0.1","server_port":4000,"protocol":"snell","version":6,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`)
		case "/api/v2/server/user":
			fmt.Fprint(w, `{"credential_protocol":"snell","users":[]}`)
		}
	})
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m := Member{7, "snell"}
	base, err := c.Fetch(t.Context(), m, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"credential_protocol":"snell","action":"add","users":[{"id":2,"revision":2,"credential":{"psk":"second"}}]}`)
	changed, err := c.Delta(Event{ID: 7, Data: raw}, base, 10)
	if err != nil || changed.Len() != 1 {
		t.Fatal("missing delta", err)
	}
	next, err := c.Fetch(t.Context(), m, changed, 10)
	if err != nil || next.Len() != 0 || next.Pending() || next.Credentials.Entry(2).Key != "" {
		t.Fatal("full list retained a revoked credential", err)
	}
	_, archive := setupArchive(t)
	if err := archive.Save(map[int64]Saved{7: {Snapshot: next, Updated: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	saved, err := archive.Load(0)
	if err != nil || saved[7].Snapshot.Len() != 0 {
		t.Fatal("revoked user restored offline", err)
	}
	if _, err := c.Delta(Event{ID: 7, Data: raw}, saved[7].Snapshot, 10); err == nil {
		t.Fatal("replayed delta restored a revoked user")
	}
}

func TestFullListRevokesOnlyMissingUsers(t *testing.T) {
	c := new(Client)
	base := &Snapshot{Member: Member{7, "snell"}, Inbound: option.Inbound{Protocol: "snell"}}
	raw := []byte(`{"credential_protocol":"snell","action":"add","users":[{"id":1,"revision":2,"credential":{"psk":"first"}},{"id":2,"revision":2,"credential":{"psk":"second"}}]}`)
	changed, err := c.Delta(Event{ID: 7, Data: raw}, base, 10)
	if err != nil {
		t.Fatal(err)
	}
	current := changed.User(2).Account
	current.Speed, current.Devices = 2, 1
	next := *changed
	if err := c.reconcile(&next, changed, []account{current}, 10); err != nil {
		t.Fatal(err)
	}
	if next.Len() != 1 || next.User(1).Account.ID != 0 || next.User(2).Account != current {
		t.Fatal("full list did not apply the new authorization and limits")
	}
}

func TestCredentialRevision(t *testing.T) {
	c := new(Client)
	old := &Snapshot{Member: Member{7, "socks"}, Inbound: option.Inbound{Protocol: "socks"}}
	first := account{ID: 1, Revision: 1, Credential: credential{Username: "alice", Password: "first"}}
	if err := c.reconcile(old, nil, []account{first}, 10); err != nil {
		t.Fatal(err)
	}
	changed := first
	changed.Credential.Password = "second"
	out := *old
	if err := c.reconcile(&out, old, []account{changed}, 10); err == nil {
		t.Fatal("same revision changed password")
	}
	delta := func(base *Snapshot, a account) (*Snapshot, error) {
		raw, err := json.Marshal(map[string]any{"credential_protocol": "socks", "action": "add", "users": []account{a}})
		if err != nil {
			t.Fatal(err)
		}
		return c.Delta(Event{ID: 7, Data: raw}, base, 10)
	}
	if _, err := delta(old, changed); err == nil {
		t.Fatal("conflicting delta")
	}
	changed.Revision++
	next, err := delta(old, changed)
	if err != nil {
		t.Fatal(err)
	}
	if next.Credentials.Entry(1).Secret != "second" || old.Credentials.Entry(1).Secret != "first" {
		t.Fatal("password rotation")
	}
	if _, err := delta(next, first); err == nil {
		t.Fatal("replayed delta")
	}
	out = *next
	if err := c.reconcile(&out, next, []account{first}, 10); err != nil || out.User(1).Account != changed {
		t.Fatal("stale pull overwrote change", err)
	}
	out = *next
	out.Inbound.Protocol = "trojan"
	if err := c.reconcile(&out, next, nil, 10); err != nil || out.Len() != 0 || out.Pending() {
		t.Fatal("old account retained after protocol change", err)
	}
}

func TestPanelCredentialProtocol(t *testing.T) {
	for _, scope := range []string{"", "socks", "snell"} {
		p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v2/server/config":
				fmt.Fprint(w, `{"node_config":{"listen_ip":"127.0.0.1","server_port":4000,"protocol":"snell","version":6,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`)
			case "/api/v2/server/user":
				fmt.Fprintf(w, `{"credential_protocol":"%s","users":[]}`, scope)
			}
		})
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Fetch(t.Context(), Member{7, "snell"}, nil, 10)
		c.Close()
		if (err == nil) != (scope == "snell") {
			t.Fatalf("unexpected result for %q: %v", scope, err)
		}
	}
	c := new(Client)
	base := &Snapshot{Member: Member{7, "anytls"}, Inbound: option.Inbound{Protocol: "anytls"}}
	if err := c.reconcile(base, nil, []account{{ID: 1, Revision: 1, Credential: credential{Password: "current"}}}, 10); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{
		`{"action":"add","users":[{"id":1,"revision":3,"credential":{"password":"old"}}]}`,
		`{"credential_protocol":"trojan","action":"add","users":[{"id":1,"revision":3,"credential":{"password":"old"}}]}`,
		`{"credential_protocol":"trojan","action":"remove","users":[{"id":1,"revision":2}]}`,
	} {
		if _, err := c.Delta(Event{ID: 7, Data: []byte(data)}, base, 10); err == nil {
			t.Fatal("accepted unscoped or cross-protocol delta")
		}
	}
	for method, want := range map[string]string{
		"aes-128-gcm":             "shadowsocks",
		"2022-blake3-aes-128-gcm": "ss2022_aes128",
		"2022-blake3-aes-256-gcm": "ss2022_aes256",
	} {
		if credentialProtocol(&option.Inbound{Protocol: "shadowsocks", Method: method}) != want {
			t.Fatal(method)
		}
	}
}

func TestRemovedCredentialRevision(t *testing.T) {
	c, archive := setupArchive(t)
	base := &Snapshot{Member: Member{7, "snell"}, Inbound: option.Inbound{Protocol: "snell"}}
	current := account{ID: 1, Revision: 2, Credential: credential{PSK: "current"}}
	if err := c.reconcile(base, nil, []account{current}, 10); err != nil {
		t.Fatal(err)
	}
	remove := Event{ID: 7, Data: []byte(`{"credential_protocol":"snell","action":"remove","users":[{"id":1,"revision":2}]}`)}
	for _, raw := range []string{
		`{"credential_protocol":"snell","action":"remove","users":[{"id":1}]}`,
		`{"credential_protocol":"snell","action":"remove","users":[{"id":1,"revision":1}]}`,
	} {
		if _, err := c.Delta(Event{ID: 7, Data: []byte(raw)}, base, 10); err == nil {
			t.Fatal("accepted unversioned or stale removal")
		}
	}
	removed, err := c.Delta(remove, base, 10)
	if err != nil {
		t.Fatal(err)
	}
	removed, err = c.Delta(remove, removed, 10)
	if err != nil {
		t.Fatal(err)
	}
	add := func(s *Snapshot, revision int64) (*Snapshot, error) {
		raw := fmt.Sprintf(`{"credential_protocol":"snell","action":"add","users":[{"id":1,"revision":%d,"credential":{"psk":"new"}}]}`, revision)
		return c.Delta(Event{ID: 7, Data: []byte(raw)}, s, 10)
	}
	if _, err := add(removed, 3); err == nil {
		t.Fatal("new credential revision bypassed revocation")
	}
	pulled := *removed
	newer := account{ID: 1, Revision: 3, Credential: credential{PSK: "new"}}
	if err := c.reconcile(&pulled, removed, []account{newer}, 10); err != nil || pulled.User(1).Account != newer {
		t.Fatal("newer full list blocked", err)
	}
	if _, err := c.Delta(remove, &pulled, 10); err == nil {
		t.Fatal("delayed removal revoked newer credentials")
	}
	expired := removed.recent.Edit()
	change := removed.recent.Get(1)
	change.Until = time.Now().Add(-time.Second).UnixNano()
	expired.Set(1, change)
	removed.recent = expired.Finish()
	empty := *removed
	if err := c.reconcile(&empty, removed, nil, 10); err != nil || empty.Pending() {
		t.Fatal("pending after reconciliation", err)
	}
	if err := archive.Save(map[int64]Saved{7: {Snapshot: &empty, Updated: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	saved, err := archive.Load(0)
	if err != nil {
		t.Fatal(err)
	}
	restarted := saved[7].Snapshot
	absent := *base
	if err := c.reconcile(&absent, base, nil, 10); err != nil {
		t.Fatal(err)
	}
	for _, snap := range []*Snapshot{removed, restarted, &absent} {
		for _, revision := range []int64{1, 2, 3} {
			if _, err := add(snap, revision); err == nil {
				t.Fatal("accepted delta after removal", revision)
			}
		}
		old := current
		old.Revision--
		out := *snap
		if err := c.reconcile(&out, snap, []account{old}, 10); err != nil || out.Len() != 0 {
			t.Fatal("stale pull restored user", err)
		}
	}
}

func TestBoundRemovedRevisions(t *testing.T) {
	c, archive := setupArchive(t)
	base := &Snapshot{Member: Member{7, "snell"}, Inbound: option.Inbound{Protocol: "snell"}}
	for id := int64(1); id <= 4; id++ {
		out := *base
		if err := c.reconcile(&out, base, []account{{ID: id, Revision: 2, Credential: credential{PSK: uid}}}, 1); err != nil {
			t.Fatal(err)
		}
		base = &out
	}
	last := *base
	if err := c.reconcile(&last, base, nil, 1); err != nil || last.Pending() || last.recent.Len() > 2 {
		t.Fatal("unexpected removal history", err)
	}
	data := `{"credential_protocol":"snell","action":"add","users":[{"id":1,"revision":1,"credential":{"psk":"old"}}]}`
	if _, err := c.Delta(Event{ID: 7, Data: []byte(data)}, &last, 1); err == nil {
		t.Fatal("accepted stale delta after compaction")
	}
	if err := archive.Save(map[int64]Saved{7: {Snapshot: &last, Updated: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	loaded, err := archive.Load(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, snap := range []*Snapshot{&last, loaded[7].Snapshot} {
		late := []byte(`{"credential_protocol":"snell","action":"add","users":[{"id":1,"revision":3,"credential":{"psk":"rotated"}}]}`)
		if _, err := c.Delta(Event{ID: 7, Data: late}, snap, 1); err == nil {
			t.Fatal("late rotation restored a revoked user after compaction")
		}
		out := *snap
		old := account{ID: 1, Revision: 1, Credential: credential{PSK: "old"}}
		if err := c.reconcile(&out, snap, []account{old}, 1); err != nil || out.Len() != 0 {
			t.Fatal("stale full list after compaction", err)
		}
		valid := account{ID: 1, Revision: 2, Credential: credential{PSK: uid}}
		if err := c.reconcile(&out, snap, []account{valid}, 1); err != nil || out.User(1).Account != valid || out.removed.Get(1) != 0 {
			t.Fatal("authoritative reactivation failed", err)
		}
		switched := *snap
		switched.Inbound.Protocol = "trojan"
		user := account{ID: 1, Revision: 1, Credential: credential{Password: "other"}}
		if err := c.reconcile(&switched, snap, []account{user}, 1); err != nil || switched.User(1).Account != user || switched.removed.Len() != 0 {
			t.Fatal("removal history crossed protocols", err)
		}
	}
}

func TestTidalabRetainsRemovedRevision(t *testing.T) {
	for _, kind := range []string{"trojan", "shadowsocks"} {
		t.Run(kind, func(t *testing.T) {
			replies := make(chan string, 1)
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("node_id") != "7" {
					t.Error("unexpected node")
				}
				if filepath.Base(r.URL.Path) == "config" {
					fmt.Fprint(w, `{"local_addr":"127.0.0.1","local_port":4000}`)
					return
				}
				fmt.Fprintf(w, `{"data":[%s]}`, <-replies)
			})
			p.Version, p.Variant, p.Protocol, p.Protocols = 1, "tidalab", kind, []string{kind}
			p.TLS = &option.TLS{CertFile: "cert", KeyFile: "key"}
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			item := func(id, rev int) string {
				if kind == "trojan" {
					return fmt.Sprintf(`{"id":%d,"revision":%d,"trojan_user":{"password":"test%d"}}`, id, rev, id)
				}
				return fmt.Sprintf(`{"id":%d,"revision":%d,"cipher":"aes-128-gcm","port":4000,"secret":"test%d"}`, id, rev, id)
			}
			var prev *Snapshot
			pull := func(body string, want int) {
				t.Helper()
				replies <- body
				snap, err := c.Fetch(t.Context(), Member{7, kind}, prev, 10)
				if err != nil || snap.Len() != want {
					t.Fatal("unexpected Tidalab user count", want, err)
				}
				prev = snap
			}
			other := item(2, 1)
			pull(item(1, 2)+","+other, 2)
			pull(other, 1)
			pull(item(1, 1)+","+other, 1)
			pull(item(1, 2), 1)
			pull("", 0)
			pull(item(1, 1), 0)
			pull(item(1, 3), 1)
		})
	}
}
