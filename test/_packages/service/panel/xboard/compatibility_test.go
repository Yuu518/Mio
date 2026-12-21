package xboard

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mio/common/kv"
	"mio/option"
	"mio/test/testutil"
)

const oldUUID = "2527b4db-aebb-40fc-979d-6fbc482566e9"

func compatibilityPanel(t *testing.T) (option.Panel, chan string) {
	t.Helper()
	replies := make(chan string, 1)
	p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "config":
			fmt.Fprint(w, `{"node_config":{"listen_ip":"127.0.0.1","server_port":4000,"protocol":"snell","version":6,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`)
		case "user":
			select {
			case reply := <-replies:
				fmt.Fprint(w, reply)
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(404)
		}
	})
	return p, replies
}

func TestLegacyProtocolValues(t *testing.T) {
	for _, tc := range []struct{ protocol, method, key, secret string }{
		{"vmess", "", uid, ""},
		{"vless", "", uid, ""},
		{"tuic", "", uid, uid},
		{"socks", "", uid, uid},
		{"http", "", uid, uid},
		{"naive", "", uid, uid},
		{"mieru", "", uid, uid},
		{"snell", "", uid, ""},
		{"trojan", "", uid, ""},
		{"hysteria2", "", uid, ""},
		{"anytls", "", uid, ""},
		{"shadowsocks", "aes-128-gcm", uid, ""},
		{"shadowsocks", "2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString([]byte(uid[:16])), ""},
		{"shadowsocks", "2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString([]byte(uid[:32])), ""},
	} {
		in := option.Inbound{Protocol: tc.protocol, Method: tc.method}
		var batch userBatch
		if err := json.Unmarshal([]byte(`{"users":[{"id":1,"uuid":"`+uid+`","speed_limit":5,"device_limit":3}]}`), &batch); err != nil {
			t.Fatal(err)
		}
		if err := batch.prepare(&in, false); err != nil {
			t.Fatal(err)
		}
		user, err := new(Client).convert(&in, batch.Users[0].account())
		if err != nil || user.Auth.Key != tc.key || user.Auth.Secret != tc.secret || user.Limit != 3 || user.Account.Speed != 5 {
			t.Error(tc.protocol, tc.method, err)
		}
	}
}

func TestCredentialModesAreIndependent(t *testing.T) {
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "mixed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, replies := compatibilityPanel(t)
	p.Snapshot.Enabled = new(false)
	p.Mode, p.NodeID, p.MachineID = "machine", 0, 42
	const old = `{"users":[{"id":1,"uuid":"` + uid + `"}]}`
	const modern = `{"credential_protocol":"snell","users":[{"id":1,"revision":1,"credential":{"psk":"versioned"}}]}`
	for _, step := range []struct {
		name string
		id   int64
		body string
		ok   bool
	}{
		{"first", 7, modern, true},
		{"first", 8, old, true},
		{"second", 7, old, true},
		{"first", 7, old, false},
		{"first", 8, modern, true},
		{"second", 7, old, true},
		{"first", 8, old, false},
	} {
		p.Name = step.name
		c, e := New(p)
		if e != nil {
			t.Fatal(e)
		}
		archive, e := c.Archive(db)
		if e != nil || archive != nil {
			t.Fatal("unexpected archive", e)
		}
		replies <- step.body
		_, e = c.Fetch(t.Context(), Member{step.id, "snell"}, nil, 10)
		c.Close()
		if (e == nil) != step.ok {
			t.Fatalf("panel %s node %d: %v", step.name, step.id, e)
		}
	}
}

func TestLegacyTidalab(t *testing.T) {
	for _, kind := range []string{"trojan", "shadowsocks"} {
		t.Run(kind, func(t *testing.T) {
			replies := make(chan string, 1)
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				if filepath.Base(r.URL.Path) == "config" {
					fmt.Fprint(w, `{"local_addr":"127.0.0.1","local_port":4000}`)
					return
				}
				fmt.Fprint(w, <-replies)
			})
			p.Version, p.Variant, p.Protocol, p.Protocols = 1, "tidalab", kind, []string{kind}
			p.TLS = &option.TLS{CertFile: "cert", KeyFile: "key"}
			c, e := New(p)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			fields := `"trojan_user":{"password":"` + uid + `"}`
			if kind == "shadowsocks" {
				fields = `"port":4000,"cipher":"aes-128-gcm","secret":"` + uid + `"`
			}
			old := `{"data":[{"id":1,` + fields + `}]}`
			var prev *Snapshot
			for i, body := range []string{old, strings.Replace(old, uid, oldUUID, 1), strings.Replace(old, `"id":`, `"revision":1,"id":`, 1), old} {
				replies <- body
				snap, e := c.Fetch(t.Context(), Member{7, kind}, prev, 12)
				if i == 3 {
					if e == nil {
						t.Fatal("Tidalab downgrade accepted")
					}
					break
				}
				if e != nil || snap.Legacy != (i < 2) || snap.User(1).Auth.Key != []string{uid, oldUUID, uid}[i] {
					t.Fatal("Tidalab credentials", i, e)
				}
				prev = snap
			}
		})
	}
}

func TestLegacyUpgrade(t *testing.T) {
	for _, v := range []int{1, 2} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			p, replies := compatibilityPanel(t)
			p.Version = v
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			m := Member{7, "snell"}
			var snap *Snapshot
			fetch := func(body string, ok bool) {
				t.Helper()
				replies <- body
				next, e := c.Fetch(t.Context(), m, snap, 20)
				if (e == nil) != ok {
					t.Fatal("full list", body, e)
				}
				if ok {
					snap = next
				}
			}
			delta := func(body string, ok bool) {
				t.Helper()
				next, e := c.Delta(Event{ID: 7, Data: []byte(body)}, snap, 20)
				if (e == nil) != ok {
					t.Fatal("delta", body, e)
				}
				if ok {
					snap = next
				}
			}
			old := `{"users":[{"id":1,"uuid":"` + oldUUID + `","speed_limit":12}]}`
			add := `{"action":"add","users":[{"id":2,"uuid":"` + uid + `"}]}`
			remove := `{"action":"remove","users":[{"id":1}]}`
			modern := `{"credential_protocol":"snell","users":[{"id":1,"revision":1,"credential":{"psk":"rotated"}}]}`
			fetch(`{"users":[]}`, true)
			fetch(old, true)
			if snap.User(1).Auth.Key != oldUUID || snap.Limited() != 1 {
				t.Fatal("old user missing")
			}
			fetch(strings.Replace(old, oldUUID, uid, 1), true)
			if snap.User(1).Auth.Key != uid {
				t.Fatal("old UUID did not rotate")
			}
			delta(add, true)
			delta(remove, true)
			fetch(old, true)
			if snap.User(1).Account.ID != 0 || snap.User(2).Auth.Key != uid {
				t.Fatal("cached list reverted a delta")
			}
			delta(`{"action":"add","credential_protocol":"snell","users":[{"id":3,"revision":1,"credential":{"psk":"new"}}]}`, false)
			fetch(modern, true)
			if snap.User(1).Auth.Key != "rotated" || snap.Len() != 1 || snap.Pending() {
				t.Fatal("transition retained legacy state")
			}
			delta(add, false)
			delta(remove, false)
			fetch(old, false)
			fetch(`{"users":[]}`, false)
			fetch(`{"credential_protocol":"snell","users":[]}`, true)
			snap = nil
			fetch(old, false)
		})
	}
}

func TestRejectMixedAuthentication(t *testing.T) {
	p, replies := compatibilityPanel(t)
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m := Member{7, "snell"}
	for _, body := range []string{
		`{"users":[{"id":1,"uuid":"bad"}]}`,
		`{"users":[{"id":1,"uuid":"` + uid + `","credential":null}]}`,
		`{"users":[{"id":1,"uuid":"` + uid + `","revision":null}]}`,
		`{"users":[{"id":1,"uuid":"` + uid + `","credential":{}}]}`,
		`{"users":[{"id":1,"uuid":"` + uid + `","revision":0}]}`,
		`{"users":[{"id":1,"uuid":"` + uid + `"},{"id":2,"revision":1,"credential":{"psk":"test"}}]}`,
		`{"credential_protocol":null,"users":[]}`,
		`{"credential_protocol":"snell","users":[{"id":1,"uuid":"` + uid + `","revision":1,"credential":{"psk":"test"}}]}`,
	} {
		replies <- body
		if _, err = c.Fetch(t.Context(), m, nil, 20); err == nil {
			t.Error("accepted mixed or malformed credentials", body)
		}
	}
}

func TestLegacySnapshotAndPersistentUpgrade(t *testing.T) {
	p, replies := compatibilityPanel(t)
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := `{"users":[{"id":1,"uuid":"` + uid + `"}]}`
	m := Member{7, "snell"}
	for step := 0; step < 4; step++ {
		c, e := New(p)
		if e != nil {
			t.Fatal(e)
		}
		a, e := c.Archive(db)
		if e != nil {
			t.Fatal(e)
		}
		items, e := a.Load(time.Hour)
		if e != nil {
			t.Fatal(e)
		}
		prev := items[7].Snapshot
		body := old
		if step == 1 {
			if prev == nil || prev.User(1).Auth.Key != uid {
				t.Fatal("legacy snapshot lost")
			}
			body = `{"credential_protocol":"snell","users":[]}`
		}
		replies <- body
		snap, e := c.Fetch(t.Context(), m, prev, 20)
		if step < 2 {
			if e != nil {
				t.Fatal(e)
			}
			if e = a.Save(map[int64]Saved{7: {Snapshot: snap, Updated: time.Now()}}); e != nil {
				t.Fatal(e)
			}
		} else {
			if e == nil {
				t.Fatal("silently downgraded after restart")
			}
			if e = a.Save(nil); e != nil {
				t.Fatal(e)
			}
		}
		c.Close()
	}
}
