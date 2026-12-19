package app

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"mio/config"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/testutil"
)

func eventually(t *testing.T, f func() bool) {
	t.Helper()
	stop := time.Now().Add(4 * time.Second)
	for !f() {
		if time.Now().After(stop) {
			t.Fatal("timeout waiting for state change")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestXBoardMachine(t *testing.T) {
	target := echo(t)
	spare, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	addr := spare.Addr().String()
	port := spare.Addr().(*net.TCPAddr).Port
	spare.Close()
	var state, events atomic.Int32
	type report struct {
		Stream  string               `json:"report_stream"`
		Seq     int                  `json:"report_seq"`
		Parts   bool                 `json:"report_parts"`
		Traffic map[string][2]uint64 `json:"traffic"`
	}
	receipts := make(chan report, 10)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-test" || r.URL.Query().Get("machine_id") != "7" {
			t.Error("missing machine identity")
			w.WriteHeader(400)
			return
		}
		if r.URL.Path != "/api/v2/server/machine/nodes" && r.URL.Query().Get("node_id") != "42" {
			t.Error("missing node identity")
		}
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			if r.Method != "POST" {
				t.Error("expected POST")
			}
			switch state.Load() {
			case 1:
				w.WriteHeader(403)
				events.Add(1)
			case 2:
				w.Header().Set("X-Xboard-Machine-State", "unavailable")
				w.WriteHeader(403)
			default:
				fmt.Fprint(w, `{"nodes":[{"id":42,"type":"snell"}]}`)
			}
		case "/api/v2/server/config":
			if r.Header.Get("If-None-Match") == `"config"` {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", `"config"`)
			fmt.Fprintf(w, `{"node_config":{"protocol":"snell","version":6,"listen_ip":"127.0.0.1","server_port":%d,"multi_user_authentication":"psk","mode":"default"},"capabilities":{"report_ack":true,"report_parts":true}}`, port)
		case "/api/v2/server/user":
			if r.Header.Get("If-None-Match") == `"users"` {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", `"users"`)
			fmt.Fprintf(w, `{"credential_protocol":"snell","users":[{"id":77,"revision":1,"credential":{"psk":"%s"},"device_limit":2,"speed_limit":50}]}`, testUUID)
		case "/api/v2/server/alivelist":
			fmt.Fprint(w, `{"alive":{}}`)
		case "/api/v2/server/report":
			var payload report
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&payload) != nil {
				t.Error("invalid report")
			}
			if len(payload.Traffic) == 0 {
				fmt.Fprint(w, `{"results":{"status":{"ok":true}}}`)
				return
			}
			if events.Add(1) == 1 {
				fmt.Fprint(w, `{"results":{"traffic":{"ok":false,"code":500},"status":{"ok":true}}}`)
			} else {
				fmt.Fprintf(w, `{"results":{"traffic":{"ok":true,"report_stream":"%s","report_seq":%d},"status":{"ok":false,"code":500}}}`, payload.Stream, payload.Seq)
			}
			select {
			case receipts <- payload:
			default:
				t.Error("unexpected retry loop")
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer panel.Close()
	dir := testutil.Dir(t)
	check(t, os.WriteFile(filepath.Join(dir, "token"), []byte("local-test"), 0600))
	c, err := config.Decode([]byte(fmt.Sprintf(`panels:
  - name: main
    type: xboard
    api: {version: 2, url: %s, token-file: token}
    machine-id: 7
    permissions: {protocols: [snell], ports: [%d]}
    sync: {mode: poll}
`, panel.URL, port)), dir)
	check(t, err)
	c.Panels[0].Push = 100 * time.Millisecond
	c.Panels[0].Pull = 60 * time.Millisecond
	s, err := Start(c, builtin.Lookup)
	check(t, err)
	defer s.Close()
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	raw, err := net.DialTimeout("tcp", addr, time.Second)
	check(t, err)
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	conn, err := testclient.Dial(raw, target, "snell6", testUUID, "")
	check(t, err)
	exchange(t, conn, []byte("metered"))
	check(t, s.store.Checkpoint())
	next := func() report {
		select {
		case p := <-receipts:
			return p
		case <-time.After(3 * time.Second):
			t.Fatal("missing report")
			return report{}
		}
	}
	first := next()
	if first.Traffic["77"] != [2]uint64{7, 7} || first.Seq != 1 || first.Stream == "" || !first.Parts {
		t.Fatalf("%+v", first)
	}
	if retry := next(); !reflect.DeepEqual(first, retry) {
		t.Fatal("retry changed batch")
	}
	state.Store(1)
	eventually(t, func() bool { return events.Load() >= 4 })
	exchange(t, conn, []byte("retained"))
	select {
	case <-receipts:
		t.Fatal("acknowledged traffic sent again")
	default:
	}
	state.Store(2)
	eventually(t, func() bool { return s.current.Load().nodes[addr] == nil })
	if _, err = conn.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("revoked connection remained open")
	}
}
