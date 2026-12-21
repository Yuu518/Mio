package server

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

	"mio/include"
	"mio/option"
	"mio/test/client"
	"mio/test/testutil"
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
		if r.URL.Path == "/api/v2/server/handshake" {
			fmt.Fprint(w, `{"websocket":{"enabled":false,"reason":"disabled"}}`)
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
	c, err := option.Decode([]byte(fmt.Sprintf(`panels:
  - name: main
    api: {version: 2, url: %s, token-file: token}
    machine-id: 7
    permissions: {protocols: [snell], ports: [%d]}
`, panel.URL, port)), dir)
	check(t, err)
	c.Panels[0].Push = 100 * time.Millisecond
	c.Panels[0].Pull = 60 * time.Millisecond
	s, err := Start(c, include.Lookup)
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

func TestPanelSyncNegotiation(t *testing.T) {
	spare, err := net.Listen("tcp", loopback)
	check(t, err)
	addr := spare.Addr().String()
	port := spare.Addr().(*net.TCPAddr).Port
	check(t, spare.Close())
	var handshakes, pulls, attempts atomic.Int32
	done := make(chan struct{})
	defer close(done)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprintf(w, `{"node_config":{"protocol":"vmess","listen_ip":"127.0.0.1","server_port":%d},"capabilities":{"report_ack":true,"report_parts":true}}`, port)
		case "/api/v2/server/user":
			pulls.Add(1)
			fmt.Fprintf(w, `{"credential_protocol":"vmess","users":[{"id":7,"revision":1,"credential":{"uuid":"%s"}}]}`, testUUID)
		case "/api/v2/server/handshake":
			if handshakes.Add(1) == 1 {
				fmt.Fprint(w, `{"websocket":{"enabled":false,"reason":"unavailable"}}`)
				return
			}
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws","sync_modes":["notify","delta"]}}`, r.Host)
		case "/ws":
			n := attempts.Add(1)
			mode := r.URL.Query().Get("sync_mode")
			if n == 2 && mode != "notify" || n != 2 && mode != "delta" {
				t.Errorf("unexpected mode %s on attempt %d", mode, n)
			}
			if n == 1 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				fmt.Fprint(w, `{"errors":{"sync_mode":["unsupported"]}}`)
				return
			}
			const auth = `{"event":"auth.success","data":{"node_id":42}}`
			const remove = `{"event":"sync.user.delta","data":{"node_id":42,"credential_protocol":"vmess","action":"remove","users":[{"id":7,"revision":1}]}}`
			if n == 2 {
				if err := testclient.WebSocketEvents(t.Context(), w, r, nil, auth); err != nil {
					t.Error(err)
				}
				return
			}
			if err := testclient.WebSocketEvents(t.Context(), w, r, done, auth, remove); err != nil {
				t.Error(err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	cfg, err := option.Decode([]byte(fmt.Sprintf(`panels:
  - name: test
    api: {url: %s, token: test}
    nodes: [{id: 42, protocol: vmess}]
`, panel.URL)), testutil.Dir(t))
	check(t, err)
	cfg.Panels[0].Pull = 80 * time.Millisecond
	cfg.Panels[0].Retry = option.PanelRetry{Initial: 500 * time.Millisecond, Max: time.Second}
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	eventually(t, func() bool {
		n := s.current.Load().nodes[addr]
		return n != nil && n.users.Get(7) != nil && pulls.Load() > 1
	})
	eventually(t, func() bool {
		return attempts.Load() == 3 && s.current.Load().nodes[addr] == nil
	})
}
