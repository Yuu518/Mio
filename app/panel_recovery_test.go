package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mio/config"
	"mio/panel/xboard"
	"mio/protocol"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/testutil"
)

func recoveryPanel(t *testing.T, handle func(http.ResponseWriter, *http.Request) bool) (config.Config, string) {
	t.Helper()
	l, err := net.Listen("tcp", loopback)
	check(t, err)
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	check(t, l.Close())
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handle(w, r) {
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			fmt.Fprint(w, `{"nodes":[{"id":42,"type":"snell"}],"sync":{}}`)
		case "/api/v2/server/config":
			fmt.Fprintf(w, `{"node_config":{"protocol":"snell","version":6,"listen_ip":"127.0.0.1","server_port":%d,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`, port)
		case "/api/v2/server/user":
			fmt.Fprintf(w, `{"credential_protocol":"snell","users":[{"id":77,"revision":1,"credential":{"psk":"%s"}}]}`, testUUID)
		default:
			w.WriteHeader(503)
		}
	}))
	t.Cleanup(panel.Close)
	dir := testutil.Dir(t)
	check(t, os.WriteFile(filepath.Join(dir, "token"), []byte("test"), 0600))
	c, err := config.Decode([]byte(fmt.Sprintf(`panels:
  - name: main
    type: xboard
    api: {version: 2, url: %s, token-file: token}
    machine-id: 7
    permissions: {ports: [%d]}
    sync: {mode: poll}
    report: {machine-status: false, node-metrics: false, node-status: false}
`, panel.URL, port)), dir)
	check(t, err)
	c.Panels[0].Pull = 80 * time.Millisecond
	return c, addr
}

func recoveryServer(t *testing.T, cfg config.Config) *Server {
	t.Helper()
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func recoveryConn(t *testing.T, addr string, data string) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, time.Second)
	check(t, err)
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	client, err := testclient.Dial(raw, echo(t), "snell6", testUUID, "")
	check(t, err)
	exchange(t, client, []byte(data))
	return client
}

func TestGroupedPanelOfflineUpgrade(t *testing.T) {
	dir := testutil.Dir(t)
	ss, err := net.Listen("tcp", loopback)
	check(t, err)
	defer ss.Close()
	snell, err := net.Listen("tcp", loopback)
	check(t, err)
	defer snell.Close()
	ssAddr, snellAddr := ss.Addr().String(), snell.Addr().String()
	var offline atomic.Bool
	var synced atomic.Uint32
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			w.WriteHeader(503)
			return
		}
		id := r.URL.Query().Get("node_id")
		if r.Header.Get("Authorization") != "Bearer local-test" || id != "1" && id != "2" {
			t.Error("incorrect grouped panel identity")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/config":
			port := snell.Addr().(*net.TCPAddr).Port
			fields := `"protocol":"snell","version":6,"multi_user_authentication":"psk"`
			if id == "1" {
				port = ss.Addr().(*net.TCPAddr).Port
				fields = `"protocol":"shadowsocks","cipher":"2022-blake3-aes-128-gcm","server_key":"MDEyMzQ1Njc4OWFiY2RlZg=="`
			}
			fmt.Fprintf(w, `{"node_config":{%s,"listen_ip":"127.0.0.1","server_port":%d},"capabilities":{"report_ack":true,"report_parts":true}}`, fields, port)
		case "/api/v2/server/user":
			if id == "1" {
				synced.Or(1)
			} else {
				synced.Or(2)
			}
			kind := "snell"
			if id == "1" {
				kind = "shadowsocks"
			}
			fmt.Fprintf(w, `{"credential_protocol":"%s","users":[{"id":77,"revision":1,"credential":%s,"speed_limit":100}]}`, panelCredentialProtocol(kind), panelCredential(kind, testUUID))
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	check(t, ss.Close())
	check(t, snell.Close())
	const header = "state: {path: data/state.db}\npanels:\n"
	shared := fmt.Sprintf("    type: xboard\n    api: {version: 2, url: %s, token: local-test}\n    sync: {mode: poll}\n    user-policy: {rate-limit-scope: panel-user}\n", panel.URL)
	separate := header + "  - name: ss2022\n" + shared + "    nodes: [{id: 1, protocol: shadowsocks}]\n  - name: snell\n" + shared + "    nodes: [{id: 2, protocol: snell}]\n"
	grouped := header + "  - name: main\n" + shared + `    nodes:
      - {id: 2, name: snell-2, protocol: snell}
      - {id: 1, name: ss2022-1, protocol: shadowsocks}
`
	cfg, err := config.Decode([]byte(separate), dir)
	check(t, err)
	s := recoveryServer(t, cfg)
	eventually(t, func() bool { return len(s.current.Load().nodes) == 2 })
	name := s.current.Load().nodes[snellAddr].name
	recoveryConn(t, snellAddr, "before").Close()
	check(t, s.Close())
	offline.Store(true)
	cfg, err = config.Decode([]byte(grouped), dir)
	check(t, err)
	s = recoveryServer(t, cfg)
	nodes := s.current.Load().nodes
	a, b := nodes[ssAddr], nodes[snellAddr]
	if a == nil || b == nil || a.name == b.name || b.name != name || a.panelName != "main" || b.panelName != "main" || a.scope == "" || a.scope != b.scope {
		t.Fatal("grouped nodes did not restore separate identities and shared limits")
	}
	up, down, err := s.store.Usage(name, 77)
	check(t, err)
	if up == 0 || down == 0 {
		t.Fatal("pending traffic missing after regrouping")
	}
	recoveryConn(t, snellAddr, "after").Close()
	check(t, s.Close())
	synced.Store(0)
	offline.Store(false)
	s = recoveryServer(t, cfg)
	eventually(t, func() bool { return synced.Load() == 3 && len(s.current.Load().nodes) == 2 })
}

func TestOfflineBillingRecovery(t *testing.T) {
	var offline, disabled atomic.Bool
	batches := make(chan xboard.Payload, 16)
	cfg, addr := recoveryPanel(t, func(w http.ResponseWriter, r *http.Request) bool {
		if offline.Load() {
			w.WriteHeader(503)
			return true
		}
		if r.URL.Path != "/api/v2/server/machine/report" {
			return false
		}
		if disabled.Load() {
			offline.Store(true)
			w.Header().Set("X-Xboard-Machine-State", "unavailable")
			w.WriteHeader(403)
			return true
		}
		var req struct{ Nodes map[int64]xboard.Payload }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return true
		}
		p := req.Nodes[42]
		if len(p.Traffic) == 0 {
			fmt.Fprint(w, `{"results":{"nodes":{"42":{"status":{"ok":true}}}}}`)
			return true
		}
		select {
		case batches <- p:
		default:
			t.Error("unexpected repeated billing")
		}
		fmt.Fprintf(w, `{"results":{"nodes":{"42":{"traffic":{"ok":true,"report_stream":"%s","report_seq":%d},"status":{"code":404}}}}}`, p.Stream, p.Seq)
		return true
	})
	cfg.Panels[0].Push = 80 * time.Millisecond
	s := recoveryServer(t, cfg)
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	name := s.current.Load().nodes[addr].name
	offline.Store(true)
	recoveryConn(t, addr, "first").Close()
	eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.streams == 0
	})
	check(t, s.store.Checkpoint())
	eventually(t, func() bool {
		up, down, err := s.store.Usage(name, 77)
		return err == nil && up == 0 && down == 0
	})
	check(t, s.Close())
	s = recoveryServer(t, cfg)
	recoveryConn(t, addr, "second").Close()
	check(t, s.Close())
	s = recoveryServer(t, cfg)
	offline.Store(false)
	var stream string
	for i, amount := range []uint64{5, 6} {
		select {
		case p := <-batches:
			if i == 0 {
				stream = p.Stream
			}
			if stream == "" || p.Stream != stream || p.Seq != uint64(i+1) || p.Traffic[77] != [2]uint64{amount, amount} {
				t.Fatalf("unexpected batch %+v", p)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing recovered traffic")
		}
	}
	eventually(t, func() bool {
		b, err := s.store.Next(name)
		return err == nil && len(b.Traffic) == 0
	})
	disabled.Store(true)
	eventually(t, func() bool { return s.current.Load().nodes[addr] == nil })
	offline.Store(true)
	check(t, s.Close())
	s = recoveryServer(t, cfg)
	if s.current.Load().nodes[addr] != nil {
		t.Fatal("disabled machine restored")
	}
}

func TestExpiryWhilePanelBlocked(t *testing.T) {
	var block atomic.Bool
	cfg, addr := recoveryPanel(t, func(w http.ResponseWriter, r *http.Request) bool {
		if !block.Load() {
			return false
		}
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		return true
	})
	cfg.Panels[0].MaxStale = time.Second
	s := recoveryServer(t, cfg)
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	conn := recoveryConn(t, addr, "active")
	block.Store(true)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("expired session survived blocked panel request")
	}
}

func TestSnapshotRetryWhenPanelOffline(t *testing.T) {
	var offline atomic.Bool
	cfg, addr := recoveryPanel(t, func(w http.ResponseWriter, r *http.Request) bool {
		if offline.Load() {
			w.WriteHeader(503)
			return true
		}
		return false
	})
	path := cfg.Panels[0].TokenFile
	s, err := Start(cfg, func(kind string) (protocol.Adapter, error) {
		if !offline.Swap(true) {
			if err := os.WriteFile(path, nil, 0600); err != nil {
				return nil, err
			}
		}
		return builtin.Lookup(kind)
	})
	check(t, err)
	defer s.Close()
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	check(t, os.WriteFile(path, []byte("test"), 0600))
	c, err := xboard.New(cfg.Panels[0])
	check(t, err)
	defer c.Close()
	a, err := c.Archive(s.db)
	check(t, err)
	eventually(t, func() bool {
		items, err := a.Load(0)
		return err == nil && items[42].Snapshot != nil
	})
	check(t, s.Close())
	s = recoveryServer(t, cfg)
	if s.current.Load().nodes[addr] == nil {
		t.Fatal("pending snapshot was not saved")
	}
}

func TestUnsavedSnapshotReportedAtShutdown(t *testing.T) {
	cfg, addr := recoveryPanel(t, func(http.ResponseWriter, *http.Request) bool { return false })
	s, err := Start(cfg, func(kind string) (protocol.Adapter, error) {
		if err := os.WriteFile(cfg.Panels[0].TokenFile, nil, 0600); err != nil {
			return nil, err
		}
		return builtin.Lookup(kind)
	})
	check(t, err)
	defer s.Close()
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	if err = s.Close(); err == nil {
		t.Fatal("unsaved snapshot was silently discarded")
	}
}
