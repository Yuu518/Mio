package app

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mio/config"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/testutil"
)

func TestOfflineRestartAndReconciliation(t *testing.T) {
	t.Run("file", func(t *testing.T) { testOfflineRestart(t, "token-file: token") })
	t.Run("inline", func(t *testing.T) { testOfflineRestart(t, "token: local-test") })
}

func testOfflineRestart(t *testing.T, credentials string) {
	dst := echo(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	var phase, failed atomic.Int32
	blocked, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-test" || r.URL.Query().Has("token") {
			t.Error("invalid V2 authorization")
			w.WriteHeader(401)
			return
		}
		switch phase.Load() {
		case 1:
			once.Do(func() { close(blocked) })
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			fallthrough
		case 3:
			failed.Add(1)
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprintf(w, `{"node_config":{"protocol":"snell","version":6,"listen_ip":"127.0.0.1","server_port":%d,"multi_user_authentication":"psk"},"capabilities":{"report_ack":true,"report_parts":true}}`, port)
		case "/api/v2/server/user":
			if phase.Load() == 2 {
				fmt.Fprint(w, `{"credential_protocol":"snell","users":[]}`)
				return
			}
			fmt.Fprintf(w, `{"credential_protocol":"snell","users":[{"id":77,"revision":1,"credential":{"psk":"%s"}}]}`, testUUID)
		default:
			w.WriteHeader(404)
		}
	}))
	defer panel.Close()
	dir := testutil.Dir(t)
	if strings.HasPrefix(credentials, "token-file:") {
		check(t, os.WriteFile(filepath.Join(dir, "token"), []byte("local-test"), 0600))
	}
	c, err := config.Decode([]byte(fmt.Sprintf(`panels:
  - name: panel
    type: xboard
    api:
      version: 2
      url: %s
      %s
    nodes: [{id: 42, protocol: snell, name: main}]
    sync: {mode: poll}
`, panel.URL, credentials)), dir)
	check(t, err)
	c.Panels[0].Pull = 70 * time.Millisecond
	start := func() *Server {
		s, err := Start(c, builtin.Lookup)
		check(t, err)
		t.Cleanup(func() { s.Close() })
		return s
	}
	connect := func() net.Conn {
		raw, err := net.DialTimeout("tcp", addr, time.Second)
		check(t, err)
		t.Cleanup(func() { raw.Close() })
		raw.SetDeadline(time.Now().Add(3 * time.Second))
		client, err := testclient.Dial(raw, dst, "snell6", testUUID, "")
		check(t, err)
		exchange(t, client, []byte("cached user"))
		return client
	}
	s := start()
	eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
	connect().Close()
	check(t, s.Close())
	phase.Store(1)
	s = start()
	if s.current.Load().nodes[addr] == nil {
		t.Fatal("cached node missing at startup")
	}
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("no background refresh")
	}
	connect().Close()
	close(release)
	eventually(t, func() bool { return failed.Load() >= 2 })
	live := connect()
	phase.Store(2)
	eventually(t, func() bool { return s.current.Load().nodes[addr] == nil })
	live.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = live.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("existing session not revoked")
	}
	check(t, s.Close())
	phase.Store(3)
	s = start()
	if s.current.Load().nodes[addr] != nil {
		t.Fatal("revoked user restored")
	}
	check(t, s.Close())
}
