package server

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mio/include"
	logging "mio/log"
	"mio/option"
	"mio/test/client"
)

func leaveUnixSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	check(t, err)
	ln.SetUnlinkOnClose(false)
	check(t, ln.Close())
	info, err := os.Lstat(path)
	check(t, err)
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatal("expected a leftover Unix socket")
	}
}

func TestUnixPanel(t *testing.T) {
	seed, tc := fixture(t, "vless")
	dir := filepath.Dir(seed.Inbounds[0].TLS.CertFile)
	path := filepath.Join(dir, "8.sock")
	target := echo(t)
	spare, err := net.Listen("tcp", loopback)
	check(t, err)
	addr := spare.Addr().String()
	port := spare.Addr().(*net.TCPAddr).Port
	check(t, spare.Close())
	var offline atomic.Bool
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprintf(w, `{"node_config":{"protocol":"trojan","listen_ip":"127.0.0.1","server_port":%d,"tls":1,"network":"ws","networkSettings":{"path":"/stream","host":"example.org"}},"capabilities":{"report_ack":true,"report_parts":true}}`, port)
		case "/api/v2/server/user":
			fmt.Fprintf(w, `{"credential_protocol":"trojan","users":[{"id":7,"revision":1,"credential":{"password":"%s"}}]}`, testUUID)
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	cfg, err := option.Decode([]byte(fmt.Sprintf(`panels:
  - name: demo
    api: {version: 2, token: local-test, url: %s}
    nodes:
      - id: 8
        protocol: trojan
        listen-unix: 8.sock
        use-panel-port: true
        tls: {cert-file: cert, key-file: key}
route:
  rules:
    - {user: ["7"], action: reject}
    - {user: [7], action: direct}
  final: reject
`, panel.URL)), dir)
	check(t, err)
	cfg.Log.Level = "debug"
	var logs bytes.Buffer
	logger, err := logging.Open(cfg.Log, &logs, false)
	check(t, err)
	defer logger.Close()
	old := slog.Default()
	slog.SetDefault(logger.Logger)
	defer slog.SetDefault(old)
	connect := func(network, address, url string) net.Conn {
		t.Helper()
		raw, err := net.DialTimeout(network, address, time.Second)
		check(t, err)
		t.Cleanup(func() { raw.Close() })
		check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
		c, err := testclient.WebSocket(t.Context(), tls.Client(raw, tc), url)
		check(t, err)
		t.Cleanup(func() { c.Close() })
		check(t, testclient.Trojan(c, target, testUUID))
		exchange(t, c, []byte("Trojan over WebSocket"))
		return raw
	}
	for i := range 2 {
		offline.Store(i == 1)
		leaveUnixSocket(t, path)
		s, err := Start(cfg, include.Lookup)
		check(t, err)
		t.Cleanup(func() { s.Close() })
		if i == 0 {
			eventually(t, func() bool { return s.current.Load().nodes[addr] != nil })
		}
		plan := s.current.Load()
		if len(plan.nodes) != 1 || plan.sockets[path] != addr || plan.nodes[addr] == nil {
			t.Fatal("missing shared node", i)
		}
		a := connect("tcp", addr, "ws://first.example.org/stream")
		b := connect("unix", path, "ws://second.example.org:8443/stream?ed=2048")
		checkWebSocketResponse(t, addr, tc, "https://first.example.org/stream/other", true, http.StatusNotFound)
		checkWebSocketResponse(t, addr, tc, "https://first.example.org/stream", false, http.StatusNotFound)
		n := plan.nodes[addr]
		if n.accepted.Load() != 2 || n.users.Get(7).count.Load() != 2 {
			t.Fatal("connections not counted together")
		}
		a.Close()
		b.Close()
		check(t, s.Close())
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("socket not removed on close", err)
		}
	}
	check(t, logger.Close())
	data := logs.String()
	for _, field := range []string{"[XBoard] demo-8 trojan loaded 1 user", "[XBoard] demo-8 trojan restored 1 user", "[TCP] demo-8 user=7", "transport=unix"} {
		if !strings.Contains(data, field) {
			t.Fatal(field, data)
		}
	}
	for _, field := range []string{"local-test", testUUID, "xboard:", "from 127.0.0.1 transport=unix", "from 127.0.0.1:0 "} {
		if strings.Contains(data, field) {
			t.Fatal("sensitive or synthetic data logged")
		}
	}
}

func TestUnixLocal(t *testing.T) {
	seed, _ := fixture(t, "vless")
	dir := filepath.Dir(seed.Inbounds[0].TLS.CertFile)
	dst := echo(t)
	load := func(listen, socket string) option.Options {
		t.Helper()
		if listen != "" {
			host, port, err := net.SplitHostPort(listen)
			check(t, err)
			listen = fmt.Sprintf("listen: %q\n    port: %s", host, port)
		}
		c, err := option.Decode([]byte(fmt.Sprintf(`inbounds:
  - name: local
    type: vmess
    %s
    listen-unix: %q
    users: [{name: alice, uuid-file: user}]
`, listen, socket)), dir)
		check(t, err)
		return c
	}
	connect := func(network, addr string) {
		t.Helper()
		raw, err := net.DialTimeout(network, addr, time.Second)
		check(t, err)
		defer raw.Close()
		check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
		c, err := testclient.VMess(raw, dst, testUUID)
		check(t, err)
		exchange(t, c, []byte("VMess"))
	}
	path := filepath.Join(dir, "a.sock")
	leaveUnixSocket(t, path)
	s, err := Start(load("", "a.sock"), include.Lookup)
	check(t, err)
	defer s.Close()
	if len(s.listeners) != 1 || s.listeners[path] == nil {
		t.Fatal("unexpected port listener")
	}
	duplicate := load("", "a.sock")
	duplicate.State.Path = filepath.Join(dir, "other.db")
	if other, err := Start(duplicate, include.Lookup); err == nil {
		other.Close()
		t.Fatal("replaced active Unix listener")
	} else if logging.Reason(err) != "address_in_use" {
		t.Fatal("unexpected listener conflict", err)
	}
	connect("unix", path)
	held, err := net.Listen("tcp", loopback)
	check(t, err)
	defer held.Close()
	check(t, s.Close())
	if other, err := Start(load(held.Addr().String(), "b.sock"), include.Lookup); err == nil {
		other.Close()
		t.Fatal("accepted occupied port")
	}
	if _, err := os.Lstat(filepath.Join(dir, "b.sock")); !os.IsNotExist(err) {
		t.Fatal("socket leaked on rollback", err)
	}
	s = restartServer(t, s, load(loopback, "a.sock"))
	addr := s.listeners[loopback].Addr().String()
	connect("tcp", addr)
	connect("unix", path)
	s = restartServer(t, s, load(loopback, ""))
	if len(s.listeners) != 1 || s.listeners[path] != nil {
		t.Fatal("stale socket after restart")
	}
	check(t, os.WriteFile(path, []byte("occupied"), 0600))
	check(t, s.Close())
	if other, err := Start(load(loopback, "a.sock"), include.Lookup); err == nil {
		other.Close()
		t.Fatal("accepted occupied socket path")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "occupied" {
		t.Fatal("existing file changed", err)
	}
	s = restartServer(t, s, load(loopback, ""))
	connect("tcp", s.listeners[loopback].Addr().String())
}
