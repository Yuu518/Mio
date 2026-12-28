package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"mio/include"
	"mio/option"
	"mio/service/accounting"
	"mio/test/client"
	"mio/test/testutil"
)

const testUUID = "b287d55e-43d7-4017-9a63-8c9a919089c0"
const testPSK = "example-local-key-5272"

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func echo(t testing.TB) netip.AddrPort {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer c.Close(); c.SetDeadline(time.Now().Add(5 * time.Second)); io.Copy(c, c) })
		}
	})
	t.Cleanup(func() { l.Close(); wg.Wait() })
	return l.Addr().(*net.TCPAddr).AddrPort()
}

func fixture(t testing.TB, kind string) (option.Options, *tls.Config) {
	dir := testutil.Dir(t)
	save := func(path string, data []byte) { check(t, os.WriteFile(filepath.Join(dir, path), data, 0600)) }
	var tc *tls.Config
	var extra string
	var key string
	switch kind {
	case "vless", "vmess", "trojan":
		ts := httptest.NewTLSServer(nil)
		pair := ts.TLS.Certificates[0]
		ts.Close()
		save("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
		pk, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		check(t, err)
		save("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
		roots := x509.NewCertPool()
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		check(t, err)
		roots.AddCert(cert)
		tc = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
		save("user", []byte(testUUID))
		extra = "type: " + kind + "\n    certificate: cert\n    private-key: key"
		key = "uuid-file"
		if kind == "trojan" {
			key = "password-file"
		}
	case "shadowsocks":
		save("user", []byte(testUUID))
		extra = "type: shadowsocks\n    cipher: aes-128-gcm"
		key = "password-file"
	case "snell5", "snell6":
		save("user", []byte(testPSK))
		extra = "type: snell\n    version: " + kind[5:] + "\n    auth: per-user-psk"
		key = "psk-file"
	case "ss128", "ss256":
		width := 16
		if kind == "ss256" {
			width = 32
		}
		save("user", []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, width))))
		save("server", []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, width))))
		extra = "type: shadowsocks\n    cipher: 2022-blake3-aes-" + kind[2:] + "-gcm\n    server-key-file: server"
		key = "password-file"
	}
	cfg, err := option.Decode([]byte(fmt.Sprintf(`timeouts:
  handshake: 1s
inbounds:
  - name: test
    listen: "127.0.0.1"
    port: 0
    %s
    users:
      - name: alice
        %s: user
`, extra, key)), dir)
	check(t, err)
	cfg.Timeouts.HalfClose = 100 * time.Millisecond
	return cfg, tc
}

func connectTest(t testing.TB, s *Server, kind string, tc *tls.Config, dst netip.AddrPort) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", s.listeners["127.0.0.1:0"].Addr().String(), time.Second)
	check(t, err)
	t.Cleanup(func() { raw.Close() })
	check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
	if tc != nil {
		raw = tls.Client(raw, tc)
	}
	return dialProtocol(t, s, kind, raw, dst)
}

func dialProtocol(t testing.TB, s *Server, kind string, raw net.Conn, dst netip.AddrPort) net.Conn {
	t.Helper()
	key, method := testPSK, ""
	switch kind {
	case "trojan":
		check(t, testclient.Trojan(raw, dst, testUUID))
		return raw
	case "vmess":
		c, err := testclient.VMess(raw, dst, testUUID)
		check(t, err)
		return c
	case "vless", "shadowsocks":
		key, method = testUUID, s.cfg.Inbounds[0].Method
	case "ss128", "ss256":
		in := s.cfg.Inbounds[0]
		serverKey, e := os.ReadFile(in.ServerKeyFile)
		check(t, e)
		userKey, e := os.ReadFile(in.Users[0].Password)
		check(t, e)
		key, method = string(serverKey)+":"+string(userKey), in.Method
	}
	c, err := testclient.Dial(raw, dst, kind, key, method)
	check(t, err)
	return c
}

func exchange(t *testing.T, c net.Conn, data []byte) {
	t.Helper()
	_, err := c.Write(data)
	check(t, err)
	received := make([]byte, len(data))
	_, err = io.ReadFull(c, received)
	check(t, err)
	if !bytes.Equal(received, data) {
		t.Fatal("corrupt relay data")
	}
}

func TestProtocols(t *testing.T) {
	for _, kind := range []string{"vless", "snell5", "snell6", "ss128", "ss256"} {
		t.Run(kind, func(t *testing.T) {
			dst := echo(t)
			cfg, tc := fixture(t, kind)
			check(t, Check(cfg, include.Lookup))
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			t.Cleanup(func() { check(t, s.Close()) })
			c := connectTest(t, s, kind, tc, dst)
			data := bytes.Repeat([]byte("mio-testing"), 4000)
			exchange(t, c, data)
			exchange(t, c, data)
			c.Close()
			check(t, s.Close())
			store, err := accounting.Open(cfg.State.Path, time.Hour, nil)
			check(t, err)
			defer store.Close()
			up, down, err := store.Usage("test", cfg.Inbounds[0].Users[0].ID)
			check(t, err)
			if up != uint64(2*len(data)) || up != down {
				t.Fatalf("unexpected totals %d/%d", up, down)
			}
		})
	}
}

func checkWebSocketResponse(t *testing.T, addr string, tc *tls.Config, url string, upgrade bool, want int) {
	t.Helper()
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, tc)
	check(t, err)
	defer raw.Close()
	check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	check(t, err)
	if upgrade {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	}
	check(t, req.Write(raw))
	resp, err := http.ReadResponse(bufio.NewReader(raw), req)
	if want == 0 && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
		return
	}
	check(t, err)
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("%s: got %d, want %d", url, resp.StatusCode, want)
	}
}

func TestLocalWebSocketHost(t *testing.T) {
	cfg, tc := fixture(t, "trojan")
	in := &cfg.Inbounds[0]
	in.Transport, in.Path, in.Host = "ws", "/stream", "example.org"
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	addr := s.listeners[loopback].Addr().String()
	checkWebSocketResponse(t, addr, tc, "https://example.org/stream", true, http.StatusSwitchingProtocols)
	checkWebSocketResponse(t, addr, tc, "https://other.example.org/stream", true, 0)
	checkWebSocketResponse(t, addr, tc, "https://example.org/stream", false, 0)
}

func TestWebSocketDisconnect(t *testing.T) {
	for _, kind := range []string{"trojan", "vless", "vmess", "shadowsocks", "ss128", "ss256"} {
		t.Run(kind, func(t *testing.T) {
			cfg, tc := fixture(t, kind)
			in := &cfg.Inbounds[0]
			in.Transport, in.Path = "ws", "/stream"
			in.Network = []string{"tcp"}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			for _, stage := range []string{"handshake", "relay"} {
				t.Run(stage, func(t *testing.T) {
					raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
					check(t, err)
					defer raw.Close()
					check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
					c := raw
					if tc != nil {
						c = tls.Client(raw, tc)
					}
					c, err = testclient.WebSocket(t.Context(), c, "ws://example.org/stream")
					check(t, err)
					defer c.Close()
					if stage == "relay" {
						stream := dialProtocol(t, s, kind, c, echo(t))
						defer stream.Close()
						exchange(t, stream, []byte("hello"))
					}
					var accepted weak.Pointer[net.TCPConn]
					s.mu.Lock()
					for a := range s.active {
						accepted = weak.Make(a.raw.(*net.TCPConn))
					}
					s.mu.Unlock()
					if accepted.Value() == nil {
						t.Fatal("missing active WebSocket connection")
					}
					check(t, raw.Close())
					eventually(t, func() bool {
						runtime.GC()
						return accepted.Value() == nil
					})
				})
			}
		})
	}
}

func restartServer(t *testing.T, s *Server, cfg option.Options) *Server {
	t.Helper()
	check(t, s.Close())
	next, err := Start(cfg, include.Lookup)
	check(t, err)
	t.Cleanup(func() { check(t, next.Close()) })
	return next
}

func TestUserCredentialsRequireRestart(t *testing.T) {
	dst := echo(t)
	cfg, tc := fixture(t, "vless")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	c := connectTest(t, s, "vless", tc, dst)
	data := []byte("alive")
	exchange(t, c, data)
	file := cfg.Inbounds[0].Users[0].UUID
	check(t, os.WriteFile(file, []byte("invalid"), 0600))
	if Check(cfg, include.Lookup) == nil {
		t.Fatal("bad UUID accepted")
	}
	exchange(t, c, data)
	check(t, os.WriteFile(file, []byte(strings.Replace(testUUID, "b287", "9999", 1)), 0600))
	exchange(t, connectTest(t, s, "vless", tc, dst), data)
	s = restartServer(t, s, cfg)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked user still active")
	}
	rejected := connectTest(t, s, "vless", tc, dst)
	rejected.Write(data)
	if _, err := rejected.Read(make([]byte, 1)); err == nil {
		t.Fatal("old UUID accepted")
	}
}

func TestNamedUserRestart(t *testing.T) {
	dir := testutil.Dir(t)
	load := func(one, two string) option.Options {
		t.Helper()
		raw := fmt.Sprintf(`inbounds:
  - name: test
    type: snell
    listen: 127.0.0.1
    port: 0
    version: 6
    auth: per-user-psk
    users: [%s, %s]
route:
  rules:
    - user: [alice]
      action: direct
  final: reject
`, one, two)
		cfg, err := option.Decode([]byte(raw), dir)
		check(t, err)
		return cfg
	}
	const alice = "{name: alice, psk: " + testPSK + "}"
	const bob = "{name: bob, psk: another-test-password}"
	cfg := load(alice, bob)
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	dst := echo(t)
	c := connectTest(t, s, "snell6", nil, dst)
	exchange(t, c, []byte("one"))
	s = restartServer(t, s, load(bob, alice))
	c = connectTest(t, s, "snell6", nil, dst)
	exchange(t, c, []byte("two"))
	s = restartServer(t, s, load(bob, strings.Replace(alice, "alice", "carol", 1)))
	if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("renamed user was not revoked")
	}
	c = connectTest(t, s, "snell6", nil, dst)
	c.Write([]byte("blocked"))
	if n, err := c.Read(make([]byte, 8)); n != 0 || err == nil || os.IsTimeout(err) {
		t.Fatal("renamed user retained previous routing permissions")
	}
	check(t, s.store.Checkpoint())
	up, down, err := s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
	check(t, err)
	if up != 6 || down != 6 {
		t.Fatal("lost traffic after reordering users", up, down)
	}
}

func TestHandshakeBudget(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Limits.Handshakes = 1
	cfg.Timeouts.Handshake = 150 * time.Millisecond
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	addr := s.listeners["127.0.0.1:0"].Addr().String()
	for range 3 {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		check(t, err)
		c.SetDeadline(time.Now().Add(time.Second))
		_, err = c.Read(make([]byte, 1))
		c.Close()
		if err == nil || os.IsTimeout(err) {
			t.Fatalf("handshake did not expire: %v", err)
		}
	}
	check(t, s.Close())
	if s.handshakes != 0 || s.streams != 0 || len(s.active) != 0 {
		t.Fatal("connection state retained")
	}
}

func TestShutdownDeadlineAndDrain(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Timeouts.Shutdown = 150 * time.Millisecond
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	c, release, err := s.store.Acquire("test", cfg.Inbounds[0].Users[0].ID)
	check(t, err)
	held := make(chan struct{})
	resume := sync.OnceFunc(func() { close(held) })
	defer resume()
	s.workers.Go(func() {
		<-held
		c.Upload.Add(7)
		release()
	})
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- s.Close() }()
	}
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("unexpected shutdown result %v", err)
			}
		case <-time.After(time.Second):
			resume()
			<-done
			t.Fatal("shutdown ignored timeout")
		}
	}
	resume()
	check(t, s.Close())
	store, err := accounting.Open(cfg.State.Path, time.Hour, nil)
	check(t, err)
	defer store.Close()
	up, _, err := store.Usage("test", cfg.Inbounds[0].Users[0].ID)
	check(t, err)
	if up != 7 {
		t.Fatal("database closed before pending counter was released")
	}
}

func TestShutdownCancelsBeforeControlLock(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	s.control.Lock()
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case <-s.ctx.Done():
	case <-time.After(time.Second):
		t.Error("shutdown waited for the control lock before cancelling")
	}
	s.control.Unlock()
	check(t, <-done)
}
