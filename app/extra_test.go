package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mio/config"
	"mio/protocol"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/testutil"
)

func TestProxyInboundAuthentication(t *testing.T) {
	for _, kind := range []string{"http", "socks", "mixed"} {
		t.Run(kind, func(t *testing.T) { testProxyInboundAuthentication(t, kind) })
	}
}

func testProxyInboundAuthentication(t *testing.T, kind string) {
	base := `inbounds:
  - name: local
    type: ` + kind + `
    listen: 127.0.0.1
    port: 0
`
	dir := testutil.Dir(t)
	cfg, err := config.Decode([]byte(base+`    username: alice
    password: secret
`), dir)
	check(t, err)
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	addr := s.listeners[loopback].Addr().String()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.Path)
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	request := func(name, scheme string, user *url.Userinfo, target *httptest.Server, status int) {
		t.Run(name, func(t *testing.T) {
			tr := target.Client().Transport.(*http.Transport).Clone()
			defer tr.CloseIdleConnections()
			tr.Proxy = http.ProxyURL(&url.URL{Scheme: scheme, Host: addr, User: user})
			client := http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := client.Get(target.URL + "/" + name)
			if status == 0 {
				if err == nil || os.IsTimeout(err) {
					t.Fatal("SOCKS5 accepted invalid credentials or stalled")
				}
				return
			}
			check(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			check(t, err)
			if resp.StatusCode != status || status == http.StatusOK && string(body) != "/"+name {
				t.Fatal(resp.Status, string(body))
			}
		})
	}
	valid := url.UserPassword("alice", "secret")
	wrong := url.UserPassword("alice", "wrong")
	if kind != "socks" {
		request("http", "http", valid, plain, http.StatusOK)
		request("connect", "http", valid, secure, http.StatusOK)
		request("http-rejected", "http", wrong, plain, http.StatusProxyAuthRequired)
	}
	if kind != "http" {
		request("socks5", "socks5", valid, plain, http.StatusOK)
		request("socks5-rejected", "socks5", wrong, plain, 0)
	}

	anonymous, err := config.Decode([]byte(base), dir)
	check(t, err)
	s = restartServer(t, s, anonymous)
	addr = s.listeners[loopback].Addr().String()
	if kind != "socks" {
		request("http-anonymous", "http", nil, plain, http.StatusOK)
		request("connect-anonymous", "http", nil, secure, http.StatusOK)
	}
	if kind != "http" {
		request("socks5-anonymous", "socks5", nil, plain, http.StatusOK)
	}

	clientKind := kind
	if clientKind == "mixed" {
		clientKind = "socks"
	}
	adapter, err := builtin.Lookup(clientKind)
	check(t, err)
	client, err := adapter.(protocol.Connector).Client(config.Proxy{})
	check(t, err)
	c, err := net.DialTimeout("tcp", addr, time.Second)
	check(t, err)
	defer c.Close()
	check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	tunnel, err := client.TCP(c, echo(t))
	check(t, err)
	exchange(t, tunnel, []byte("anonymous"))
	s = restartServer(t, s, cfg)
	addr = s.listeners[loopback].Addr().String()
	if _, err := tunnel.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("anonymous connection survived authentication change")
	}
	if kind != "socks" {
		request("http-auth-required", "http", nil, plain, http.StatusProxyAuthRequired)
	}
	if kind != "http" {
		request("socks5-auth-required", "socks5", nil, plain, 0)
	}
}

func TestMixedUserNames(t *testing.T) {
	dir := testutil.Dir(t)
	path := filepath.Join(dir, "username")
	write := func(name string) {
		check(t, os.WriteFile(path, []byte(name+"\n"), 0600))
	}
	write("alice")
	cfg, err := config.Decode([]byte(`inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1
    port: 0
    users:
      - username-file: username
        password: test
      - username: bob
        password: other
route:
  rules:
    - user: [alice, carol]
      action: direct
  final: reject
`), dir)
	check(t, err)
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	dst := echo(t)
	connect := func(name, password string) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
		check(t, err)
		t.Cleanup(func() { conn.Close() })
		check(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
		check(t, testclient.Socks(conn, dst, name, password))
		return conn
	}
	alice := connect("alice", "test")
	exchange(t, alice, []byte("one"))
	write("bob")
	if Check(cfg, builtin.Lookup) == nil {
		t.Fatal("accepted duplicate mixed username from file")
	}
	exchange(t, alice, []byte("two"))
	write("carol")
	s = restartServer(t, s, cfg)
	if _, err := alice.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("renamed mixed user was not revoked")
	}
	carol := connect("carol", "test")
	exchange(t, carol, []byte("three"))
	carol.Close()
	eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.streams == 0
	})
	if cfg.Inbounds[0].Users[0].Username != path {
		t.Fatal("restart lost the username file")
	}
	check(t, s.store.Checkpoint())
	for name, want := range map[string]uint64{"alice": 6, "carol": 5, "bob": 0} {
		var u config.User
		check(t, u.SetLocalName(name))
		up, down, err := s.store.Usage("local", u.ID)
		check(t, err)
		if up != want || down != want {
			t.Fatal(name, up, down)
		}
	}
}

func TestAdditionalProtocols(t *testing.T) {
	for _, kind := range []string{"vmess", "anytls", "http", "socks", "trojan", "naive", "mieru-tcp", "mieru-udp"} {
		t.Run(kind, func(t *testing.T) {
			cfg, tc := fixture(t, "vless")
			in := &cfg.Inbounds[0]
			in.Protocol = kind
			if kind != "vmess" {
				in.Users[0].Password = in.Users[0].UUID
				in.Users[0].UUID = ""
			}
			if strings.HasPrefix(kind, "mieru-") {
				ln, err := net.Listen("tcp", loopback)
				check(t, err)
				in.Protocol = "mieru"
				in.Transport = kind[6:]
				in.Listen = ln.Addr().String()
				ln.Close()
				in.TLS = nil
			}
			const username = "independent-user"
			switch in.Protocol {
			case "socks", "http", "naive", "mieru":
				in.Users[0].Username = in.Users[0].Password + ".username"
				check(t, os.WriteFile(in.Users[0].Username, []byte(username), 0600))
			}
			s, err := Start(cfg, builtin.Lookup)
			check(t, err)
			defer s.Close()
			dst := echo(t)
			if in.Protocol == "mieru" {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				c, stop, err := testclient.Mieru(ctx, netip.MustParseAddrPort(in.Listen), dst, username, testUUID, in.Transport)
				if stop != nil {
					defer stop()
				}
				check(t, err)
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				exchange(t, c, []byte("mieru"))
				return
			}
			raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(3 * time.Second))
			var c net.Conn = tls.Client(raw, tc)
			switch kind {
			case "vmess":
				c, err = testclient.VMess(c, dst, testUUID)
			case "socks":
				err = testclient.Socks(c, dst, username, testUUID)
			case "trojan":
				err = testclient.Trojan(c, dst, testUUID)
			case "anytls":
				var stop func()
				c, stop, err = testclient.AnyTLS(t.Context(), c, dst, testUUID)
				if stop != nil {
					defer stop()
				}
			case "http", "naive":
				_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nPadding: test\r\n\r\n", dst, dst, base64.StdEncoding.EncodeToString([]byte(username+":"+testUUID)))
				check(t, err)
				r := bufio.NewReader(c)
				resp, e := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
				check(t, e)
				if resp.StatusCode != 200 {
					t.Fatal(resp.StatusCode)
				}
				if kind == "naive" {
					if resp.Header.Get("Padding") == "" {
						t.Fatal("missing Naive padding")
					}
					for i := range 10 {
						var payload = []byte("naive")
						if i < 8 {
							payload = append([]byte{0, 5, 0}, payload...)
						}
						_, err = c.Write(payload)
						check(t, err)
						var header [3]byte
						if i < 8 {
							_, err = io.ReadFull(r, header[:])
							check(t, err)
							if binary.BigEndian.Uint16(header[:]) != 5 {
								t.Fatal(header)
							}
						}
						data := make([]byte, 5+int(header[2]))
						_, err = io.ReadFull(r, data)
						check(t, err)
						if string(data[:5]) != "naive" {
							t.Fatal("frame mismatch")
						}
					}
					return
				}
			}
			check(t, err)
			defer c.Close()
			exchange(t, c, []byte("test"))
		})
	}
}
