package xboard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mio/option"
	"mio/test/testutil"
)

func TestDeletedNodeResponse(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, tc := range []struct {
			status int
			state  string
			revoke bool
		}{
			{410, "unavailable", true},
			{410, "", false},
			{400, "", false},
			{403, "", false},
			{503, "unavailable", false},
		} {
			p := fixturePanel(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Xboard-Node-State", tc.state)
				w.WriteHeader(tc.status)
			})
			p.Version, p.Mode, p.NodeID, p.MachineID, p.Protocol = version, "node", 7, 0, "snell"
			c, err := New(p)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Fetch(t.Context(), Member{7, "snell"}, nil, 10)
			c.Close()
			if err == nil || errors.Is(err, ErrDisabled) != tc.revoke {
				t.Fatalf("V%d HTTP %d state %q: %v", version, tc.status, tc.state, err)
			}
		}
	}
}

func TestMembershipResponses(t *testing.T) {
	for _, tt := range []struct {
		body  string
		valid bool
	}{{`{}`, false}, {`{"nodes":null}`, false}, {`{"nodes":[]}`, true}, {`{"nodes":[{"id":22,"type":"snell"},{"id":22,"type":"vless"}]}`, false}} {
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(tt.body)) }))
		path := filepath.Join(testutil.Dir(t), "token")
		if err := os.WriteFile(path, []byte("token"), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := New(option.Panel{URL: h.URL, TokenFile: path, Mode: "machine", MachineID: 7, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Members(t.Context())
		if (err == nil) != tt.valid {
			t.Fatal(tt.body, err)
		}
		c.Close()
		h.Close()
	}
}

func TestHysteriaVersionGate(t *testing.T) {
	c := Client{Panel: option.Panel{Ports: []uint16{443}, Protocols: []string{"hysteria2"}}}
	for _, v := range []int{0, 1, 2, 3} {
		_, err := c.inbound(Member{Type: "hysteria", ID: 1}, nodeConfig{Protocol: "hysteria", Listen: netip.IPv6Unspecified(), Port: 443, Version: v})
		if err == nil || strings.Contains(err.Error(), "requires version 2") != (v != 2) {
			t.Fatal(v, err)
		}
	}
}

func TestPanelListenerPort(t *testing.T) {
	c := Client{Panel: option.Panel{Protocols: []string{"shadowsocks"}}}
	m := Member{Type: "shadowsocks", ID: 1}
	n := nodeConfig{Protocol: m.Type, Listen: netip.IPv4Unspecified(), Cipher: "2022-blake3-aes-128-gcm"}
	for _, tc := range []struct {
		allowed []uint16
		port    uint16
		ok      bool
	}{
		{nil, 0, false},
		{nil, 443, true},
		{nil, 65535, true},
		{[]uint16{443, 9443}, 9443, true},
		{[]uint16{443}, 9443, false},
	} {
		c.Panel.Ports, n.Port = tc.allowed, tc.port
		in, err := c.inbound(m, n)
		if (err == nil) != tc.ok || tc.ok && in.Listen != netip.AddrPortFrom(n.Listen, n.Port).String() {
			t.Fatal(tc, in.Listen, err)
		}
	}
}

func TestUnixListenerMapping(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "local.sock")
	remote := filepath.Join(dir, "remote.sock")
	c := Client{Panel: option.Panel{Protocols: []string{"vmess", "trojan", "snell"}, ListenUnix: socket, TLS: &option.TLS{}}}
	for _, kind := range []string{"vmess", "trojan"} {
		m := Member{ID: 8, Type: kind}
		n := nodeConfig{Protocol: kind, Network: "ws", Unix: remote}
		c.Panel.ListenPort = nil
		in, err := c.inbound(m, n)
		if err != nil || in.Listen != socket || !in.Unix || in.Transport != "ws" {
			t.Fatal(kind, in.Listen, err)
		}
		c.Panel.ListenPort = new(true)
		if _, err := c.inbound(m, n); err == nil {
			t.Fatal("dual listening without a port")
		}
		n.Listen, n.Port = netip.MustParseAddr("127.0.0.1"), 443
		in, err = c.inbound(m, n)
		if err != nil || in.Listen != "127.0.0.1:443" || in.ListenUnix != socket || in.Unix {
			t.Fatal(kind, in.Listen, in.ListenUnix, err)
		}
	}
	c.Panel.ListenPort = nil
	if _, err := c.inbound(Member{}, nodeConfig{Protocol: "snell"}); err == nil {
		t.Fatal("unsupported Unix protocol")
	}
	for _, network := range []string{"kcp", "mkcp", "xhttp", "splithttp"} {
		if _, err := c.inbound(Member{}, nodeConfig{Protocol: "vmess", Network: network}); err == nil {
			t.Fatal("unsupported Unix transport", network)
		}
	}
	c.Panel.ListenUnix = ""
	n := nodeConfig{Protocol: "vmess", Unix: remote, Listen: netip.IPv4Unspecified(), Port: 443}
	if _, err := c.inbound(Member{}, n); err == nil {
		t.Fatal("unapproved panel path")
	}
	c.Panel.UnixDir = dir
	in, err := c.inbound(Member{}, n)
	if err != nil || !in.Unix || in.Listen != remote {
		t.Fatal("authorized panel path", err)
	}
}

func TestDefinitiveMachineDenial(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Xboard-Machine-State", "unavailable")
		w.WriteHeader(403)
	}))
	defer h.Close()
	path := filepath.Join(testutil.Dir(t), "token")
	if err := os.WriteFile(path, []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(option.Panel{URL: h.URL, TokenFile: path, Mode: "machine", MachineID: 7, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Members(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}
