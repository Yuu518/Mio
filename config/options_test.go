package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCredentialUsernames(t *testing.T) {
	for _, name := range []string{"socks", "http", "mixed", "naive", "mieru"} {
		u := User{Inline: userSecrets{Username: "a:b", Password: "secret"}}
		if _, _, err := u.Credentials(name, ""); err == nil {
			t.Error("accepted ambiguous username", name)
		}
		u.Inline.Username = "alice"
		u.Inline.Password = "a:b"
		if _, _, err := u.Credentials(name, ""); err != nil {
			t.Error(name, err)
		}
	}
}

func TestConfigurationPaths(t *testing.T) {
	for _, tc := range []struct{ raw, path string }{
		{"version: 1", "version"},
		{"log: {access: off}", "log.access"},
		{"accounting: {checkpoint-interval: 5s}", "accounting"},
		{"cache: {path: state.db}", "cache"},
		{"egress: {destination-policy: public-only}", "egress"},
		{"dial: {timeout: 1s}", "dial"},
		{"timeouts: {connect: 5s}", "timeouts.connect"},
		{"route: {destination-policy: allow-private}", "route.destination-policy"},
		{"route: {allowed-destinations: []}", "route.allowed-destinations"},
		{"route: {dial-timeout: 0s}", "route.dial-timeout"},
		{"route: {dial-timeout: true}", "route.dial-timeout"},
		{"route: {final: direct, final: reject}", "route.final"},
		{"route: {concurrent-dial: yes}", "route.concurrent-dial"},
		{"route: {block-bittorrent: yes}", "route.block-bittorrent"},
		{"route: {rules: [{port: [1, 65536]}]}", "route.rules[0].port[1]"},
		{"state: {store-dns: {enabled: null}}", "state.store-dns.enabled"},
		{"limits: {relay-buffer-budget: 64MiB}", "limits.relay-buffer-budget"},
		{"panels: [{api-version: 2}]", "panels[0].api-version"},
		{"panels: [{api: {token: [secret]}}]", "panels[0].api.token"},
		{"panels: [{name: p, nodes: [{id: 1, protocol: snell}], type: xboard, api: {version: 2, token: secret, url: https://example.org}, permissions: {protocols: [trojan]}}]", "panels[0].nodes[0].protocol"},
		{"panels: [{nodes: [{node-id: 8}]}]", "panels[0].nodes[0].node-id"},
		{"listeners: []", "listeners"},
		{"inbounds: [{protocol: snell}]", "inbounds[0].protocol"},
		{"inbounds: [{type: shadowsocks, settings: {method: aes-128-gcm}}]", "inbounds[0].settings"},
		{"inbounds: [{type: shadowsocks, udp: true}]", "inbounds[0].udp"},
		{"inbounds: [{target-networks: [tcp]}]", "inbounds[0].target-networks"},
		{"inbounds: [{transport: tcp}]", "inbounds[0].transport"},
		{"inbounds: [{type: vless, auth: single-psk}]", "inbounds[0].auth"},
		{"inbounds: [{type: vless, flowx: test}]", "inbounds[0].flowx"},
		{"inbounds: [{type: vless, transport: {type: ws, service-name: ''}}]", "inbounds[0].transport.service-name"},
		{"inbounds: [{type: vless, transport: {type: tcp, max-streams: 0}}]", "inbounds[0].transport"},
		{"inbounds: [{type: snell, version: 6, auth: psk}]", "inbounds[0].auth"},
		{"inbounds: [{type: snell, version: 6, auth: single-psk, users: [{name: alice}, {name: bob}]}]", "inbounds[0].auth"},
		{"inbounds: [{type: snell, version: 6, auth: userkey}]", "inbounds[0].shared-psk-file"},
		{"inbounds: [{type: snell, version: 6, auth: per-user-psk, obfs: {type: tls}}]", "inbounds[0].obfs"},
		{"inbounds: [{type: tuic, version: 5, zero-rtt-handshake: false}]", "inbounds[0].zero-rtt-handshake"},
		{"inbounds: [{type: hysteria2, alpn: [h3]}]", "inbounds[0].alpn"},
		{"inbounds: [{type: vmess, certificate: '', private-key: ''}]", "inbounds[0].certificate"},
		{"inbounds: [{type: hysteria2, bandwidth: {upload: 50}}]", "inbounds[0].bandwidth.upload"},
		{"inbounds: [{type: vmess, users: [{name: alice, max-connections: 2}]}]", "inbounds[0].users[0].max-connections"},
		{"inbounds: [{type: vless, multiplex: {enabled: true, brutal: {enabled: true, download: 5Mbps}}}]", "inbounds[0].multiplex.brutal"},
	} {
		_, err := Decode([]byte(logBase+tc.raw), ".")
		if err == nil || !strings.Contains(err.Error(), tc.path) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", tc.path, err)
		}
	}
}

func TestInboundListenPort(t *testing.T) {
	for _, tc := range []struct{ fields, addr, field string }{
		{"listen: 127.0.0.1, port: 8388", "127.0.0.1:8388", ""},
		{"listen: '::', port: 8388", "[::]:8388", ""},
		{"listen: '2001:db8::1', port: 65535", "[2001:db8::1]:65535", ""},
		{"port: 8388", "", "listen"},
		{"listen: 127.0.0.1", "", "port"},
		{"listen: '127.0.0.1:8388'", "", "listen"},
		{"listen: '[::]:8388', port: 8388", "", "listen"},
		{"listen: localhost, port: 8388", "", "listen"},
		{"listen: '::', port: 65536", "", "port"},
		{"listen: '::', port: -1", "", "port"},
		{"listen: '::', port: '8388'", "", "port"},
		{"listen: '::', port: 8388, network: [tcp, tcp]", "", "network"},
		{"listen: '::', port: 8388, network: [other]", "", "network"},
		{"listen-unix: test.sock, port: 8388", "", "listen"},
		{"listen-unix: test.sock, listen: '::'", "", "port"},
	} {
		raw := "inbounds: [{name: test, type: vmess, " + tc.fields + ", users: [{name: alice, uuid-file: user}]}]"
		c, err := Decode([]byte(raw), ".")
		if tc.field != "" {
			if err == nil || !strings.Contains(err.Error(), "inbounds[0]."+tc.field) {
				t.Errorf("%s: %v", tc.fields, err)
			}
		} else if err != nil || c.Inbounds[0].Listen != tc.addr {
			t.Errorf("%s: expected %s, got %v, %v", tc.fields, tc.addr, c.Inbounds, err)
		}
	}
}

func TestListenerOptions(t *testing.T) {
	c, err := Decode([]byte(`inbounds:
  - name: ss
    type: shadowsocks
    listen: "::"
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    server-key-file: server
    users: [{name: alice, key-file: user}]
  - name: trojan
    type: trojan
    listen: 127.0.0.1
    port: 443
    network: [tcp]
    certificate: cert
    private-key: key
    users: [{name: alice, password-file: pass}]
`), "root")
	if err != nil {
		t.Fatal(err)
	}
	ss, trojan := c.Inbounds[0], c.Inbounds[1]
	if ss.Method != "2022-blake3-aes-128-gcm" || !ss.Allows("udp") || !ss.Allows("tcp") || ss.ServerKeyFile != filepath.Join("root", "server") {
		t.Fatal("incorrect Shadowsocks listener")
	}
	if trojan.TLS == nil || trojan.TLS.CertFile != filepath.Join("root", "cert") || trojan.TLS.KeyFile != filepath.Join("root", "key") || trojan.Allows("udp") || !trojan.Allows("tcp") {
		t.Fatal("incorrect Trojan listener")
	}
}

func TestSocksCredentialLength(t *testing.T) {
	for _, field := range []string{"username", "password"} {
		for _, size := range []int{255, 256} {
			user := User{}
			user.Inline.Username, user.Inline.Password = "alice", "secret"
			value := strings.Repeat("é", 127) + strings.Repeat("a", size-254)
			if field == "username" {
				user.Inline.Username = value
			} else {
				user.Inline.Password = value
			}
			for _, kind := range []string{"socks", "mixed"} {
				_, _, err := user.Credentials(kind, "")
				if (err == nil) != (size == 255) {
					t.Fatalf("%s %s length %d: %v", kind, field, size, err)
				}
			}
			if _, _, err := user.Credentials("http", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, kind := range []string{"socks", "mixed"} {
		key, secret, err := (User{Username: "user", Password: "pass"}).Credentials(kind, "")
		if err != nil || key.Validate(strings.Repeat("u", 256)) == nil || secret.Validate(strings.Repeat("p", 256)) == nil {
			t.Fatal("invalid file credential constraints", kind, err)
		}
	}
}

func TestAnonymousProxyUser(t *testing.T) {
	for _, kind := range []string{"http", "socks", "mixed"} {
		cfg, err := Decode([]byte(`inbounds:
  - name: local
    type: `+kind+`
    listen: 127.0.0.1
    port: 7890
    limits: {max-connections: 3, max-udp-sessions: 2}
    rate-limit: {upload: 10Mbps}
`), ".")
		if err != nil {
			t.Error(kind, err)
			continue
		}
		users := cfg.Inbounds[0].Users
		if len(users) != 1 || users[0].ID != 1 || users[0].Name != "default" || users[0].MaxConnections != 3 || users[0].MaxUDP != 2 || users[0].Rate.Upload != "10Mbps" {
			t.Error(kind, "incorrect anonymous user settings")
		}
		for _, fields := range []string{
			"username: alice", "password: secret", "username: '', password: ''",
			"password-file: ''", "username-file: user", "uuid: secret",
			"users: []", "users: [{name: alice}]",
			"users: [{name: alice, username: alice, password: secret}, {name: bob}]",
		} {
			raw := "inbounds: [{name: test, type: " + kind + ", listen: 127.0.0.1, port: 7890, " + fields + "}]"
			if _, err := Decode([]byte(raw), "."); err == nil || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s %s: %v", kind, fields, err)
			}
		}
	}
}

func TestLocalUserNames(t *testing.T) {
	const base = "inbounds: [{name: local, listen: '::', port: 8388, "
	load := func(fields string) User {
		t.Helper()
		c, err := Decode([]byte(base+fields+"}]"), ".")
		if err != nil {
			t.Fatal(err)
		}
		return c.Inbounds[0].Users[0]
	}
	first := load("type: snell, version: 6, auth: per-user-psk, users: [{name: Alice, psk: first}, {name: bob, psk: second}]")
	next := load("type: snell, version: 6, auth: per-user-psk, users: [{name: Alice, psk: rotated}]")
	other := load("type: snell, version: 6, auth: per-user-psk, users: [{name: alice, psk: first}]")
	if first.Name != "Alice" || first.ID <= 1 || first.ID != next.ID || first.ID == other.ID {
		t.Fatal("unstable or case-insensitive user identity")
	}
	single := load("type: snell, version: 6, psk: first")
	if single.Name != "default" || single.ID != 1 {
		t.Fatal("incorrect single-user identity")
	}
	mixed := load("type: mixed, username: Alice, password: first")
	list := load("type: mixed, users: [{username: Alice, password: second}]")
	if mixed.Name != "Alice" || mixed.ID != list.ID || mixed.ID != first.ID {
		t.Fatal("mixed did not use the login name")
	}
	for _, fields := range []string{
		"type: vmess, id: 1, uuid: secret",
		"type: vmess, users: [{id: 1, uuid: secret}]",
		"type: vmess, users: [{uuid: secret}]",
		"type: vmess, users: [{name: 1, uuid: secret}]",
		"type: vmess, users: [{name: ' ', uuid: secret}]",
		"type: vmess, users: [{name: \"a\\nb\", uuid: secret}]",
		"type: vmess, users: [{name: " + strings.Repeat("a", 256) + ", uuid: secret}]",
		"type: vmess, users: [{name: a, uuid: secret}, {name: a, uuid: other}]",
		"type: mixed, users: [{name: a, username: a, password: secret}]",
		"type: mixed, users: [{username: a, password: secret}, {username: a, password: other}]",
	} {
		if _, err := Decode([]byte(base+fields+"}]"), "."); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", fields, err)
		}
	}
}

func TestInvalidInboundCredentials(t *testing.T) {
	const ss = "type: shadowsocks, cipher: 2022-blake3-aes-128-gcm, "
	for _, fields := range []string{
		"type: vmess, id: 0, uuid: secret",
		"type: naive",
		"type: mieru",
		"type: tuic, version: 5, password: secret",
		"type: vless, uuid: secret, uuid-file: file",
		"type: trojan, password: secret, users: [{name: alice, password: other}]",
		"type: snell, version: 6, password: secret",
		ss + "password: secret, key-file: file",
		ss + "server-key-file: '', users: [{name: alice, password: secret}]",
		ss + "password: secret, server-key-file: file, users: [{name: alice, password: other}]",
		ss + "users: [{name: alice, password: secret}, {name: bob, password: other}]",
	} {
		raw := "inbounds: [{name: test, listen: '::', port: 8388, " + fields + "}]"
		if _, err := Decode([]byte(raw), "."); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", fields, err)
		}
	}
}

func TestFullConfiguration(t *testing.T) {
	raw, err := os.ReadFile("../configs/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Decode(raw, "root")
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Panels[0]
	if p.Mode != "machine" || p.MachineID != 1 || p.Version != 2 || p.Retry.Jitter != 0.2 || p.MaxStale != 6*time.Hour || p.RateScope != "panel-user" || !p.AutoPush || !p.AutoPull || p.TLS == nil || p.TLS.KeyFile != filepath.Join("root", "tls", "privkey.pem") {
		t.Fatal("incorrect panel defaults or overrides")
	}
	if cfg.State.Checkpoint != 5*time.Second || cfg.Log.Level != "info" || cfg.Limits.Buffers.TCP != 96<<20 || !cfg.State.StoreDNS.Enabled || len(cfg.Inbounds) != 17 {
		t.Fatal("incorrect global settings")
	}
	vless := cfg.Inbounds[0]
	u := vless.Users[0]
	if vless.Transport != "ws" || vless.Path != "/proxy" || vless.Mux.Brutal.Up != 50 || vless.Mux.Brutal.Down != 200 || u.MaxConnections != 32 || u.MaxUDP != 16 || u.Rate.Upload != "50Mbps" {
		t.Fatal("incorrect local settings")
	}
	h := cfg.Inbounds[3]
	if h.UpMbps != 100 || h.DownMbps != 500 || h.QUIC.Streams != 128 || h.QUIC.ConnWindow != 10<<20 || h.Obfs != "salamander" || cfg.Inbounds[4].ALPN[0] != "h3" {
		t.Fatal("incorrect QUIC settings")
	}
}

func TestTransportSettings(t *testing.T) {
	c, err := Decode([]byte(`inbounds:
  - name: x
    type: vmess
    listen: '127.0.0.1'
    port: 1111
    transport: {type: xhttp, mode: stream-up, path: /x, max-buffered-posts: 10}
    users: [{name: alice, uuid-file: user}]
  - name: k
    type: vmess
    listen: '127.0.0.1'
    port: 1112
    transport: {type: mkcp, mtu: 1350, header: {type: none}}
    users: [{name: alice, uuid-file: user}]
  - name: h
    type: hysteria2
    listen: '127.0.0.1'
    port: 1113
    bandwidth: {upload: 0, download: 1Gbps}
    users: [{name: alice, password-file: user}]
`), ".")
	if err != nil {
		t.Fatal(err)
	}
	x, k, h := c.Inbounds[0], c.Inbounds[1], c.Inbounds[2]
	if x.XHTTP.Mode != "stream-up" || x.XHTTP.MaxBuffered != 10 || k.KCP.MTU != 1350 || k.KCP.Header.Type != "none" || h.UpMbps != 0 || h.DownMbps != 1000 {
		t.Fatal("transport options lost")
	}
}

func TestSeparateCredentialFiles(t *testing.T) {
	for _, kind := range []string{"socks", "http", "mixed", "naive", "mieru", "tuic"} {
		u := User{Password: "password"}
		if kind == "tuic" {
			u = User{UUID: "uuid"}
		}
		if u.validate(kind, "") == nil {
			t.Errorf("%s accepted one file", kind)
		}
		if kind == "tuic" {
			u.Password = "password"
		} else {
			u.Username = "username"
		}
		if err := u.validate(kind, ""); err != nil {
			t.Error(kind, err)
		}
		u.PSK = "unexpected"
		first := "username-file"
		if kind == "tuic" {
			first = "uuid-file"
		}
		err := u.validate(kind, "")
		if err == nil || !strings.Contains(err.Error(), first) || !strings.Contains(err.Error(), "password-file") || !strings.Contains(err.Error(), "psk-file") {
			t.Errorf("%s: incomplete credential error: %v", kind, err)
		}
	}
}
