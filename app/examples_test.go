package app

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/config"
	"mio/protocol/builtin"
)

func TestAllLocalExamples(t *testing.T) {
	seed, _ := fixture(t, "vless")
	dir := filepath.Dir(seed.Inbounds[0].Users[0].UUID)
	raw, err := os.ReadFile("../configs/full.yaml")
	check(t, err)
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\n    enabled: false\n"), []byte("\n    enabled: true\n"))
	raw = bytes.ReplaceAll(raw, []byte("/run/mio/trojan.sock"), []byte("panel.sock"))
	raw = bytes.ReplaceAll(raw, []byte("/run/mio/local-trojan.sock"), []byte("trojan.sock"))
	cfg, err := config.Decode(raw, dir)
	check(t, err)
	save := func(path, value string) {
		check(t, os.MkdirAll(filepath.Dir(path), 0700))
		check(t, os.WriteFile(path, []byte(value), 0600))
	}
	save(cfg.Route.Sets[0].Path, "denied.example\n")
	if len(cfg.Panels) != 5 {
		t.Fatalf("sample covered %d panel connections", len(cfg.Panels))
	}
	for _, p := range cfg.Panels {
		if p.TokenFile != "" {
			save(p.TokenFile, "test-token")
		}
		if p.Snapshot.Key != "" {
			save(p.Snapshot.Key, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
		}
	}
	protocols := map[string]bool{}
	for _, in := range cfg.Inbounds {
		if !in.Active() {
			t.Fatal("inactive sample", in.Name)
		}
		protocols[in.Protocol] = true
		if in.Reality != nil {
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			check(t, err)
			save(in.Reality.KeyFile, base64.RawURLEncoding.EncodeToString(key.Bytes()))
		}
		if in.TLS != nil {
			for target, source := range map[string]string{in.TLS.CertFile: "cert", in.TLS.KeyFile: "key"} {
				data, err := os.ReadFile(filepath.Join(dir, source))
				check(t, err)
				save(target, string(data))
			}
		}
		if in.ServerKeyFile != "" {
			save(in.ServerKeyFile, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")))
		}
		if in.ObfsPassword != "" {
			save(in.ObfsPassword, "test-obfs")
		}
		if in.PSK != "" {
			save(in.PSK, testPSK)
		}
		for _, u := range in.Users {
			if u.Key != "" {
				save(u.Key, base64.StdEncoding.EncodeToString([]byte("abcdef0123456789")))
			}
			for _, file := range []string{u.UserKey, u.PSK, u.UUID, u.Username, u.Password} {
				if file != "" {
					value := testUUID
					if u.Name == "bob" {
						value = "9999d55e-43d7-4017-9a63-8c9a919089c0"
					}
					if file != u.UUID {
						value = "demo-" + filepath.Base(file)
					}
					save(file, value)
				}
			}
		}
	}
	if len(protocols) != 13 || !protocols["mixed"] {
		t.Fatalf("sample covered %d protocols", len(protocols))
	}
	check(t, Check(cfg, builtin.Lookup))
}

func TestInlineInboundCredentials(t *testing.T) {
	seed, _ := fixture(t, "vless")
	dir := filepath.Dir(seed.Inbounds[0].Users[0].UUID)
	const tls = ", certificate: cert, private-key: key"
	const password = "sensitive-password"
	const uuid = testUUID
	for _, tc := range []struct{ kind, fields, key, secret string }{
		{"snell", "version: 6, psk: " + password, password, ""},
		{"shadowsocks", "cipher: aes-128-gcm, password: " + password, password, ""},
		{"vless", "uuid: " + uuid + tls, uuid, ""},
		{"vmess", "uuid: " + uuid, uuid, ""},
		{"trojan", "password: " + password + tls, password, ""},
		{"hysteria2", "password: " + password + tls, password, ""},
		{"tuic", "version: 5, uuid: " + uuid + ", password: " + password + tls, uuid, password},
		{"anytls", "password: " + password + tls, password, ""},
		{"mieru", "username: demo, password: " + password, "demo", password},
		{"socks", "username: demo, password-file: user", "demo", uuid},
		{"http", "username: demo, password: " + password, "demo", password},
		{"mixed", "username: demo, password: " + password + tls, "demo", password},
		{"naive", "username: demo, password: " + password + tls, "demo", password},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			raw := "inbounds: [{name: test, type: " + tc.kind + ", listen: '::', port: 8388, " + tc.fields + "}]"
			c, err := config.Decode([]byte(raw), dir)
			check(t, err)
			check(t, Check(c, builtin.Lookup))
			adapter, err := builtin.Lookup(tc.kind)
			check(t, err)
			cred, err := adapter.Read(c.Inbounds[0])
			check(t, err)
			if entry := cred.Entry(c.Inbounds[0].Users[0].ID); entry.Key != tc.key || entry.Secret != tc.secret {
				t.Fatal("unexpected credentials")
			}
			data, err := json.Marshal(c.Inbounds)
			check(t, err)
			if bytes.Contains(data, []byte(password)) || bytes.Contains(data, []byte(uuid)) {
				t.Fatal("serialized inline credentials")
			}
		})
	}
}

func TestUDPAdmissionAndReclamation(t *testing.T) {
	cfg, _ := fixture(t, "vless")
	in := &cfg.Inbounds[0]
	in.Protocol = "hysteria2"
	in.Users[0].Password = in.Users[0].UUID
	in.Users[0].UUID = ""
	in.Users[0].MaxUDP = 1
	cfg.Timeouts.UDP = 300 * time.Millisecond
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	h := s.host(loopback, s.current.Load().nodes[loopback].serve)
	auth := h.Authenticate(testUUID)
	ip := netip.MustParseAddr("192.0.2.1")
	conn, err := s.openUDP(loopback, auth, ip, nil)
	check(t, err)
	defer conn.Close()
	if extra, err := s.openUDP(loopback, auth, ip, nil); err == nil {
		extra.Close()
		t.Fatal("ignored user limit")
	}
	for range 2 {
		dst := udpEcho(t).String()
		_, err = conn.WriteTo([]byte("mio"), dst)
		check(t, err)
		buf := make([]byte, 64)
		n, from, err := conn.ReadFrom(buf)
		check(t, err)
		if from != dst || string(buf[:n]) != "mio" {
			t.Fatal(from, n)
		}
	}
	check(t, conn.Close())
	if s.queued.Load() != 0 || s.sockets.Load() != 0 {
		t.Fatal("UDP resources retained")
	}
	conn, err = s.openUDP(loopback, auth, ip, nil)
	check(t, err)
	check(t, conn.Close())
}
