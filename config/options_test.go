package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
		{"route: {rules: [{port: [1, 65536]}]}", "route.rules[0].port[1]"},
		{"state: {store-dns: {enabled: null}}", "state.store-dns.enabled"},
		{"limits: {relay-buffer-budget: 64MiB}", "limits.relay-buffer-budget"},
		{"panels: [{api-version: 2}]", "panels[0].api-version"},
		{"panels: [{api: {token: [secret]}}]", "panels[0].api.token"},
		{"panels: [{name: p, nodes: [{id: 1, protocol: snell}], type: xboard, api: {version: 2, token: secret, url: https://example.org}, permissions: {protocols: [trojan]}}]", "panels[0].nodes[0].protocol"},
		{"panels: [{nodes: [{node-id: 8}]}]", "panels[0].nodes[0].node-id"},
		{"inbounds: [{network: [tcp]}]", "inbounds[0].network"},
		{"inbounds: [{transport: tcp}]", "inbounds[0].transport"},
		{"inbounds: [{protocol: vless, settings: {auth: single-psk}}]", "inbounds[0].settings.auth"},
		{"inbounds: [{protocol: vless, settings: {flowx: test}}]", "inbounds[0].settings.flowx"},
		{"inbounds: [{protocol: vless, transport: {type: ws, service-name: ''}}]", "inbounds[0].transport.service-name"},
		{"inbounds: [{protocol: vless, transport: {type: tcp, max-streams: 0}}]", "inbounds[0].transport"},
		{"inbounds: [{protocol: snell, settings: {version: 6, auth: psk}}]", "inbounds[0].settings.auth"},
		{"inbounds: [{protocol: snell, settings: {version: 6, auth: single-psk}, users: [{id: 1}, {id: 2}]}]", "inbounds[0].settings.auth"},
		{"inbounds: [{protocol: snell, settings: {version: 6, auth: userkey}}]", "inbounds[0].settings.shared-psk-file"},
		{"inbounds: [{protocol: snell, settings: {version: 6, auth: per-user-psk}, obfs: {type: tls}}]", "inbounds[0].obfs"},
		{"inbounds: [{protocol: tuic, settings: {version: 5, zero-rtt-handshake: false}}]", "inbounds[0].settings.zero-rtt-handshake"},
		{"inbounds: [{protocol: hysteria2, tls: {alpn: [h3]}}]", "inbounds[0].tls.alpn"},
		{"inbounds: [{protocol: hysteria2, settings: {bandwidth: {upload: 50}}}]", "inbounds[0].settings.bandwidth.upload"},
		{"inbounds: [{protocol: vmess, users: [{id: 1, max-connections: 2}]}]", "inbounds[0].users[0].max-connections"},
		{"inbounds: [{protocol: vless, multiplex: {enabled: true, brutal: {enabled: true, download: 5Mbps}}}]", "inbounds[0].multiplex.brutal"},
	} {
		_, err := Decode([]byte(logBase+tc.raw), ".")
		if err == nil || !strings.Contains(err.Error(), tc.path) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", tc.path, err)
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
	if cfg.State.Checkpoint != 5*time.Second || cfg.Log.Level != "info" || cfg.Limits.Buffers.TCP != 96<<20 || !cfg.State.StoreDNS.Enabled || len(cfg.Inbounds) != 15 {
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
    protocol: vmess
    listen: '127.0.0.1:1111'
    transport: {type: xhttp, mode: stream-up, path: /x, max-buffered-posts: 10}
    users: [{id: 1, uuid-file: user}]
  - name: k
    protocol: vmess
    listen: '127.0.0.1:1112'
    transport: {type: mkcp, mtu: 1350, header: {type: none}}
    users: [{id: 1, uuid-file: user}]
  - name: h
    protocol: hysteria2
    listen: '127.0.0.1:1113'
    settings: {bandwidth: {upload: 0, download: 1Gbps}}
    users: [{id: 1, password-file: user}]
`), ".")
	if err != nil {
		t.Fatal(err)
	}
	x, k, h := c.Inbounds[0], c.Inbounds[1], c.Inbounds[2]
	if x.XHTTP.Mode != "stream-up" || x.XHTTP.MaxBuffered != 10 || k.KCP.MTU != 1350 || k.KCP.Header.Type != "none" || h.UpMbps != 0 || h.DownMbps != 1000 {
		t.Fatal("transport options lost")
	}
}
