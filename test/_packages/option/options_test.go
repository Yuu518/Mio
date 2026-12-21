package option

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkingDirectoryPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	plugin := filepath.Join(dir, "plugin")
	if err := os.WriteFile(plugin, nil, 0700); err != nil {
		t.Fatal(err)
	}
	const data = `inbounds:
  - name: ss
    type: shadowsocks
    listen: '127.0.0.1'
    port: 38697
    cipher: aes-128-gcm
    users: [{name: alice, password-file: secrets/user}]
    plugin: {name: demo, path: plugin}
panels:
  - name: panel
    api: {version: 2, token-file: secrets/token, url: https://example.org}
    machine-id: 1
    permissions:
      ports: [9443]
      protocols: [shadowsocks]
      plugins: {demo: {path: plugin}}
route:
  rule-sets: [{type: local, name: list, path: rules/list, format: domain-suffix}]
`
	path := filepath.Join("conf", "node.yaml")
	if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, path)); err == nil {
		t.Fatal("relative plugin accepted without a working directory")
	}
	c, err := LoadWithDirs(path, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.State.Path != filepath.Join(dir, "state.db") || c.Inbounds[0].Users[0].Password != filepath.Join(dir, "secrets", "user") ||
		c.Panels[0].TokenFile != filepath.Join(dir, "secrets", "token") || c.Route.Sets[0].Path != filepath.Join(dir, "rules", "list") ||
		c.Inbounds[0].Plugin.Path != plugin || c.Panels[0].Plugins["demo"].Path != plugin {
		t.Fatal("working directory was not applied to all relative paths")
	}
	c, err = LoadWithDirs(filepath.Join(dir, path), dir, "data")
	if err != nil || c.State.Path != filepath.Join(dir, "data", "state.db") || c.Inbounds[0].Plugin.Path != plugin {
		t.Fatal(c.State.Path, err)
	}
}

func TestStrictDefaults(t *testing.T) {
	const sample = "inbounds: [{name: a, listen: '127.0.0.1', port: 1, type: snell, version: 6, auth: single-psk, users: [{name: alice, psk-file: test}]}]\n"
	c, err := Decode([]byte(sample), ".")
	if err != nil || c.Route.Strategy != "" || !c.Route.Concurrent || c.Route.BlockBitTorrent || c.Route.Final != "direct" || c.Route.DialTimeout != 5*time.Second || c.State.StoreDNS || c.DNS.Cache.Optimistic.Enabled || c.DNS.Cache.Prefetch {
		t.Fatal(c, err)
	}
	c, err = Decode([]byte(sample+"route: {concurrent-dial: false, block-bittorrent: true}"), ".")
	if err != nil || c.Route.Concurrent || !c.Route.BlockBitTorrent {
		t.Fatal(err)
	}
	for _, suffix := range []string{"reload: true", "dns: {cache: {prefetch: true}}", "dns: {cache: {optimistic: {max-stale: 0s}}}", "dns: {cache: {optimistic: {retry-interval: 30s}}}", "egress: {concurrent_dial: true}", "limits: {max-connections: -1}", "version: 1", "---\nversion: 2", "timeouts: {connect: 0s}", "panels: [{}]"} {
		if _, err := Decode([]byte(sample+suffix), "."); err == nil {
			t.Errorf("accepted %s", suffix)
		}
	}
}

func TestRouteStrategy(t *testing.T) {
	const sample = "inbounds: [{name: local, type: mixed, listen: '127.0.0.1', port: 1080}]\n"
	for _, value := range []string{"prefer-ipv4", "prefer-ipv6", "only-ipv4", "only-ipv6"} {
		c, err := Decode([]byte(sample+"route: {strategy: "+value+"}"), ".")
		if err != nil || string(c.Route.Strategy) != value {
			t.Error(value, c.Route.Strategy, err)
		}
	}
	for _, value := range []string{"auto", "ipv4", "prefer-ipv5", "''", "null"} {
		if _, err := Decode([]byte(sample+"route: {strategy: "+value+"}"), "."); err == nil || !strings.Contains(err.Error(), "route.strategy") {
			t.Errorf("strategy %s: %v", value, err)
		}
	}
}

func TestStoreDNS(t *testing.T) {
	const sample = "dns: {listener: {enabled: true}, servers: ['udp://127.0.0.1:53']}\n"
	for _, input := range []string{"", "false", "true"} {
		raw := sample
		if input != "" {
			raw += "state: {store-dns: " + input + "}"
		}
		c, err := Decode([]byte(raw), ".")
		if err != nil || c.State.StoreDNS != (input == "true") || !c.DNS.Cache.Enabled {
			t.Errorf("%q: %+v %v", input, c.State, err)
		}
	}
	for _, input := range []string{"invalid", "1", "{enabled: true}", "{flush-interval: 5s}", "{max-pending-bytes: 8MiB}"} {
		if _, err := Decode([]byte(sample+"state: {store-dns: "+input+"}"), "."); err == nil {
			t.Errorf("accepted store-dns: %s", input)
		}
	}
	for _, dns := range []string{"{}", "{servers: ['udp://127.0.0.1:53'], cache: {enabled: false}}"} {
		_, err := Decode([]byte("state: {store-dns: true}\ndns: "+dns), ".")
		if err == nil || !strings.Contains(err.Error(), "state.store-dns") {
			t.Errorf("missing store-dns validation for %s: %v", dns, err)
		}
	}
	_, err := Decode([]byte("dns: {listener: {enabled: true}, servers: ['udp://127.0.0.1:53'], cache: {persist: {enabled: false}}}"), ".")
	if err == nil || !strings.Contains(err.Error(), "field persist not found") {
		t.Fatal("obsolete DNS setting was not rejected", err)
	}
}

func TestSamples(t *testing.T) {
	for _, name := range []string{"local", "dns", "xboard", "full"} {
		raw, err := os.ReadFile("../configs/" + name + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Decode(raw, "."); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOptionalPermissions(t *testing.T) {
	for _, mode := range []string{"    nodes: [{id: 1, protocol: shadowsocks}]\n", "    machine-id: 1\n"} {
		for _, item := range []string{"", "    permissions: {ports: [9443]}", "    permissions: {protocols: [shadowsocks]}"} {
			c, err := Decode([]byte(grouped+mode+item), ".")
			if err != nil {
				t.Fatal(err)
			}
			p := c.Panels[0]
			if (len(p.Ports) > 0) != strings.Contains(item, "ports:") || (len(p.Protocols) > 0) != (p.Mode == "node" || strings.Contains(item, "protocols:")) || p.AllowRoutes || p.AllowCustom || len(p.Plugins) != 0 || len(p.RealityTargets) != 0 {
				t.Fatal("unexpected panel permissions")
			}
		}
		for _, ports := range []string{"[0]", "[65536]", "[-1]"} {
			if _, err := Decode([]byte(grouped+mode+"    permissions: {ports: "+ports+"}\n"), "."); err == nil {
				t.Fatal("invalid port accepted", ports)
			}
		}
	}
}

func TestPanelTokenSources(t *testing.T) {
	const panel = `panels:
  - name: ss
    nodes: [{id: 1, protocol: shadowsocks}]
    api:
      version: 2
      url: https://example.org
`
	const shared = `      token: &xboard-token 'test:#shared'
  - name: trojan
    nodes: [{id: 8, protocol: trojan}]
    api:
      version: 2
      url: https://example.org
      token: *xboard-token
`
	c, err := Decode([]byte(panel+shared), "dir")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Panels) != 2 || c.Panels[0].Token != "test:#shared" || c.Panels[1].Token != c.Panels[0].Token {
		t.Fatal("shared token was not decoded")
	}
	raw, err := json.Marshal(c.Panels)
	if err != nil || strings.Contains(string(raw), "test:#shared") {
		t.Fatal("inline token must not be serialized in the snapshot policy")
	}
	for _, value := range []string{"", "token: ''", "token: '  '", `token: "secret\nvalue"`, `token: "secret\u0000value"`, "token: secret\n      token-file: token", "token: " + strings.Repeat("x", 4097)} {
		_, err := Decode([]byte(panel+"      "+value+"\n"), ".")
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid token configuration accepted or disclosed")
		}
	}
}

func TestDNSOptions(t *testing.T) {
	const base = "dns:\n  servers: [udp://127.0.0.1]\n  listener: {enabled: true}\n"
	for _, suffix := range []string{
		"  upstream: {strategy: parallel}",
		"  cache: {max-entries: 65536}",
		"  cache: {prefetch: {enabled: true, domains: [www.example.org]}}",
	} {
		if _, err := Decode([]byte(base+suffix), t.TempDir()); err == nil {
			t.Fatal(suffix)
		}
	}
	cfg, err := Decode([]byte(base), t.TempDir())
	if err != nil || cfg.DNS.Cache.MaxEntries != 65536 || cfg.DNS.Cache.MaxMemory != 64<<20 || cfg.Route.MultiDNSDial {
		t.Fatal("unexpected defaults", err)
	}
	cfg, err = Decode([]byte(base+"  cache: {max-memory: 0MiB}\nroute: {multi-dns-dial: true}"), t.TempDir())
	if err != nil || cfg.DNS.Cache.MaxEntries != 65536 || cfg.DNS.Cache.MaxMemory != 0 || !cfg.Route.MultiDNSDial {
		t.Fatal("invalid settings", err)
	}
}

func TestDNSServerResolvers(t *testing.T) {
	const base = "dns:\n  listener: {enabled: true}\n  servers:\n"
	cfg, err := Decode([]byte(base+`    - udp://127.0.0.1
    - tls://legacy.example
    - address: quic://system.example
    - address: https://custom.example/dns-query
      resolvers:
        - udp://1.1.1.1
        - tls://[2606:4700:4700::1111]
        - https://1.0.0.1/dns-query
    - address: tcp://[::1]:5353
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	servers := cfg.DNS.Servers
	if len(servers) != 5 || servers[1].Address != "tls://legacy.example" || servers[1].Resolvers != nil || servers[2].Resolvers != nil || len(servers[3].Resolvers) != 3 || servers[4].Address != "tcp://[::1]:5353" {
		t.Fatal(servers)
	}
	for _, entry := range []string{
		"{resolvers: [udp://1.1.1.1]}",
		"{address: udp://1.1.1.1, resolvers: [udp://1.0.0.1]}",
		"{address: 'tls://[::1]', resolvers: [udp://1.1.1.1]}",
		"{address: tls://test.example, resolvers: []}",
		"{address: tls://test.example, resolvers: udp://1.1.1.1}",
		"{address: tls://test.example, resolvers: [udp://other.example]}",
		"{address: tls://test.example, resolvers: [udp://1.1.1.1:0]}",
		"{address: tls://test.example, resolvers: [tcp://1.1.1.1/path]}",
		"{address: tls://test.example, resolver: [udp://1.1.1.1]}",
	} {
		if _, err := Decode([]byte(base+"    - "+entry+"\n"), t.TempDir()); err == nil || !strings.Contains(err.Error(), "dns.servers[0]") {
			t.Errorf("%s: %v", entry, err)
		}
	}
}

func TestSimplifiedOptions(t *testing.T) {
	const config = `state: {store-dns: true}
dns:
  servers: [udp://127.0.0.1:53]
  cache: {prefetch: true, optimistic: {enabled: true, max-stale: 1m}}
panels:
  - name: machine
    api: {url: https://example.org, token: test}
    machine-id: 1
  - name: legacy
    api: {version: 1, url: https://example.org, token: test}
    nodes: [{id: 1, protocol: trojan}]
outbounds:
  - name: local
    bind-address: 127.0.0.1
inbounds:
  - {name: hy, type: hysteria2, listen: "::", port: 443, password: test, obfs: {password-file: obfs}}
  - {name: tu, type: tuic, listen: "::", port: 444, uuid: test, password: test, transport: {max-stream-receive-window: 2MiB, max-connection-receive-window: 8MiB}}
`
	c, err := Decode([]byte(config), "root")
	if err != nil {
		t.Fatal(err)
	}
	if !c.State.StoreDNS || !c.DNS.Cache.Prefetch || c.DNS.Cache.Optimistic.MaxStale != time.Minute {
		t.Fatal("incorrect cache options")
	}
	p := c.Panels[0]
	if p.Type != "xboard" || p.Version != 2 || p.Retry != (PanelRetry{2 * time.Second, 2 * time.Minute, 0.2}) || c.Panels[1].Version != 1 || c.Outbounds[0].Type != "direct" {
		t.Fatal("incorrect panel or outbound defaults")
	}
	h, u := c.Inbounds[0], c.Inbounds[1]
	if h.Transport != "quic" || h.Obfs != "salamander" || h.ObfsPassword != filepath.Join("root", "obfs") || u.Version != 5 || u.Transport != "quic" || u.QUIC.StreamWindow != 2<<20 || u.QUIC.ConnWindow != 8<<20 {
		t.Fatal("incorrect QUIC defaults")
	}
}

func TestRemovedOptions(t *testing.T) {
	const panel = "panels: [{name: main, api: {url: https://example.org, token: test}, machine-id: 1, "
	const inbound = "inbounds: [{name: local, listen: '::', port: 443, "
	for _, tc := range []struct{ raw, field string }{
		{"limits: {max-handshakes: 128}", "limits.max-handshakes"},
		{"limits: {buffers: {tcp-relay: 96MiB}}", "limits.buffers"},
		{"timeouts: {half-close: 30s}", "timeouts.half-close"},
		{"timeouts: {shutdown: 15s}", "timeouts.shutdown"},
		{"dns: {cache: {max-entries: 65536}}", "dns.cache.max-entries"},
		{inbound + "type: tuic, transport: {max-streams: 128}}]", "inbounds[0].transport.max-streams"},
		{inbound + "type: hysteria2, transport: {max-idle-timeout: 30s}}]", "inbounds[0].transport.max-idle-timeout"},
		{"state: {traffic-checkpoint-interval: 5s}", "state.traffic-checkpoint-interval"},
		{"dns: {cache: {prefetch: {enabled: true}}}", "dns.cache.prefetch"},
		{"dns: {cache: {optimistic: {retry-interval: 30s}}}", "dns.cache.optimistic.retry-interval"},
		{"outbounds: [{type: direct}]", "outbounds[0].type"},
		{panel + "type: xboard}]", "panels[0].type"},
		{panel + "sync: {mode: notify}}]", "panels[0].sync.mode"},
		{panel + "sync: {mode: auto}}]", "panels[0].sync.mode"},
		{panel + "sync: {mode: delta}}]", "panels[0].sync.mode"},
		{panel + "sync: {mode: poll}}]", "panels[0].sync.mode"},
		{panel + "sync: {reconnect: {initial-delay: 2s}}}]", "panels[0].sync.reconnect"},
		{panel + "permissions: {plugins: {demo: {name: demo}}}}]", "panels[0].permissions.plugins.demo.name"},
		{strings.Replace(panel, "api: {", "api: {version: 0, ", 1) + "}]", "panels[0].api.version"},
		{inbound + "type: hysteria2, transport: {type: ''}}]", "inbounds[0].transport.type"},
		{inbound + "type: hysteria2, obfs: {type: '', password-file: obfs}}]", "inbounds[0].obfs.type"},
		{inbound + "type: tuic, version: 5}]", "inbounds[0].version"},
		{inbound + "type: tuic, transport: {type: quic}}]", "inbounds[0].transport.type"},
		{inbound + "type: hysteria2, obfs: {type: salamander, password-file: obfs}}]", "inbounds[0].obfs.type"},
		{inbound + "type: hysteria2, obfs: {}}]", "inbounds[0].obfs.password-file"},
		{inbound + "type: vless, multiplex: {protocol: smux}}]", "inbounds[0].multiplex.protocol"},
		{inbound + "type: shadowsocks, key-file: key}]", "inbounds[0].key-file"},
	} {
		if _, err := Decode([]byte(tc.raw), "."); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: %v", tc.field, err)
		}
	}
}

func TestResourceBudgets(t *testing.T) {
	for _, tc := range []struct {
		connections, streams, udp, handshakes int
		tcp, idle, queue                      Size
	}{
		{1, 1, 1, 32, 4 << 20, 2 << 20, 2 << 20},
		{256, 128, 128, 32, 32 << 20, (32 << 20) / 6, 2 << 20},
		{500, 512, 256, 32, 40 << 20, (40 << 20) / 6, 2 << 20},
		{513, 513, 257, 48, 44 << 20, (44 << 20) / 6, 3 << 20},
		{1000, 2000, 1000, 64, 64 << 20, (64 << 20) / 6, 8 << 20},
		{2000, 4000, 2000, 128, 96 << 20, 16 << 20, 16 << 20},
		{8000, 8000, 8000, 512, 188 << 20, (188 << 20) / 6, 63 << 20},
		{1000000, 1000000, 1000000, 512, 16 << 30, 64 << 20, 128 << 20},
	} {
		raw := fmt.Sprintf("limits: {max-connections: %d, max-streams: %d, max-udp-sessions: %d, max-users-per-node: 75000}", tc.connections, tc.streams, tc.udp)
		c, err := Decode([]byte(logBase+raw), ".")
		if err != nil {
			t.Fatal(err)
		}
		l := c.Limits
		if l.Handshakes != tc.handshakes || l.Buffers.TCP != tc.tcp || l.Buffers.Idle != tc.idle || l.Buffers.Queue != tc.queue || l.Users != 75000 || l.Buffers.TCP < Size(tc.streams)*(16<<10) {
			t.Errorf("%s: %+v", raw, l)
		}
	}
	c, err := Decode([]byte(logBase), ".")
	if err != nil || c.Limits.Handshakes != 128 || c.Limits.Buffers.TCP != 96<<20 || c.Limits.Buffers.Idle != 16<<20 || c.Limits.Buffers.Queue != 16<<20 || c.Timeouts.HalfClose != 30*time.Second || c.Timeouts.Shutdown != 15*time.Second {
		t.Fatal(c.Limits, c.Timeouts, err)
	}
	for _, raw := range []string{"max-streams: 0", "max-streams: 1000001", "max-udp-sessions: -1", "max-connections: 1000001"} {
		if _, err = Decode([]byte(logBase+"limits: {"+raw+"}"), "."); err == nil {
			t.Error("accepted", raw)
		}
	}
}

func TestDNSBudget(t *testing.T) {
	for _, tc := range []struct {
		budget  string
		entries int
	}{
		{"1KiB", 1}, {"8MiB", 8192}, {"128MiB", 131072}, {"1GiB", 1048576}, {"0MiB", 65536},
	} {
		raw := "dns: {listener: {enabled: true}, servers: [udp://127.0.0.1], cache: {max-memory: " + tc.budget + "}}"
		c, err := Decode([]byte(raw), ".")
		if err != nil || c.DNS.Cache.MaxEntries != tc.entries {
			t.Errorf("%s: %d %v", tc.budget, c.DNS.Cache.MaxEntries, err)
		}
	}
}
