package option

import (
	"encoding/json"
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
    users: [{name: alice, key-file: secrets/user}]
    plugin: {name: demo, path: plugin}
panels:
  - name: panel
    type: xboard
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
	if c.State.Path != filepath.Join(dir, "state.db") || c.Inbounds[0].Users[0].Key != filepath.Join(dir, "secrets", "user") ||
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
	if err != nil || c.Route.Strategy != "" || !c.Route.Concurrent || c.Route.BlockBitTorrent || c.Route.Final != "direct" || c.Route.DialTimeout != 5*time.Second || c.State.StoreDNS.Enabled || c.DNS.Cache.Optimistic.Enabled || c.DNS.Cache.Prefetch.Enabled {
		t.Fatal(c, err)
	}
	c, err = Decode([]byte(sample+"route: {concurrent-dial: false, block-bittorrent: true}"), ".")
	if err != nil || c.Route.Concurrent || !c.Route.BlockBitTorrent {
		t.Fatal(err)
	}
	for _, suffix := range []string{"reload: true", "dns: {cache: {prefetch: {enabled: true}}}", "dns: {cache: {optimistic: {max-stale: 0s}}}", "dns: {cache: {prefetch: {remaining-ttl-ratio: .nan}}}", "egress: {concurrent_dial: true}", "limits: {max-connections: -1}", "version: 1", "---\nversion: 2", "timeouts: {connect: 0s}", "panels: [{}]"} {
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
	for _, item := range []struct {
		input   string
		enabled bool
		flush   time.Duration
		pending Size
	}{
		{"", false, 5 * time.Second, 8 << 20},
		{"false", false, 5 * time.Second, 8 << 20},
		{"true", true, 5 * time.Second, 8 << 20},
		{"{enabled: true, flush-interval: 50ms}", true, 50 * time.Millisecond, 8 << 20},
		{"{max-pending-bytes: 64KiB}", false, 5 * time.Second, 64 << 10},
	} {
		raw := sample
		if item.input != "" {
			raw += "state: {store-dns: " + item.input + "}"
		}
		c, err := Decode([]byte(raw), ".")
		if err != nil || c.State.StoreDNS != (DNSStore{Enabled: item.enabled, Flush: item.flush, Pending: item.pending}) || !c.DNS.Cache.Enabled {
			t.Errorf("%q: %+v %v", item.input, c.State, err)
		}
	}
	for _, input := range []string{"invalid", "1", "{enable: true}", "{flush-interval: 0s}", "{flush-interval: 25h}", "{max-pending-bytes: 0KiB}", "{max-pending-bytes: 2GiB}"} {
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
    type: xboard
    nodes: [{id: 1, protocol: shadowsocks}]
    api:
      version: 2
      url: https://example.org
`
	const shared = `      token: &xboard-token 'test:#shared'
  - name: trojan
    type: xboard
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
		"  cache: {max-entries: -1}",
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
	cfg, err = Decode([]byte(base+"  cache: {max-entries: 0, max-memory: 0MiB}\nroute: {multi-dns-dial: true}"), t.TempDir())
	if err != nil || cfg.DNS.Cache.MaxEntries != 0 || cfg.DNS.Cache.MaxMemory != 0 || !cfg.Route.MultiDNSDial {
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
