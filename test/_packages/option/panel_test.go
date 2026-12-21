package option

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const grouped = `panels:
  - name: main
    api:
      version: 2
      url: https://example.org
      token: test-group-token
    sync: {pull-interval: 30s, max-stale: 2h}
    user-policy: {enforce-device-limit: true}
    snapshot: {enabled: true}
`

func TestPanelNodes(t *testing.T) {
	c, err := Decode([]byte(grouped+`    nodes:
      - {id: 1, protocol: shadowsocks, name: ss2022-1}
      - {id: 2, protocol: snell}
      - {id: 3, protocol: vmess, enabled: false}
      - id: 8
        protocol: trojan
        tls: {cert-file: certs/example.pem, key-file: certs/example.key}
`), "dir")
	if err != nil || len(c.Panels) != 3 {
		t.Fatal(len(c.Panels), err)
	}
	for i, p := range c.Panels {
		if p.Name != []string{"ss2022-1", "main-2", "main-8"}[i] || p.Group != "main" || p.NodeID != []int64{1, 2, 8}[i] || p.Mode != "node" {
			t.Fatalf("invalid identity at index %d", i)
		}
		if p.URL != "https://example.org" || p.Token != "test-group-token" || p.Pull != 30*time.Second || p.MaxStale != 2*time.Hour || p.AutoPull || p.DeviceLimit == nil || !*p.DeviceLimit || p.Snapshot.Enabled == nil || !*p.Snapshot.Enabled {
			t.Fatal("shared settings missing")
		}
		if len(p.Protocols) != 1 || p.Protocols[0] != p.Protocol || p.Protocol != []string{"shadowsocks", "snell", "trojan"}[i] {
			t.Fatal("incorrect node protocol")
		}
		raw, err := json.Marshal(p)
		if err != nil || strings.Contains(string(raw), "test-group-token") || strings.Contains(string(raw), `"Nodes"`) || strings.Contains(string(raw), `"Group"`) {
			t.Fatal("group details leaked into the snapshot policy")
		}
	}
	if c.Panels[0].TLS != nil || c.Panels[1].TLS != nil || c.Panels[2].TLS == nil || c.Panels[2].TLS.KeyFile != filepath.Join("dir", "certs", "example.key") {
		t.Fatal("TLS configuration leaked between nodes")
	}
}

func TestPanelNodesInheritPaths(t *testing.T) {
	raw := strings.Replace(grouped, "token: test-group-token", "token-file: secrets/key", 1)
	c, err := decode([]byte(raw+`    node-tls: {cert-file: cert.pem, key-file: priv.key}
    permissions:
      plugins: {example: {path: example-plugin}}
    nodes: [{id: 1, protocol: trojan}, {id: 2, protocol: trojan}]
`), "root", "", true)
	if err != nil || len(c.Panels) != 2 {
		t.Fatal(err)
	}
	for _, p := range c.Panels {
		if p.TokenFile != filepath.Join("root", "secrets", "key") || p.TLS == nil || p.TLS.CertFile != filepath.Join("root", "cert.pem") || p.Plugins["example"].Path != filepath.Join("root", "example-plugin") {
			t.Fatal("shared paths resolved incorrectly")
		}
	}
}

func TestInvalidPanelNodes(t *testing.T) {
	const nodes = "nodes: [{id: 2, protocol: snell}]"
	for _, item := range []string{
		"nodes: []",
		"machine-id: 7\n    " + nodes,
		"node-id: 2\n    " + nodes,
		"protocol: snell\n    " + nodes,
		"permissions: {protocols: [trojan]}\n    " + nodes,
		"nodes: [{id: 2}]",
		"nodes: [{id: 0, protocol: snell}]",
		"nodes: [{id: 1, node-id: 2, protocol: snell}]",
		"nodes: [{id: 2, protocol: snell}, {id: 2, protocol: trojan}]",
		"nodes: [{id: 2, protocol: snell, name: same}, {id: 3, protocol: trojan, name: same}]",
		"nodes: [{id: 2, protocol: snell, token: second}]",
		"nodes: [{id: 2, protocol: snell, enabled: false}]",
	} {
		if _, err := Decode([]byte(grouped+"    "+item+"\n"), "."); err == nil {
			t.Errorf("accepted %s", item)
		}
	}
}

func TestUnixListeners(t *testing.T) {
	dir := t.TempDir()
	c, err := Decode([]byte(grouped+`    nodes:
      - {id: 1, protocol: shadowsocks}
      - {id: 2, protocol: snell}
      - {id: 8, protocol: trojan, listen-unix: 8.sock, use-panel-port: true}
      - {id: 9, protocol: vmess, listen-unix: 9.sock}
`), dir)
	if err != nil || len(c.Panels) != 4 {
		t.Fatal(err)
	}
	for _, p := range c.Panels[:2] {
		b, err := json.Marshal(p)
		if err != nil || p.ListenUnix != "" || p.ListenPort != nil || strings.Contains(string(b), "ListenUnix") || strings.Contains(string(b), "ListenPort") {
			t.Fatal("changed port-only configuration or cache policy")
		}
	}
	a, b := c.Panels[2], c.Panels[3]
	if a.ListenUnix != filepath.Join(dir, "8.sock") || a.ListenPort == nil || !*a.ListenPort || b.ListenUnix != filepath.Join(dir, "9.sock") || b.ListenPort != nil {
		t.Fatal("unexpected listener settings")
	}
	c, err = Decode([]byte(grouped+"    nodes: [{id: 8, protocol: trojan, listen-unix: 8.sock, use-panel-port: false}]\n"), dir)
	if err != nil || c.Panels[0].ListenUnix != a.ListenUnix || c.Panels[0].ListenPort == nil || *c.Panels[0].ListenPort {
		t.Fatal("single node", err)
	}
}

func TestInvalidUnixListeners(t *testing.T) {
	for _, item := range []string{
		"nodes: [{id: 1, protocol: shadowsocks, listen-unix: a.sock}]",
		"nodes: [{id: 2, protocol: snell, listen-unix: a.sock}]",
		"nodes: [{id: 3, protocol: vless, listen-unix: a.sock}]",
		"nodes: [{id: 8, protocol: trojan, use-panel-port: false}]",
		"nodes: [{id: 8, protocol: trojan, listen-unix: a.sock}, {id: 9, protocol: vmess, listen-unix: ./a.sock}]",
		"nodes: [{id: 8, protocol: trojan, listen-unix: state.db}]",
		"nodes: [{id: 8, protocol: trojan, listen-unix: dir/}]",
		"nodes: [{id: 8, protocol: trojan, listen-unix: " + strings.Repeat("a", 108) + "}]",
		"listen-unix: a.sock\n    nodes: [{id: 8, protocol: trojan}]",
		"machine-id: 7\n    permissions: {protocols: [trojan]}\n    listen-unix: a.sock",
	} {
		if _, err := Decode([]byte(grouped+"    "+item+"\n"), "."); err == nil {
			t.Errorf("accepted %s", item)
		}
	}
}
