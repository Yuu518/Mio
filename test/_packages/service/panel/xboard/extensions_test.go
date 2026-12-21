package xboard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/common/kv"
	"mio/option"
	"mio/route/rule"
	"mio/test/testutil"
)

func TestExtendedNodeMapping(t *testing.T) {
	p := fixturePanel(t, nil)
	p.Protocols = []string{"vless", "trojan", "vmess", "shadowsocks"}
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	parse := func(raw string) (option.Inbound, error) {
		var n nodeConfig
		if err := json.Unmarshal([]byte(`{"server_port":4000,"listen_ip":"127.0.0.1",`+raw+"}"), &n); err != nil {
			t.Fatal(err)
		}
		return c.inbound(Member{ID: 7, Type: n.Protocol}, n)
	}
	for _, kind := range []string{"trojan", "vless"} {
		raw := `"protocol":"` + kind + `","tls":2,"tls_settings":{"server_name":"example.com","server_port":"443","short_id":"abcd","public_key":"pub","private_key":"priv"}`
		c.Panel.RealityTargets = nil
		if _, err := parse(raw); err == nil {
			t.Fatal("unapproved REALITY endpoint accepted")
		}
		c.Panel.RealityTargets = []string{"example.com:443"}
		in, err := parse(raw)
		if err != nil || in.TLS != nil || in.Reality == nil || in.Reality.Key != "priv" || in.Reality.ShortID != "abcd" || in.Reality.Target != "example.com:443" {
			t.Fatal(kind, err)
		}
	}
	in, err := parse(`"protocol":"vless","decryption":"encrypted","network":"xhttp","networkSettings":{"path":"/split","host":"example.org","mode":"stream-up","extra":{"noSSEHeader":true,"xPaddingBytes":"100-200"}}`)
	if err != nil || in.Decryption != "encrypted" || in.XHTTP.Mode != "stream-up" || in.Transport != "xhttp" || !in.XHTTP.NoSSE || in.Path != "/split" || in.XHTTP.Padding != "100-200" {
		t.Fatal("XHTTP", err)
	}
	in, err = parse(`"protocol":"vmess","network":"kcp","networkSettings":{"mtu":1234,"tti":30,"seed":"seed","header":{"type":"srtp"}}`)
	if err != nil || in.KCP.MTU != 1234 || in.KCP.Header.Type != "srtp" || in.Transport != "mkcp" {
		t.Fatal("mKCP", err)
	}
	in, err = parse(`"protocol":"shadowsocks","plugin":"v2ray-plugin","plugin_opts":"mode=websocket;path=/test;host=example.org;mux=0"`)
	if err != nil || in.Transport != "ws" || in.Path != "/test" || in.Host != "example.org" {
		t.Fatal("plugin", err)
	}
	raw := `"protocol":"shadowsocks","plugin":"obfs","plugin_opts":"obfs=tls"`
	if _, err = parse(raw); err == nil {
		t.Fatal("unapproved plugin")
	}
	c.Panel.Plugins = map[string]option.Plugin{"obfs": {Path: "/usr/bin/obfs-server", Options: "obfs=http"}}
	if _, err = parse(raw); err == nil {
		t.Fatal("unapproved options")
	}
	c.Panel.Plugins["obfs"] = option.Plugin{Path: "/usr/bin/obfs-server", Options: "obfs=tls"}
	if in, err = parse(raw); err != nil || in.Plugin == nil || in.Plugin.Name != "obfs" {
		t.Fatal("authorized plugin", err)
	}
}

func TestCustomOutbounds(t *testing.T) {
	c := &Client{}
	var n nodeConfig
	if err := json.Unmarshal([]byte(`{"custom_outbounds":[{"tag":"p","protocol":"socks","settings":{"servers":[{"address":"example.org","port":1080,"users":[{"user":"a","pass":"b"}]}]}},{"tag":"via","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":8443,"users":[{"id":"`+uid+`","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}},{"tag":"deny","protocol":"blackhole"}],"custom_routes":[{"outboundTag":"p","domain":["full:a.example","full:b.example"]},{"outboundTag":"deny","domain":["full:c.example","full:d.example"]},{"outboundTag":"via","port":"443"}]}`), &n); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := c.routes(n); err == nil {
		t.Fatal("custom outbounds enabled by default")
	}
	c.Panel.AllowCustom = true
	rules, outs, _, err := c.routes(n)
	if err != nil {
		t.Fatal(err)
	}
	var cfg option.Options
	cfg.Route.Final = "direct"
	base, err := rule.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	table, err := base.With(rules, outs)
	if err != nil {
		t.Fatal(err)
	}
	for host, expected := range map[string]string{"b.example": "p", "d.example": "reject", "e.example": "via"} {
		if table.Decide(rule.Query{Domain: host, Port: 443}) != expected {
			t.Fatal(host)
		}
	}
	if table.Proxy("p").Proxy.Password != "b" || !table.Proxy("via").Proxy.TLS || table.Proxy("via").Proxy.ServerName != "example.com" {
		t.Fatal("lost proxy settings")
	}
	for _, bad := range []string{`"protocol":"unknown"`, `"protocol":"http","settings":{"servers":[]}`, `"protocol":"socks","settings":{"servers":[{"address":"example.org","port":443}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}`} {
		n.Outbounds = []json.RawMessage{[]byte(`{"tag":"p",` + bad + "}")}
		n.CustomRoutes = nil
		if _, _, _, err := c.routes(n); err == nil {
			t.Fatal("unsupported outbound accepted")
		}
	}
}

func TestDefaultSnapshotRotationAndOptOut(t *testing.T) {
	p := fixturePanel(t, nil)
	db, err := kv.Open(filepath.Join(testutil.Dir(t), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a, err := c.Archive(db)
	if err != nil || a == nil {
		t.Fatal(err)
	}
	data := map[int64]Saved{7: {Snapshot: &Snapshot{Member: Member{7, "snell"}}, Updated: time.Now().Add(-30 * 24 * time.Hour)}}
	if err = a.Save(data); err != nil {
		t.Fatal(err)
	}
	if items, err := a.Load(0); err != nil || len(items) != 1 {
		t.Fatal("unexpected TTL", err)
	}
	if err = os.WriteFile(p.TokenFile, []byte("changed-token"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := c.RefreshArchive(a)
	if err != nil || b == a {
		t.Fatal(err)
	}
	if _, err = b.Load(0); err == nil {
		t.Fatal("old snapshot unlocked")
	}
	if err = b.Save(data); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Load(0); err == nil {
		t.Fatal("new snapshot unlocked with previous key")
	}
	c.Panel.Snapshot.Enabled = new(false)
	if opt, err := c.Archive(db); err != nil || opt != nil {
		t.Fatal(err)
	}
	if items, err := b.Load(0); err != nil || len(items) != 0 {
		t.Fatal("snapshot retained after opt-out")
	}
}

func TestMachinePermissions(t *testing.T) {
	p := fixturePanel(t, nil)
	p.Mode, p.MachineID, p.NodeID, p.Protocol = "machine", 1, 0, ""
	p.Protocols, p.Ports = nil, nil
	c, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var n nodeConfig
	if err := json.Unmarshal([]byte(`{"protocol":"snell","version":6,"listen_ip":"127.0.0.1","server_port":9443,"multi_user_authentication":"psk"}`), &n); err != nil {
		t.Fatal(err)
	}
	m := Member{ID: 1, Type: "snell"}
	if _, err := c.inbound(m, n); err != nil {
		t.Fatal(err)
	}
	c.Panel.Ports = []uint16{443}
	if _, err := c.inbound(m, n); err == nil {
		t.Fatal("accepted disallowed port")
	}
	c.Panel.Ports = nil
	c.Panel.Protocols = []string{"shadowsocks"}
	if _, err := c.inbound(m, n); err == nil {
		t.Fatal("accepted disallowed protocol")
	}
	c.Panel.Protocols = nil
	m.Type, n.Protocol = "unknown", "unknown"
	if _, err := c.inbound(m, n); err == nil {
		t.Fatal("accepted unsupported protocol")
	}
}
