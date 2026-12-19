package route

import (
	"mio/config"
	"net/netip"
	"testing"
)

func TestCompiledMatchers(t *testing.T) {
	var c config.Config
	c.Route.Final = "direct"
	c.Route.Rules = []config.Rule{
		{Domain: []string{"Mail.TEST."}, Action: "reject"},
		{Suffix: []string{"App.TEST."}, Action: "reject"},
		{Keyword: []string{"VIdEO"}, Action: "reject"},
	}
	table, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if c.Route.Rules[0].Domain[0] != "Mail.TEST." || c.Route.Rules[1].Suffix[0] != "App.TEST." || c.Route.Rules[2].Keyword[0] != "VIdEO" {
		t.Fatal("compilation modified config")
	}
	for _, d := range []string{"MAIL.test", "app.test", "a.APP.test.", "videos.test"} {
		if table.Decide(Query{Domain: d}) != "reject" {
			t.Error(d)
		}
	}
	for _, d := range []string{"notapp.test", "mail.test.net", "a.mail.test", "app"} {
		if table.Decide(Query{Domain: d}) != "direct" {
			t.Error(d)
		}
	}
}

func TestDestinationRules(t *testing.T) {
	for _, final := range []string{"direct", "reject"} {
		var c config.Config
		c.Route.Final = final
		for _, addr := range []string{"1.1.1.1", "192.168.10.3", "::ffff:10.1.2.3", "127.0.0.1", "::1", "100.101.102.103", "fd7a:115c:a1e0::2"} {
			ip := netip.MustParseAddr(addr)
			cidr := []netip.Prefix{netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())}
			c.Route.Rules = []config.Rule{
				{IP: cidr, User: []int64{1001}, Port: []uint16{443}, Network: "tcp", Action: "direct"},
				{IP: cidr, Port: []uint16{443}, Action: "reject"},
			}
			table, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			for _, domain := range []string{"", "node.example"} {
				q := Query{Domain: domain, IP: ip, Network: "tcp", User: 1001, Port: 443}
				if table.Decide(q) != "direct" {
					t.Fatal("first match", q)
				}
				q.User = 1002
				if table.Decide(q) != "reject" {
					t.Fatal("explicit reject", q)
				}
				q.Port = 80
				if table.Decide(q) != final {
					t.Fatal("unexpected final", q, final)
				}
			}
		}
	}
	var c config.Config
	c.Route.Final = "direct"
	table, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "169.254.1.1", "fe80::1", "2001:db8::1%eth0"} {
		if table.Decide(Query{IP: netip.MustParseAddr(addr)}) != "reject" {
			t.Error(addr)
		}
	}
}

func TestRules(t *testing.T) {
	var c config.Config
	c.Route.Final = "direct"
	c.Route.Rules = []config.Rule{
		{Domain: []string{"ok.example.org"}, Action: "direct"},
		{Suffix: []string{"example.org"}, Action: "reject"},
		{Port: []uint16{25}, Network: "tcp", Action: "reject"},
		{IP: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Action: "reject"},
	}
	r, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []Query{{Domain: "A.EXAMPLE.org."}, {Domain: "x.com", Network: "tcp", Port: 25}, {IP: netip.MustParseAddr("203.0.113.8")}} {
		if r.Decide(q) != "reject" {
			t.Error(q)
		}
	}
	for _, q := range []Query{{Domain: "ok.example.org", IP: netip.MustParseAddr("::ffff:10.0.0.1")}, {Domain: "ok.example.org"}, {Domain: "notexample.org", IP: netip.MustParseAddr("192.0.2.1")}, {Domain: "x.com"}} {
		if r.Decide(q) == "reject" {
			t.Error(q)
		}
	}
}
