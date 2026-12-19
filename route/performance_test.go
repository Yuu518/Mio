package route

import (
	"fmt"
	"net/netip"
	"testing"

	"mio/config"
)

func BenchmarkRuleScan(b *testing.B) {
	var cfg config.Config
	cfg.Route.Final = "direct"
	for i := range 64 {
		cfg.Route.Rules = append(cfg.Route.Rules, config.Rule{Suffix: []string{fmt.Sprintf("suffix%d.Example.", i)}, Action: "reject"})
	}
	t, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	q := Query{Domain: "host.example", IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Network: "udp"}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if t.Decide(q) != "direct" {
			b.Fatal("unexpected route")
		}
	}
}
