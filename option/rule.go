package option

import "net/netip"

type Rule struct {
	Sets     []string       `yaml:"rule-set"`
	Domain   []string       `yaml:"domain"`
	Suffix   []string       `yaml:"domain-suffix"`
	Keyword  []string       `yaml:"domain-keyword"`
	Regex    []string       `yaml:"domain-regex"`
	IP       []netip.Prefix `yaml:"ip-cidr"`
	Source   []netip.Prefix `yaml:"source-ip-cidr"`
	Port     []uint16       `yaml:"port"`
	Inbound  string         `yaml:"inbound"`
	Protocol string         `yaml:"protocol"`
	User     []UserRef      `yaml:"user"`
	Network  string         `yaml:"network"`
	Action   string         `yaml:"action"`
	Outbound string         `yaml:"outbound"`
}
