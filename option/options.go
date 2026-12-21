package option

import "time"

type Options struct {
	Log   Log `yaml:"log"`
	State struct {
		Path       string        `yaml:"path"`
		StoreDNS   bool          `yaml:"store-dns"`
		Checkpoint time.Duration `yaml:"-"`
	} `yaml:"state"`
	Limits   Limits `yaml:"limits"`
	Timeouts struct {
		Handshake time.Duration `yaml:"handshake"`
		Idle      time.Duration `yaml:"tcp-idle"`
		UDP       time.Duration `yaml:"udp-idle"`
		HalfClose time.Duration `yaml:"-"`
		Shutdown  time.Duration `yaml:"-"`
	} `yaml:"timeouts"`
	DNS   DNS `yaml:"dns"`
	Route struct {
		Strategy        DialStrategy  `yaml:"strategy"`
		MultiDNSDial    bool          `yaml:"multi-dns-dial"`
		Concurrent      bool          `yaml:"concurrent-dial"`
		BlockBitTorrent bool          `yaml:"block-bittorrent"`
		DialTimeout     time.Duration `yaml:"dial-timeout"`
		Sets            []RuleSet     `yaml:"rule-sets"`
		Rules           []Rule        `yaml:"rules"`
		Final           string        `yaml:"final"`
	} `yaml:"route"`
	Outbounds []Outbound `yaml:"outbounds"`
	Inbounds  []Inbound  `yaml:"-"`
	Panels    []Panel    `yaml:"-"`
}

type fileConfig struct {
	*Options `yaml:",inline"`
	Panels   []panelOptions   `yaml:"panels"`
	Inbounds []inboundOptions `yaml:"inbounds"`
}
