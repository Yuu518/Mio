package option

import "net/netip"

type Proxy struct {
	Host                                   string
	Port                                   uint16
	TLS                                    bool
	ServerName, Username, Password, Method string
}

type Outbound struct {
	Proxy Proxy      `yaml:"-"`
	Name  string     `yaml:"name"`
	Type  string     `yaml:"type"`
	Bind  netip.Addr `yaml:"bind-address"`
}
