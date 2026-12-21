package option

import "time"

type TLS struct {
	ECH      []byte    `yaml:"-"`
	ECHFile  string    `yaml:"ech-key-file"`
	RenewAt  time.Time `yaml:"-"`
	Agree    bool      `yaml:"agree-terms"`
	HTTPPort uint16    `yaml:"http-port"`
	DNSZone  string    `yaml:"dns-zone"`
	DNSToken string    `yaml:"dns-token-file"`
	Allowed  []string  `yaml:"allowed-cert-modes"`
	Domains  []string  `yaml:"allowed-domains"`
	Cert     []byte    `yaml:"-"`
	Key      []byte    `yaml:"-"`
	CertFile string    `yaml:"cert-file"`
	KeyFile  string    `yaml:"key-file"`
}
