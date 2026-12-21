package option

import (
	"errors"
	"time"
)

type DNSStore struct {
	Enabled bool          `yaml:"enabled"`
	Flush   time.Duration `yaml:"flush-interval"`
	Pending Size          `yaml:"max-pending-bytes"`
}

func (s *DNSStore) UnmarshalText(text []byte) error {
	switch string(text) {
	case "true":
		s.Enabled = true
	case "false":
		s.Enabled = false
	default:
		return errors.New("state.store-dns expects true, false or a mapping")
	}
	return nil
}

type DNS struct {
	Servers []string      `yaml:"servers"`
	Timeout time.Duration `yaml:"query-timeout"`
	Cache   struct {
		Enabled     bool          `yaml:"enabled"`
		NegativeTTL time.Duration `yaml:"negative-ttl-max"`
		Prefetch    struct {
			Enabled bool          `yaml:"enabled"`
			Ratio   float64       `yaml:"remaining-ttl-ratio"`
			Domains []string      `yaml:"domains"`
			Jitter  time.Duration `yaml:"jitter"`
			Retry   time.Duration `yaml:"retry-interval"`
		} `yaml:"prefetch"`
		Optimistic struct {
			Enabled  bool          `yaml:"enabled"`
			MaxStale time.Duration `yaml:"max-stale"`
			Retry    time.Duration `yaml:"retry-interval"`
		} `yaml:"optimistic"`
	} `yaml:"cache"`
	Listener struct {
		Enabled bool     `yaml:"enabled"`
		Listen  string   `yaml:"listen"`
		Network []string `yaml:"network"`
	} `yaml:"listener"`
}
