package option

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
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

type DNSServer struct {
	Address   string   `yaml:"address"`
	Resolvers []string `yaml:"resolvers"`
}

func (s *DNSServer) UnmarshalText(text []byte) error {
	*s = DNSServer{Address: string(text)}
	return nil
}

func ParseDNSAddress(s string) (*url.URL, string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, "", errors.New("invalid DNS server")
	}
	port, ok := map[string]string{"udp": "53", "tcp": "53", "tls": "853", "https": "443", "h3": "443", "quic": "853"}[u.Scheme]
	if !ok {
		return nil, "", fmt.Errorf("unsupported DNS scheme %q", u.Scheme)
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return nil, "", errors.New("invalid DNS port")
		}
		port = u.Port()
	}
	if u.Scheme != "https" && u.Scheme != "h3" && (u.Path != "" || u.RawQuery != "") {
		return nil, "", errors.New("unexpected DNS server path")
	}
	return u, net.JoinHostPort(u.Hostname(), port), nil
}

func (s DNSServer) Validate() error {
	if s.Address == "" {
		return errors.New("address is required")
	}
	u, _, err := ParseDNSAddress(s.Address)
	if err != nil {
		return err
	}
	if s.Resolvers == nil {
		return nil
	}
	if len(s.Resolvers) == 0 {
		return errors.New("resolvers must not be empty")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return errors.New("resolvers require a domain in address")
	}
	for i, server := range s.Resolvers {
		v, _, err := ParseDNSAddress(server)
		if err != nil {
			return fmt.Errorf("resolvers[%d]: %w", i, err)
		}
		if _, err := netip.ParseAddr(v.Hostname()); err != nil {
			return fmt.Errorf("resolvers[%d]: expected an IP address in the DNS URL", i)
		}
	}
	return nil
}

type DNS struct {
	Servers []DNSServer   `yaml:"servers"`
	Timeout time.Duration `yaml:"query-timeout"`
	Cache   struct {
		MaxEntries  int           `yaml:"max-entries"`
		MaxMemory   Size          `yaml:"max-memory"`
		Enabled     bool          `yaml:"enabled"`
		NegativeTTL time.Duration `yaml:"negative-ttl-max"`
		Prefetch    struct {
			Enabled bool          `yaml:"enabled"`
			Ratio   float64       `yaml:"remaining-ttl-ratio"`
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
