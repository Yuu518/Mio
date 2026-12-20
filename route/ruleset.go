package route

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"mio/adapter/yaml"
	"mio/config"
)

type result uint8

const (
	no result = iota
	pending
	yes
	missing
)

func (r *rule) match(q Query, setName *string) result {
	if !r.matches(q) {
		return no
	}
	needIP := len(r.IP) > 0 && !q.IP.IsValid()
	if !needIP && !contains(r.IP, q.IP) {
		return no
	}
	if len(r.sets) > 0 {
		match := no
		for _, source := range r.sets {
			set := source.current.Load()
			if set == nil {
				return missing
			}
			match = max(match, set.match(q))
			if match == yes {
				if setName != nil {
					*setName = source.cfg.Name
				}
				break
			}
		}
		if match != yes {
			return match
		}
	}
	if needIP {
		return pending
	}
	return yes
}

type index struct {
	domains  map[string]bool
	suffix   bool
	networks map[int]map[netip.Prefix]bool
	rules    []rule
}

func (s *index) match(q Query) result {
	if s.domains != nil {
		for d := q.Domain; d != ""; {
			if s.domains[d] {
				return yes
			}
			if !s.suffix {
				break
			}
			_, d, _ = strings.Cut(d, ".")
		}
		return no
	}
	if s.networks != nil {
		if !q.IP.IsValid() {
			return pending
		}
		for bits, group := range s.networks {
			if p, err := q.IP.Prefix(bits); err == nil && group[p] {
				return yes
			}
		}
		return no
	}
	match := no
	for i := range s.rules {
		match = max(match, s.rules[i].match(q, nil))
		if match == yes {
			break
		}
	}
	return match
}

type condition struct {
	Domain   []string         `yaml:"domain"`
	Suffix   []string         `yaml:"domain-suffix"`
	Keyword  []string         `yaml:"domain-keyword"`
	Regex    []string         `yaml:"domain-regex"`
	IP       []netip.Prefix   `yaml:"ip-cidr"`
	Source   []netip.Prefix   `yaml:"source-ip-cidr"`
	Port     []uint16         `yaml:"port"`
	Inbound  string           `yaml:"inbound"`
	Protocol string           `yaml:"protocol"`
	User     []config.UserRef `yaml:"user"`
	Network  string           `yaml:"network"`
}

func parseYAML(data []byte) (*index, error) {
	var doc struct {
		Rules []condition `yaml:"rules"`
	}
	if err := yaml.Decode(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Rules) == 0 {
		return nil, errors.New("empty rule set")
	}
	set := new(index)
	for i, m := range doc.Rules {
		if len(m.Domain)+len(m.Suffix)+len(m.Keyword)+len(m.Regex)+len(m.IP)+len(m.Source)+len(m.Port)+len(m.User) == 0 && m.Inbound == "" && m.Protocol == "" && m.Network == "" {
			return nil, fmt.Errorf("empty rule set entry %d", i+1)
		}
		r, err := compile(config.Rule{Domain: m.Domain, Suffix: m.Suffix, Keyword: m.Keyword, Regex: m.Regex, IP: m.IP, Source: m.Source, Port: m.Port, Inbound: m.Inbound, Protocol: m.Protocol, User: m.User, Network: m.Network})
		if err != nil {
			return nil, err
		}
		set.rules = append(set.rules, r)
	}
	return set, nil
}

func parseSet(format string, data []byte) (*index, error) {
	if format == "yaml" {
		return parseYAML(data)
	}
	set := new(index)
	if format == "ip-cidr" {
		set.networks = make(map[int]map[netip.Prefix]bool)
	} else {
		set.domains = make(map[string]bool)
		set.suffix = format == "domain-suffix"
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	line := 0
	for scanner.Scan() {
		line++
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if format == "ip-cidr" {
			p, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("invalid prefix on line %d", line)
			}
			if set.networks[p.Bits()] == nil {
				set.networks[p.Bits()] = make(map[netip.Prefix]bool)
			}
			set.networks[p.Bits()][p.Masked()] = true
		} else {
			d := normalize(value)
			if !config.ValidDomain(value) {
				return nil, fmt.Errorf("invalid domain on line %d", line)
			}
			set.domains[d] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(set.domains)+len(set.networks) == 0 {
		return nil, errors.New("empty rule set")
	}
	return set, nil
}
