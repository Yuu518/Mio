package rule

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"mio/option"
)

type Query struct {
	Inbound, Protocol, Domain, Network string
	User                               option.UserRef
	Port                               uint16
	Source, IP                         netip.Addr
}

type Decision struct {
	Action  string
	Rule    string
	RuleSet string
}

type rule struct {
	label string
	option.Rule
	patterns []*regexp.Regexp
	sets     []*source
}

type Table struct {
	rules   []rule
	sources []*source
	final   string
	binds   map[string]netip.Addr
	proxies map[string]option.Outbound
}

func New(c option.Options) (*Table, error) {
	t := &Table{proxies: map[string]option.Outbound{}, final: c.Route.Final, binds: map[string]netip.Addr{"direct": {}}}
	for _, o := range c.Outbounds {
		if _, exists := t.binds[o.Name]; exists || o.Name == "" || o.Name == "reject" || o.Type == "direct" && (!o.Bind.IsValid() || o.Proxy != (option.Proxy{})) || o.Type != "direct" && (o.Proxy.Host == "" || o.Proxy.Port == 0) {
			return nil, fmt.Errorf("invalid outbound %q", o.Name)
		}
		t.binds[o.Name] = o.Bind.Unmap()
		if o.Type != "direct" {
			t.proxies[o.Name] = o
		}
	}
	if _, ok := t.binds[t.final]; !ok && t.final != "reject" {
		return nil, errors.New("unknown route.final")
	}
	sources, err := t.sourcesFor(c)
	if err != nil {
		return nil, err
	}
	for i, r := range c.Route.Rules {
		if (r.Action == "") == (r.Outbound == "") || r.Action != "" && r.Action != "direct" && r.Action != "reject" {
			return nil, fmt.Errorf("route.rules[%d]: expected exactly one valid action or outbound", i)
		}
		if r.Outbound != "" {
			if _, ok := t.binds[r.Outbound]; !ok {
				return nil, fmt.Errorf("route.rules[%d].outbound: unknown outbound", i)
			}
			r.Action = r.Outbound
		}
		item, err := compile(r)
		item.label = fmt.Sprintf("rule[%d]", i)
		if err != nil {
			return nil, fmt.Errorf("route.rules[%d]: %w", i, err)
		}
		for _, name := range r.Sets {
			item.sets = append(item.sets, sources[name])
		}
		t.rules = append(t.rules, item)
	}
	return t, nil
}

func compile(r option.Rule) (rule, error) {
	if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
		return rule{}, errors.New("invalid network")
	}
	if slices.Contains(r.Port, 0) {
		return rule{}, errors.New("invalid destination port")
	}
	for _, values := range [][]string{r.Domain, r.Suffix, r.Keyword, r.Regex} {
		if slices.Contains(values, "") {
			return rule{}, errors.New("empty domain matcher")
		}
	}
	r.Domain = slices.Clone(r.Domain)
	r.Suffix = slices.Clone(r.Suffix)
	r.Keyword = slices.Clone(r.Keyword)
	for i, s := range r.Domain {
		r.Domain[i] = normalize(s)
	}
	for i, s := range r.Suffix {
		r.Suffix[i] = normalize(s)
	}
	for i, s := range r.Keyword {
		r.Keyword[i] = strings.ToLower(s)
	}
	item := rule{Rule: r}
	for _, expr := range r.Regex {
		p, err := regexp.Compile(expr)
		if err != nil {
			return rule{}, err
		}
		item.patterns = append(item.patterns, p)
	}
	return item, nil
}

func contains(list []netip.Prefix, ip netip.Addr) bool {
	return len(list) == 0 || slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func normalize(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func (r *rule) matches(q Query) bool {
	if r.Inbound != "" && q.Inbound != r.Inbound || r.Protocol != "" && r.Protocol != q.Protocol || r.Network != "" && r.Network != q.Network {
		return false
	}
	if len(r.Port) > 0 && !slices.Contains(r.Port, q.Port) || len(r.User) > 0 && !slices.Contains(r.User, q.User) || !contains(r.Source, q.Source) {
		return false
	}
	d := q.Domain
	if len(r.Domain) > 0 && !slices.Contains(r.Domain, d) {
		return false
	}
	if len(r.Suffix) > 0 && !slices.ContainsFunc(r.Suffix, func(s string) bool {
		offset := len(d) - len(s)
		return d == s || offset > 0 && d[offset-1] == '.' && strings.HasSuffix(d, s)
	}) {
		return false
	}
	if len(r.Keyword) > 0 && !slices.ContainsFunc(r.Keyword, func(s string) bool { return strings.Contains(d, s) }) {
		return false
	}
	return len(r.patterns) == 0 || slices.ContainsFunc(r.patterns, func(p *regexp.Regexp) bool { return p.MatchString(d) })
}

func (t *Table) Dynamic() bool { return len(t.sources) > 0 }

func (t *Table) Decide(q Query) string { return t.Decision(q).Action }

func (t *Table) Decision(q Query) Decision {
	q.Domain = normalize(q.Domain)
	if q.IP.IsValid() {
		q.IP = q.IP.Unmap()
		if q.IP.Zone() != "" || q.IP.IsUnspecified() || q.IP.IsMulticast() || q.IP.IsLinkLocalUnicast() {
			return Decision{Action: "reject", Rule: "invalid_address"}
		}
	}
	for i := range t.rules {
		var set string
		switch t.rules[i].match(q, &set) {
		case pending:
			return Decision{}
		case yes:
			return Decision{Action: t.rules[i].Action, Rule: t.rules[i].label, RuleSet: set}
		case missing:
			return Decision{Action: "reject", Rule: t.rules[i].label}
		}
	}
	return Decision{Action: t.final, Rule: "final"}
}

func (t *Table) Proxy(name string) option.Outbound { return t.proxies[name] }
func (t *Table) Endpoint(bind netip.Addr) *Table {
	return &Table{final: "direct", binds: map[string]netip.Addr{"direct": bind}}
}

func (t *Table) Bind(name string) netip.Addr { return t.binds[name] }
