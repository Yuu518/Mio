package xboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"mio/adapter/dnswire"
	"mio/config"
)

type DNSRule struct {
	Match  config.Rule
	Server string
}

func parseMatch(value string) (config.Rule, error) {
	var rule config.Rule
	v := strings.TrimSpace(value)
	if v == "*" {
		return rule, nil
	}
	if strings.HasPrefix(v, "port:") {
		p, err := strconv.ParseUint(v[5:], 10, 16)
		if err != nil || p == 0 {
			return rule, errors.New("invalid route port")
		}
		rule.Port = []uint16{uint16(p)}
	} else if strings.HasPrefix(v, "regexp:") {
		rule.Regex = []string{v[7:]}
	} else if strings.HasPrefix(v, "keyword:") {
		rule.Keyword = []string{v[8:]}
	} else if p, err := netip.ParsePrefix(v); err == nil {
		rule.IP = []netip.Prefix{p}
	} else if ip, err := netip.ParseAddr(v); err == nil {
		rule.IP = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
	} else {
		d := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(v, "*."), "domain:"), "full:")
		if !config.ValidDomain(d) {
			return rule, errors.New("unsupported panel route expression")
		}
		if strings.HasPrefix(v, "*.") || strings.HasPrefix(v, "domain:") {
			rule.Suffix = []string{d}
		} else {
			rule.Domain = []string{d}
		}
	}
	return rule, nil
}

func decodeRule(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func (c *Client) routes(n nodeConfig) ([]config.Rule, []config.Outbound, []DNSRule, error) {
	var rules []config.Rule
	var outs []config.Outbound
	var dns []DNSRule
	var failed error
	local := map[string]string{}
	for _, raw := range n.Outbounds {
		var item outbound
		if !c.Panel.AllowCustom || decodeRule(raw, &item) != nil || item.Tag == "" || item.Tag == "direct" || item.Tag == "reject" || local[item.Tag] != "" {
			return nil, nil, nil, errors.New("invalid or unauthorized custom outbound")
		}
		o, err := item.parse()
		if err != nil {
			return nil, nil, nil, err
		}
		if o.Type == "reject" || o.Type == "direct" && !o.Bind.IsValid() {
			local[o.Name] = o.Type
		} else {
			local[o.Name] = o.Name
			outs = append(outs, o)
		}
	}
	add := func(matches []string, action, original, network string, ports []uint16) {
		if len(matches) == 0 {
			failed = errors.New("empty route match")
			return
		}
		for _, match := range matches {
			value := original
			r, err := parseMatch(match)
			if err != nil {
				failed = err
				return
			}
			r.Network = network
			if len(ports) > 0 {
				r.Port = ports
			}
			switch action {
			case "block", "reject":
				r.Action = "reject"
			case "direct":
				r.Action = "direct"
			case "proxy":
				if dest := local[value]; dest != "" {
					value = dest
				} else if !slices.Contains(c.Panel.AllowedOutbounds, value) {
					failed = errors.New("unapproved panel outbound")
					return
				}
				if value == "direct" || value == "reject" {
					r.Action = value
				} else {
					r.Outbound = value
				}
			case "dns":
				if ip, err := netip.ParseAddr(value); err == nil {
					value = "udp://" + netip.AddrPortFrom(ip, 53).String()
				}
				server, err := dnswire.Parse(value)
				if err != nil || len(r.IP) != 0 {
					failed = errors.New("invalid panel DNS route")
					return
				}
				server.Close()
				r.Action = "direct"
				dns = append(dns, DNSRule{Match: r, Server: value})
				continue
			default:
				failed = fmt.Errorf("unsupported panel route action %q", action)
				return
			}
			rules = append(rules, r)
		}
	}
	for _, raw := range n.Routes {
		var item struct {
			Match  []string `json:"match"`
			Action string   `json:"action"`
			Value  string   `json:"action_value"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, nil, nil, err
		}
		add(item.Match, item.Action, item.Value, "", nil)
	}
	for _, raw := range n.CustomRoutes {
		var item struct {
			Type    string   `json:"type"`
			Domain  []string `json:"domain"`
			IP      []string `json:"ip"`
			Port    string   `json:"port"`
			Network string   `json:"network"`
			Tag     string   `json:"outboundTag"`
		}
		if decodeRule(raw, &item) != nil || item.Type != "" && item.Type != "field" || len(item.Domain) > 0 && len(item.IP) > 0 {
			return nil, nil, nil, errors.New("unsupported custom route")
		}
		matches := append(item.Domain, item.IP...)
		var ports []uint16
		if item.Port != "" {
			for _, s := range strings.Split(item.Port, ",") {
				port, err := strconv.ParseUint(s, 10, 16)
				if err != nil || port == 0 {
					return nil, nil, nil, errors.New("invalid custom port")
				}
				ports = append(ports, uint16(port))
			}
		}
		if len(matches) == 0 {
			matches = []string{"*"}
		}
		add(matches, "proxy", item.Tag, item.Network, ports)
	}
	return rules, outs, dns, failed
}
