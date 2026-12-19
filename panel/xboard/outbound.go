package xboard

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"mio/adapter/identifier"
	"mio/config"
)

type outbound struct {
	Tag      string
	Protocol string
	Bind     netip.Addr `json:"sendThrough"`
	Settings json.RawMessage
	Stream   struct {
		Network, Security string
		TLS               struct{ ServerName string } `json:"tlsSettings"`
	} `json:"streamSettings"`
}

func (o outbound) parse() (config.Outbound, error) {
	invalid := errors.New("invalid or unsupported custom outbound settings")
	result := config.Outbound{Name: o.Tag, Type: o.Protocol, Bind: o.Bind}
	if len(o.Settings) == 0 || string(o.Settings) == "[]" {
		o.Settings = []byte("{}")
	}
	switch o.Protocol {
	case "freedom", "direct", "blackhole", "reject":
		if o.Stream.Network != "" || o.Stream.Security != "" || o.Stream.TLS.ServerName != "" || decodeRule(o.Settings, &struct{}{}) != nil {
			return result, invalid
		}
		if o.Protocol == "freedom" {
			result.Type = "direct"
		}
		if o.Protocol == "blackhole" {
			result.Type = "reject"
		}
		return result, nil
	}
	p := &result.Proxy
	s := o.Stream
	if s.Network != "" && s.Network != "tcp" && s.Network != "raw" || s.Security != "" && s.Security != "none" && s.Security != "tls" {
		return result, invalid
	}
	p.TLS = s.Security == "tls"
	p.ServerName = s.TLS.ServerName
	if p.ServerName != "" && (!p.TLS || !config.ValidDomain(p.ServerName)) {
		return result, invalid
	}
	switch o.Protocol {
	case "socks", "http":
		var v struct {
			Servers []struct {
				Address string
				Port    uint16
				Users   []struct{ User, Pass string }
			}
		}
		if decodeRule(o.Settings, &v) != nil || len(v.Servers) != 1 {
			return result, invalid
		}
		a := v.Servers[0]
		p.Host, p.Port = a.Address, a.Port
		if len(a.Users) > 0 {
			u := a.Users[0]
			if len(a.Users) != 1 || u.User == "" || len(u.User) > 255 || len(u.Pass) > 255 || strings.Contains(u.User, ":") {
				return result, invalid
			}
			p.Username, p.Password = u.User, u.Pass
		}
	case "shadowsocks", "trojan":
		var v struct {
			Servers []struct {
				Address, Method, Password string
				Port                      uint16
			}
		}
		if decodeRule(o.Settings, &v) != nil || len(v.Servers) != 1 {
			return result, invalid
		}
		a := v.Servers[0]
		if a.Password == "" || o.Protocol == "trojan" && (!p.TLS || a.Method != "") || o.Protocol == "shadowsocks" && a.Method == "" {
			return result, invalid
		}
		p.Host, p.Port, p.Password, p.Method = a.Address, a.Port, a.Password, a.Method
	case "vmess", "vless":
		var v struct {
			VNext []struct {
				Address string
				Port    uint16
				Users   []struct {
					ID, Encryption, Security, Flow string
					AlterID                        int
				}
			}
		}
		if decodeRule(o.Settings, &v) != nil || len(v.VNext) != 1 || len(v.VNext[0].Users) != 1 {
			return result, invalid
		}
		a := v.VNext[0]
		u := a.Users[0]
		id, err := identifier.Normalize(u.ID)
		if err != nil || u.AlterID != 0 || u.Flow != "" || u.Encryption != "" && u.Encryption != "none" || o.Protocol == "vless" && u.Security != "" {
			return result, invalid
		}
		p.Host, p.Port, p.Password, p.Method = a.Address, a.Port, id, u.Security
		if o.Protocol == "vmess" && (p.Method == "" || p.Method == "auto") {
			p.Method = "aes-128-gcm"
		}
	default:
		return result, invalid
	}
	ip, err := netip.ParseAddr(p.Host)
	if p.Port == 0 || err != nil && !config.ValidDomain(p.Host) || ip.Zone() != "" {
		return result, invalid
	}
	if p.TLS && p.ServerName == "" {
		p.ServerName = p.Host
	}
	return result, nil
}
