package xboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"mio/config"
)

func (c *Client) extended(n nodeConfig, in *config.Inbound) error {
	if n.TLS < 0 || n.TLS > 2 {
		return errors.New("invalid XBoard TLS mode")
	}
	if n.TLS == 2 {
		s := n.TLSSettings
		port := "443"
		if s.ServerPort != nil && s.ServerPort != "" {
			port = fmt.Sprint(s.ServerPort)
		}
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 || !config.ValidDomain(s.ServerName) || s.PrivateKey == "" || n.Protocol != "vless" && n.Protocol != "trojan" {
			return errors.New("invalid XBoard REALITY parameters")
		}
		target := net.JoinHostPort(s.ServerName, port)
		if !slices.Contains(c.Panel.RealityTargets, target) {
			return errors.New("unapproved REALITY target")
		}
		in.Reality = &config.Reality{ServerName: s.ServerName, Target: target, Key: s.PrivateKey, PublicKey: s.PublicKey, ShortID: s.ShortID}
	}
	settings := n.Settings
	if len(settings) == 0 || string(settings) == "[]" {
		settings = json.RawMessage("{}")
	}
	switch n.Network {
	case "xhttp", "splithttp":
		var h struct {
			config.HTTPOptions
			Path, Host string
			Extra      json.RawMessage
		}
		if json.Unmarshal(settings, &h) != nil {
			return errors.New("invalid XHTTP settings")
		}
		if len(h.Extra) > 0 && string(h.Extra) != "null" {
			extra := h.Extra
			if extra[0] == '"' {
				var s string
				if json.Unmarshal(extra, &s) != nil {
					return errors.New("invalid XHTTP extra")
				}
				extra = []byte(s)
			}
			if len(extra) > 0 && json.Unmarshal(extra, &h.HTTPOptions) != nil {
				return errors.New("invalid XHTTP extra options")
			}
		}
		in.Transport, in.Host, in.Path, in.XHTTP = "xhttp", h.Host, h.Path, h.HTTPOptions
	case "kcp", "mkcp":
		in.Transport = "mkcp"
		if json.Unmarshal(settings, &in.KCP) != nil {
			return errors.New("invalid mKCP settings")
		}
	}
	return nil
}

func (c *Client) plugin(n nodeConfig, in *config.Inbound, tlsConfig *config.TLS) error {
	if p, ok := c.Panel.Plugins[n.Plugin]; ok {
		if n.PluginOptions != p.Options {
			return errors.New("plugin options differ from local authorization")
		}
		p.Name = n.Plugin
		in.Plugin = &p
		if p.Name == "kcptun" {
			in.Network = []string{"tcp"}
		}
		return nil
	}
	if n.Plugin != "v2ray-plugin" {
		return errors.New("Shadowsocks plugin requires local authorization")
	}
	in.Transport = "ws"
	for _, opt := range strings.Split(n.PluginOptions, ";") {
		key, value, _ := strings.Cut(opt, "=")
		switch key {
		case "", "server", "mode":
			if key == "mode" && value != "websocket" && value != "ws" {
				return errors.New("unsupported plugin mode")
			}
		case "path":
			in.Path = value
		case "host":
			in.Host = value
		case "tls":
			if tlsConfig == nil {
				return errors.New("missing plugin TLS configuration")
			}
			in.TLS = tlsConfig
		case "mux":
			if value != "0" && value != "false" {
				return errors.New("plugin multiplexing requires an authorized SIP003 binary")
			}
		default:
			return errors.New("unsupported v2ray-plugin option")
		}
	}
	return nil
}
