package config

import (
	"errors"
	"fmt"
	"time"
)

type inboundOptions struct {
	Name       string            `yaml:"name"`
	Enabled    *bool             `yaml:"enabled"`
	Protocol   string            `yaml:"protocol"`
	Listen     string            `yaml:"listen"`
	ListenUnix string            `yaml:"listen-unix"`
	Networks   []string          `yaml:"target-networks"`
	Settings   protocolOptions   `yaml:"settings"`
	Transport  *transportOptions `yaml:"transport"`
	Reality    *Reality          `yaml:"reality"`
	Plugin     *Plugin           `yaml:"plugin"`
	TLS        *struct {
		CertFile string   `yaml:"cert-file"`
		KeyFile  string   `yaml:"key-file"`
		ECHFile  string   `yaml:"ech-key-file"`
		ALPN     []string `yaml:"alpn"`
	} `yaml:"tls"`
	Obfs *struct {
		Type     string  `yaml:"type"`
		Password *string `yaml:"password-file"`
	} `yaml:"obfs"`
	Multiplex *struct {
		Enabled  bool   `yaml:"enabled"`
		Protocol string `yaml:"protocol"`
		Padding  bool   `yaml:"padding"`
		Brutal   struct {
			Enabled   bool `yaml:"enabled"`
			Bandwidth `yaml:",inline"`
		} `yaml:"brutal"`
	} `yaml:"multiplex"`
	Users []struct {
		User   `yaml:",inline"`
		Limits struct {
			MaxConnections int `yaml:"max-connections"`
			MaxUDP         int `yaml:"max-udp-sessions"`
		} `yaml:"limits"`
	} `yaml:"users"`
}

type protocolOptions struct {
	Version     *int           `yaml:"version"`
	Mode        *string        `yaml:"mode"`
	Auth        *string        `yaml:"auth"`
	SharedPSK   *string        `yaml:"shared-psk-file"`
	Method      *string        `yaml:"method"`
	ServerKey   *string        `yaml:"server-key-file"`
	Flow        *string        `yaml:"flow"`
	Decryption  *string        `yaml:"decryption-file"`
	Congestion  *string        `yaml:"congestion-control"`
	Heartbeat   *time.Duration `yaml:"heartbeat"`
	AuthTimeout *time.Duration `yaml:"auth-timeout"`
	Pattern     *string        `yaml:"traffic-pattern"`
	Padding     *string        `yaml:"padding-scheme"`
	Bandwidth   *Bandwidth     `yaml:"bandwidth"`
}

type transportOptions struct {
	Type         string   `yaml:"type"`
	Path         *string  `yaml:"path"`
	Host         *string  `yaml:"host"`
	Hosts        []string `yaml:"hosts"`
	Service      *string  `yaml:"service-name"`
	*QUIC        `yaml:",inline"`
	*HTTPOptions `yaml:",inline"`
	*KCPOptions  `yaml:",inline"`
}

type bandwidthRate int64

func (r *bandwidthRate) UnmarshalText(text []byte) error {
	if string(text) == "0" {
		*r = 0
		return nil
	}
	n, err := Rate(string(text))
	if err != nil || n == 0 || n%125000 != 0 || n/125000 > 1e9 {
		return errors.New("expected 0 or a whole number of Mbps with a unit")
	}
	*r = bandwidthRate(n / 125000)
	return nil
}

type Bandwidth struct {
	Upload   bandwidthRate `yaml:"upload"`
	Download bandwidthRate `yaml:"download"`
}

func value[T any](p *T) T {
	if p != nil {
		return *p
	}
	var zero T
	return zero
}

func (o protocolOptions) apply(in *Inbound) error {
	p := in.Protocol
	for _, field := range []struct {
		name    string
		invalid bool
	}{
		{"version", o.Version != nil && p != "snell" && p != "tuic"},
		{"mode", o.Mode != nil && (p != "snell" || value(o.Version) != 6)},
		{"auth", o.Auth != nil && p != "snell"},
		{"shared-psk-file", o.SharedPSK != nil && (p != "snell" || value(o.Auth) != "userkey")},
		{"method", o.Method != nil && p != "shadowsocks"},
		{"server-key-file", o.ServerKey != nil && p != "shadowsocks"},
		{"flow", o.Flow != nil && p != "vless"},
		{"decryption-file", o.Decryption != nil && p != "vless"},
		{"congestion-control", o.Congestion != nil && p != "tuic"},
		{"heartbeat", o.Heartbeat != nil && p != "tuic"},
		{"auth-timeout", o.AuthTimeout != nil && p != "tuic"},
		{"traffic-pattern", o.Pattern != nil && p != "mieru"},
		{"padding-scheme", o.Padding != nil && p != "anytls"},
		{"bandwidth", o.Bandwidth != nil && p != "hysteria2"},
	} {
		if field.invalid {
			return fmt.Errorf("settings.%s: not applicable to this %s configuration", field.name, p)
		}
	}
	in.Version, in.Mode, in.PSK = value(o.Version), value(o.Mode), value(o.SharedPSK)
	in.Method, in.ServerKeyFile = value(o.Method), value(o.ServerKey)
	in.Flow, in.DecryptionFile = value(o.Flow), value(o.Decryption)
	in.Congestion, in.Heartbeat, in.AuthTimeout = value(o.Congestion), value(o.Heartbeat), value(o.AuthTimeout)
	in.Pattern, in.Padding = value(o.Pattern), value(o.Padding)
	if o.Bandwidth != nil {
		in.UpMbps, in.DownMbps = int64(o.Bandwidth.Upload), int64(o.Bandwidth.Download)
	}
	if p == "tuic" && in.Version != 5 {
		return errors.New("settings.version: TUIC requires version 5")
	}
	if p != "snell" {
		return nil
	}
	if in.Mode != "" && in.Mode != "default" && in.Mode != "unshaped" {
		return errors.New("settings.mode: expected default or unshaped")
	}
	if in.Version != 5 && in.Version != 6 {
		return errors.New("settings.version: Snell requires version 5 or 6")
	}
	switch value(o.Auth) {
	case "single-psk":
		if len(in.Users) != 1 {
			return errors.New("settings.auth: single-psk requires exactly one user")
		}
		in.UserID = in.Users[0].ID
	case "per-user-psk":
		in.Authentication = "psk"
	case "userkey":
		if in.PSK == "" {
			return errors.New("settings.shared-psk-file: required for userkey")
		}
		in.Authentication = "userkey"
	default:
		return errors.New("settings.auth: expected single-psk, per-user-psk or userkey")
	}
	return nil
}

func (t transportOptions) apply(in *Inbound) error {
	http := t.Type == "ws" || t.Type == "httpupgrade" || t.Type == "h2" || t.Type == "xhttp"
	switch {
	case t.Type == "":
		return errors.New("transport.type: required")
	case t.Service != nil && t.Type != "grpc":
		return errors.New("transport.service-name: requires grpc")
	case t.Type == "grpc" && value(t.Service) == "":
		return errors.New("transport.service-name: required for grpc")
	case t.Hosts != nil && t.Type != "h2":
		return errors.New("transport.hosts: requires h2")
	case !http && t.Path != nil:
		return errors.New("transport.path: requires an HTTP transport")
	case !http && t.Host != nil:
		return errors.New("transport.host: requires an HTTP transport")
	case t.Type != "quic" && t.QUIC != nil:
		return errors.New("transport: QUIC options require type quic")
	case t.Type != "xhttp" && t.HTTPOptions != nil:
		return errors.New("transport: XHTTP options require type xhttp")
	case t.Type != "mkcp" && t.KCPOptions != nil:
		return errors.New("transport: mKCP options require type mkcp")
	}
	in.Transport, in.Service, in.Hosts = t.Type, value(t.Service), t.Hosts
	in.Host, in.Path = value(t.Host), value(t.Path)
	in.QUIC, in.XHTTP, in.KCP = value(t.QUIC), value(t.HTTPOptions), value(t.KCPOptions)
	return nil
}

func (o inboundOptions) inbound() (Inbound, error) {
	in := Inbound{
		Name: o.Name, Protocol: o.Protocol, Enabled: o.Enabled, Listen: o.Listen, ListenUnix: o.ListenUnix,
		Network: o.Networks, Reality: o.Reality, Plugin: o.Plugin,
	}
	if in.Protocol == "" {
		return in, errors.New("protocol: required")
	}
	in.Users = make([]User, 0, len(o.Users))
	for _, u := range o.Users {
		u.MaxConnections, u.MaxUDP = u.Limits.MaxConnections, u.Limits.MaxUDP
		in.Users = append(in.Users, u.User)
	}
	if err := o.Settings.apply(&in); err != nil {
		return in, err
	}
	if t := o.Transport; t != nil {
		if err := t.apply(&in); err != nil {
			return in, err
		}
	}
	if t := o.TLS; t != nil {
		if t.ALPN != nil && in.Protocol != "tuic" {
			return in, errors.New("tls.alpn: requires tuic")
		}
		in.TLS = &TLS{CertFile: t.CertFile, KeyFile: t.KeyFile, ECHFile: t.ECHFile}
		in.ALPN = t.ALPN
	}
	if ob := o.Obfs; ob != nil {
		switch {
		case in.Protocol == "snell" && in.Version == 5:
			if ob.Password != nil {
				return in, errors.New("obfs.password-file: requires hysteria2")
			}
			if ob.Type != "http" && ob.Type != "tls" && ob.Type != "none" {
				return in, errors.New("obfs.type: expected http, tls or none")
			}
		case in.Protocol == "hysteria2":
			if ob.Type != "salamander" && ob.Type != "none" {
				return in, errors.New("obfs.type: expected salamander or none")
			}
			if (ob.Type == "salamander") != (value(ob.Password) != "") {
				return in, errors.New("obfs.password-file: required only for salamander")
			}
		default:
			return in, errors.New("obfs: requires snell v5 or hysteria2")
		}
		in.Obfs, in.ObfsPassword = ob.Type, value(ob.Password)
	}
	if m := o.Multiplex; m != nil {
		if in.Protocol != "vless" && in.Protocol != "vmess" && in.Protocol != "trojan" {
			return in, errors.New("multiplex: requires vless, vmess or trojan")
		}
		in.Mux.Enabled, in.Mux.Protocol, in.Mux.Padding = m.Enabled, m.Protocol, m.Padding
		up, down := m.Brutal.Upload, m.Brutal.Download
		if m.Brutal.Enabled && (!m.Enabled || up == 0 || down == 0) {
			return in, errors.New("multiplex.brutal: requires multiplex and positive upload and download rates")
		}
		in.Mux.Brutal.Enabled = m.Brutal.Enabled
		in.Mux.Brutal.Up, in.Mux.Brutal.Down = uint64(up), uint64(down)
	}
	return in, nil
}

func (u User) validate(protocol, auth string) error {
	want := "password-file"
	switch protocol {
	case "snell":
		want = "psk-file"
		if auth == "userkey" {
			want = "userkey-file"
		}
	case "vmess", "vless", "tuic":
		want = "uuid-file"
	case "shadowsocks":
		want = "key-file"
	}
	for _, file := range []struct{ name, path string }{
		{"uuid-file", u.UUID}, {"password-file", u.Password}, {"psk-file", u.PSK}, {"userkey-file", u.UserKey}, {"key-file", u.Key},
	} {
		if file.name == want && file.path == "" {
			return fmt.Errorf("%s: required for %s", want, protocol)
		}
		if file.name != want && file.path != "" {
			return fmt.Errorf("%s: expected only %s", file.name, want)
		}
	}
	if u.MaxConnections < 0 {
		return errors.New("limits.max-connections: cannot be negative")
	}
	if u.MaxUDP < 0 {
		return errors.New("limits.max-udp-sessions: cannot be negative")
	}
	if _, err := Rate(u.Rate.Upload); err != nil {
		return fmt.Errorf("rate-limit.upload: %w", err)
	}
	if _, err := Rate(u.Rate.Download); err != nil {
		return fmt.Errorf("rate-limit.download: %w", err)
	}
	return nil
}
