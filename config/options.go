package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type inboundOptions struct {
	Name       string            `yaml:"name"`
	Enabled    *bool             `yaml:"enabled"`
	Protocol   string            `yaml:"type"`
	Listen     *string           `yaml:"listen"`
	Port       *uint16           `yaml:"port"`
	ListenUnix string            `yaml:"listen-unix"`
	Networks   []string          `yaml:"network"`
	Settings   protocolOptions   `yaml:",inline"`
	Transport  *transportOptions `yaml:"transport"`
	Reality    *Reality          `yaml:"reality"`
	Plugin     *Plugin           `yaml:"plugin"`
	TLS        *struct {
		CertFile string   `yaml:"certificate"`
		KeyFile  string   `yaml:"private-key"`
		ECHFile  string   `yaml:"ech-key-file"`
		ALPN     []string `yaml:"alpn"`
	} `yaml:",inline"`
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
	Single *userOptions       `yaml:",inline"`
	Users  []namedUserOptions `yaml:"users"`
}

type namedUserOptions struct {
	Name    *string     `yaml:"name"`
	Options userOptions `yaml:",inline"`
}

type userOptions struct {
	Credentials *User    `yaml:",inline"`
	Rate        userRate `yaml:"rate-limit"`
	Limits      struct {
		MaxConnections int `yaml:"max-connections"`
		MaxUDP         int `yaml:"max-udp-sessions"`
	} `yaml:"limits"`
}

type userRate struct {
	Upload   string `yaml:"upload"`
	Download string `yaml:"download"`
}

type userSecrets struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	UUID     string `yaml:"uuid"`
	PSK      string `yaml:"psk"`
	UserKey  string `yaml:"userkey"`
}

type protocolOptions struct {
	Version     *int           `yaml:"version"`
	Mode        *string        `yaml:"mode"`
	Auth        *string        `yaml:"auth"`
	SharedPSK   *string        `yaml:"shared-psk-file"`
	Method      *string        `yaml:"cipher"`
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
		{"cipher", o.Method != nil && p != "shadowsocks"},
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
			return fmt.Errorf("%s: not applicable to this %s configuration", field.name, p)
		}
	}
	in.Version, in.Mode, in.PSK = value(o.Version), value(o.Mode), value(o.SharedPSK)
	in.Method, in.ServerKeyFile = value(o.Method), value(o.ServerKey)
	if p == "shadowsocks" {
		if in.Method == "" {
			return errors.New("cipher: required for shadowsocks")
		}
		if o.ServerKey != nil && (in.ServerKeyFile == "" || !strings.HasPrefix(in.Method, "2022-")) {
			return errors.New("server-key-file: expected a key file for SS2022")
		}
		if strings.HasPrefix(in.Method, "2022-") && len(in.Users) > 1 && in.ServerKey == "" && in.ServerKeyFile == "" {
			return errors.New("users: multiple SS2022 users require a server password or server-key-file")
		}
	}
	in.Flow, in.DecryptionFile = value(o.Flow), value(o.Decryption)
	in.Congestion, in.Heartbeat, in.AuthTimeout = value(o.Congestion), value(o.Heartbeat), value(o.AuthTimeout)
	in.Pattern, in.Padding = value(o.Pattern), value(o.Padding)
	if o.Bandwidth != nil {
		in.UpMbps, in.DownMbps = int64(o.Bandwidth.Upload), int64(o.Bandwidth.Download)
	}
	if p == "tuic" && in.Version != 5 {
		return errors.New("version: TUIC requires version 5")
	}
	if p != "snell" {
		return nil
	}
	if in.Mode != "" && in.Mode != "default" && in.Mode != "unshaped" {
		return errors.New("mode: expected default or unshaped")
	}
	if in.Version != 5 && in.Version != 6 {
		return errors.New("version: Snell requires version 5 or 6")
	}
	switch value(o.Auth) {
	case "single-psk":
		if len(in.Users) != 1 {
			return errors.New("auth: single-psk requires exactly one user")
		}
		in.UserID = in.Users[0].ID
	case "per-user-psk":
		in.Authentication = "psk"
	case "userkey":
		if in.PSK == "" {
			return errors.New("shared-psk-file: required for userkey")
		}
		in.Authentication = "userkey"
	default:
		return errors.New("auth: expected single-psk, per-user-psk or userkey")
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

func (o namedUserOptions) user(protocol, auth string) (User, error) {
	u := value(o.Options.Credentials)
	u.Rate = o.Options.Rate
	u.MaxConnections, u.MaxUDP = o.Options.Limits.MaxConnections, o.Options.Limits.MaxUDP
	name, field := value(o.Name), "name"
	if protocol == "mixed" {
		if o.Name != nil {
			return u, errors.New("name: mixed uses username as the user name")
		}
		if u.Username != "" {
			return u, nil
		}
		name, field = u.Inline.Username, "username"
		if auth == "none" {
			name = "default"
		}
	}
	if err := u.SetLocalName(name); err != nil {
		return u, fmt.Errorf("%s: %w", field, err)
	}
	return u, nil
}

func (o inboundOptions) inbound() (Inbound, error) {
	in := Inbound{
		Name: o.Name, Protocol: o.Protocol, Enabled: o.Enabled, ListenUnix: o.ListenUnix,
		Network: o.Networks, Reality: o.Reality, Plugin: o.Plugin,
	}
	if in.Protocol == "" {
		return in, errors.New("type: required")
	}
	singleUser := o.Users == nil
	optionalAuth := in.Protocol == "http" || in.Protocol == "socks" || in.Protocol == "mixed"
	if o.Single != nil || optionalAuth && singleUser {
		single := value(o.Single)
		if singleUser {
			if in.Protocol == "snell" && o.Settings.Auth == nil {
				o.Settings.Auth = new("single-psk")
			}
			if optionalAuth && single.Credentials == nil {
				in.Authentication = "none"
			}
			o.Users = []namedUserOptions{{Options: single}}
			if in.Protocol != "mixed" {
				o.Users[0].Name = new("default")
			}
		} else {
			user := value(single.Credentials)
			single.Credentials = nil
			if in.Protocol != "shadowsocks" || !strings.HasPrefix(value(o.Settings.Method), "2022-") || o.Settings.ServerKey != nil || user.Inline.Password == "" {
				return in, errors.New("users: cannot be combined with single-user credentials")
			}
			in.ServerKey = user.Inline.Password
			user.Inline.Password = ""
			if single != (userOptions{}) || user != (User{}) {
				return in, errors.New("users: only the SS2022 server password may accompany users")
			}
		}
	}
	in.Users = make([]User, 0, len(o.Users))
	ids := make(map[int64]string, len(o.Users))
	for i, entry := range o.Users {
		user, err := entry.user(in.Protocol, in.Authentication)
		if err != nil {
			if singleUser {
				return in, err
			}
			return in, fmt.Errorf("users[%d].%w", i, err)
		}
		if user.ID != 0 {
			if previous, ok := ids[user.ID]; ok {
				if previous != user.Name {
					return in, fmt.Errorf("users[%d]: user identifier collision", i)
				}
				return in, fmt.Errorf("users[%d]: duplicate user name", i)
			}
			ids[user.ID] = user.Name
		}
		in.Users = append(in.Users, user)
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
			return in, errors.New("alpn: requires tuic")
		}
		if t.CertFile == "" || t.KeyFile == "" {
			return in, errors.New("certificate: both certificate and private-key are required")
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
	if o.Listen != nil || o.Port != nil || o.ListenUnix == "" {
		ip, err := netip.ParseAddr(value(o.Listen))
		if err != nil {
			return in, errors.New("listen: expected an IPv4 or IPv6 address without a port")
		}
		if o.Port == nil {
			return in, errors.New("port: required")
		}
		in.Listen = netip.AddrPortFrom(ip, *o.Port).String()
	}
	return in, nil
}

type SecretSource struct {
	File     string
	Value    string `json:"-"`
	field    string
	maxBytes int
}

func (s SecretSource) Validate(value string) error {
	if value == "" || len(value) > s.maxBytes || strings.ContainsAny(value, "\r\n\x00") || s.field == "username" && strings.Contains(value, ":") {
		return fmt.Errorf("%s: invalid credential", s.field)
	}
	return nil
}

func (u User) Credentials(protocol, auth string) (key, secret SecretSource, err error) {
	var first, second string
	switch protocol {
	case "trojan", "hysteria2", "anytls":
		first = "password"
	case "socks", "http", "mixed":
		if auth != "none" {
			first, second = "username", "password"
		}
	case "naive", "mieru":
		first, second = "username", "password"
	case "tuic":
		first, second = "uuid", "password"
	case "snell":
		first = "psk"
		if auth == "userkey" {
			first = "userkey"
		}
	case "vmess", "vless":
		first = "uuid"
	case "shadowsocks":
		first = "password"
		if u.Key != "" {
			if u.Password != "" {
				return key, secret, errors.New("key-file: cannot be combined with password-file")
			}
			u.Password, u.Key = u.Key, ""
		}
	default:
		return key, secret, errors.New("unsupported credential protocol")
	}
	maxBytes := 4096
	if protocol == "socks" || protocol == "mixed" {
		maxBytes = 255
	}
	for _, field := range []struct{ name, file, value string }{
		{"uuid", u.UUID, u.Inline.UUID}, {"username", u.Username, u.Inline.Username}, {"password", u.Password, u.Inline.Password},
		{"psk", u.PSK, u.Inline.PSK}, {"userkey", u.UserKey, u.Inline.UserKey}, {"key", u.Key, ""},
	} {
		if field.name != first && field.name != second {
			if field.file != "" || field.value != "" {
				name := field.name
				if field.file != "" {
					name += "-file"
				}
				if second != "" {
					return key, secret, fmt.Errorf("%s: %s requires only (%s or %s-file) and (%s or %s-file)", name, protocol, first, first, second, second)
				}
				return key, secret, fmt.Errorf("%s: not applicable to %s", name, protocol)
			}
			continue
		}
		if (field.file == "") == (field.value == "") {
			return key, secret, fmt.Errorf("%s: specify exactly one of %s and %s-file", field.name, field.name, field.name)
		}
		source := SecretSource{File: field.file, Value: field.value, field: field.name, maxBytes: maxBytes}
		if source.File == "" {
			if err := source.Validate(source.Value); err != nil {
				return key, secret, err
			}
		}
		if field.name == first {
			key = source
		} else {
			secret = source
		}
	}
	return key, secret, nil
}

func (u User) validate(protocol, auth string) error {
	if _, _, err := u.Credentials(protocol, auth); err != nil {
		return err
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
