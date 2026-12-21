package xboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"mio/adapter"
	"mio/common/userindex"
	"mio/option"
)

type nodeConfig struct {
	Unix          string            `json:"listen_unix"`
	Settings      json.RawMessage   `json:"networkSettings"`
	Congestion    string            `json:"congestion_control"`
	ALPN          []string          `json:"alpn"`
	Heartbeat     string            `json:"heartbeat"`
	AuthTimeout   string            `json:"auth_timeout"`
	ZeroRTT       bool              `json:"zero_rtt_handshake"`
	Transport     string            `json:"transport"`
	Pattern       string            `json:"traffic_pattern"`
	Padding       json.RawMessage   `json:"padding_scheme"`
	Host          string            `json:"host"`
	ServerName    string            `json:"server_name"`
	Obfuscation   string            `json:"obfs"`
	ObfsSecret    string            `json:"obfs-password"`
	Up            int64             `json:"up_mbps"`
	Down          int64             `json:"down_mbps"`
	Protocol      string            `json:"protocol"`
	Version       int               `json:"version"`
	Listen        netip.Addr        `json:"listen_ip"`
	Port          uint16            `json:"server_port"`
	Network       string            `json:"network"`
	TLS           int               `json:"tls"`
	Flow          string            `json:"flow"`
	Decryption    string            `json:"decryption"`
	Mode          string            `json:"mode"`
	Obfs          string            `json:"obfs_mode"`
	Auth          string            `json:"multi_user_authentication"`
	Cipher        string            `json:"cipher"`
	ServerKey     string            `json:"server_key"`
	PluginOptions string            `json:"plugin_opts"`
	Plugin        string            `json:"plugin"`
	Routes        []json.RawMessage `json:"routes"`
	CustomRoutes  []json.RawMessage `json:"custom_routes"`
	Outbounds     []json.RawMessage `json:"custom_outbounds"`
	Cert          map[string]any    `json:"cert_config"`
	Mux           option.Multiplex  `json:"multiplex"`
	TLSSettings   struct {
		ServerName string `json:"server_name"`
		ServerPort any    `json:"server_port"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
		ECH        struct {
			Key     string `json:"key"`
			Enabled bool   `json:"enabled"`
		} `json:"ech"`
	} `json:"tls_settings"`
}

type envelope struct {
	Sync   Policy     `json:"sync"`
	Config nodeConfig `json:"node_config"`
	Caps   struct {
		Ack   bool `json:"report_ack"`
		Parts bool `json:"report_parts"`
	} `json:"capabilities"`
}

func decodeConfig(raw json.RawMessage, v1 bool) (envelope, bool, error) {
	var info envelope
	var fields struct {
		Config json.RawMessage `json:"node_config"`
		Caps   json.RawMessage `json:"capabilities"`
		Sync   json.RawMessage `json:"sync"`
		Base   *struct {
			Pull  *int            `json:"pull_interval"`
			Push  *int            `json:"push_interval"`
			Ack   json.RawMessage `json:"report_ack"`
			Parts json.RawMessage `json:"report_parts"`
		} `json:"base_config"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return info, false, err
	}
	if fields.Config != nil {
		if err := json.Unmarshal(raw, &info); err != nil {
			return info, false, err
		}
		if !v1 && (!info.Caps.Ack || !info.Caps.Parts) {
			return info, false, errors.New("XBoard traffic receipt support required")
		}
		return info, false, nil
	}
	if err := json.Unmarshal(raw, &info.Config); err != nil {
		return info, false, err
	}
	if v1 {
		return info, false, nil
	}
	base := fields.Base
	if info.Config.Protocol == "" || fields.Caps != nil || fields.Sync != nil || base == nil || base.Pull == nil || base.Push == nil || base.Ack != nil || base.Parts != nil {
		return info, false, errors.New("invalid legacy XBoard configuration")
	}
	info.Sync = Policy{Pull: *base.Pull, Push: *base.Push}
	return info, true, nil
}

type credential struct {
	UUID     string `json:"uuid,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	PSK      string `json:"psk,omitempty"`
	Key      string `json:"key,omitempty"`
}

func (v *credential) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return errors.New("invalid credential object")
	}
	var fields credential
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return err
		}
		var field *string
		switch name {
		case "uuid":
			field = &fields.UUID
		case "username":
			field = &fields.Username
		case "password":
			field = &fields.Password
		case "psk":
			field = &fields.PSK
		case "key":
			field = &fields.Key
		default:
			return errors.New("unknown credential field")
		}
		if *field != "" || d.Decode(field) != nil || *field == "" {
			return errors.New("invalid or duplicate credential field")
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if fields == (credential{}) || *v != (credential{}) {
		return errors.New("empty or duplicate credential object")
	}
	*v = fields
	return nil
}

type account struct {
	ID         int64      `json:"id"`
	Credential credential `json:"credential"`
	Revision   int64      `json:"revision"`
	Speed      int64      `json:"speed_limit"`
	Devices    int        `json:"device_limit"`
}

type Snapshot struct {
	users            userindex.Index[int64, User]
	limited, devices int
	recent           userindex.Index[int64, userChange]
	removed          userindex.Index[int64, int64]
	Legacy           bool `json:",omitempty"`
	LegacyReport     bool `json:",omitempty"`
	RequireFullAdd   bool `json:",omitempty"`
	Scope            string
	Rules            []option.Rule
	Outbounds        []option.Outbound
	DNS              []DNSRule

	Member              Member
	Inbound             option.Inbound
	Credentials         adapter.Credentials
	Counts              map[int64]int
	configTag, usersTag string
	reportAuth          *tokenAuth
}

func (s *Snapshot) Same(other *Snapshot) bool {
	return s == other || s != nil && other != nil && s.users == other.users && maps.Equal(s.Counts, other.Counts) && s.recent == other.recent && s.removed == other.removed && s.RequireFullAdd == other.RequireFullAdd && s.SameConfig(other)
}
func (s *Snapshot) SameConfig(other *Snapshot) bool {
	if s == nil || other == nil {
		return false
	}
	x, y := *s, *other
	for _, v := range []*Snapshot{&x, &y} {
		v.configTag, v.usersTag = "", ""
		v.reportAuth = nil
		v.Counts = nil
		v.RequireFullAdd = false
		v.recent = userindex.Index[int64, userChange]{}
		v.removed = userindex.Index[int64, int64]{}
		v.devices, v.limited = 0, 0
		v.users = userindex.Index[int64, User]{}
		v.Credentials.Indexed = userindex.Index[int64, adapter.Credential]{}
	}
	return reflect.DeepEqual(x, y)
}

func (c *Client) Fetch(ctx context.Context, m Member, prev *Snapshot, maxUsers int) (*Snapshot, error) {
	var next *Snapshot
	var err error
	if c.Panel.Variant == "tidalab" {
		next, err = c.tidalab(ctx, m, prev, maxUsers)
	} else {
		next, err = c.fetchUsers(ctx, m, prev, maxUsers)
	}
	if err != nil {
		return nil, err
	}
	if next.Legacy && (c.pins.modern(m.ID) || prev != nil && !prev.Legacy) {
		return nil, errors.New("refusing XBoard credential downgrade")
	}
	if next.LegacyReport && (c.receipts.modern(m.ID) || prev != nil && !prev.LegacyReport) {
		return nil, errors.New("refusing XBoard receipt downgrade")
	}
	if !next.Legacy {
		if err = c.pins.confirm(m.ID); err != nil {
			return nil, err
		}
	}
	if c.Panel.Version == 2 && !next.LegacyReport {
		if err = c.receipts.confirm(m.ID); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func (c *Client) fetchUsers(ctx context.Context, m Member, prev *Snapshot, maxUsers int) (*Snapshot, error) {
	var out Snapshot
	if prev != nil && prev.Member == m {
		out = *prev
	}
	out.Member = m
	if c.Panel.RateScope == "panel-user" {
		out.Scope = c.prefix
	}
	if t := out.Inbound.TLS; t != nil && !t.RenewAt.IsZero() && !time.Now().Before(t.RenewAt) {
		out.configTag = ""
	}
	var raw json.RawMessage
	tag, changed, err := c.request(ctx, m.ID, "config", nil, &raw, out.configTag)
	if err != nil {
		return nil, err
	}
	configChanged := changed
	if changed {
		info, legacy, err := decodeConfig(raw, c.Panel.Version == 1)
		if err != nil {
			return nil, err
		}
		out.LegacyReport = legacy
		out.reportAuth = nil
		in, err := c.mapInbound(ctx, m, info.Config)
		if err != nil {
			return nil, err
		}
		out.Inbound = in
		if c.Panel.Mode == "node" {
			c.policy = info.Sync
		}
		out.Rules, out.Outbounds, out.DNS, err = c.routes(info.Config)
		if err != nil {
			return nil, err
		}
		out.Credentials = adapter.Credentials{ServerKey: info.Config.ServerKey, Indexed: out.Credentials.Indexed}
		if in.Obfs == "salamander" {
			out.Credentials.Obfs = info.Config.ObfsSecret
		}
		out.configTag = tag
		out.usersTag = ""
	}
	var list userBatch
	tag, changed, err = c.request(ctx, m.ID, "user", nil, &list, out.usersTag)
	if err != nil {
		return nil, err
	}
	if !changed && out.usersTag == "" {
		return nil, errors.New("missing XBoard user list")
	}
	if !changed && !configChanged && out.devices == 0 && prev != nil {
		return prev, nil
	}
	if out.LegacyReport {
		out.reportAuth = c.auth.Load()
	}
	if changed {
		if list.Users == nil || list.Action != "" || len(list.Users) > maxUsers {
			return nil, errors.New("invalid XBoard user list")
		}
		if err := list.prepare(&out.Inbound, false); err != nil {
			return nil, err
		}
		out.Legacy = list.Protocol == ""
		if err := reconcileList(c, &out, prev, list.Users, maxUsers, wireUser.account); err != nil {
			return nil, err
		}
		if out.Pending() {
			tag = ""
		}
		out.usersTag = tag
	}
	out.Counts = nil
	if out.devices > 0 {
		var body struct{ Alive map[int64]int }
		if _, _, err := c.request(ctx, m.ID, "alivelist", nil, &body, ""); err != nil {
			return nil, err
		}
		if body.Alive == nil {
			return nil, errors.New("missing XBoard device counts")
		}
		for _, count := range body.Alive {
			if count < 0 {
				return nil, errors.New("invalid device count")
			}
		}
		out.Counts = body.Alive
	}
	return &out, nil
}

func (c *Client) inbound(m Member, n nodeConfig) (option.Inbound, error) {
	return c.mapInbound(context.Background(), m, n)
}

func (c *Client) mapInbound(ctx context.Context, m Member, n nodeConfig) (option.Inbound, error) {
	var in option.Inbound
	if n.Protocol == "v2ray" {
		n.Protocol = "vmess"
	}
	if m.Type == "v2ray" {
		m.Type = "vmess"
	}
	if n.Protocol == "hysteria" || n.Protocol == "hysteria2" {
		if n.Version != 2 {
			return in, errors.New("Hysteria requires version 2")
		}
		n.Protocol = "hysteria2"
		if m.Type == "hysteria" {
			m.Type = "hysteria2"
		}
	}
	p := c.Panel
	socket := p.ListenUnix
	if socket == "" && n.Unix != "" {
		if p.UnixDir == "" || !filepath.IsAbs(n.Unix) || filepath.Clean(n.Unix) != n.Unix || filepath.Dir(n.Unix) != filepath.Clean(p.UnixDir) || len(n.Unix) > 107 || strings.ContainsRune(n.Unix, 0) {
			return in, errors.New("unauthorized Unix socket")
		}
		socket = n.Unix
	}
	port := socket == "" || p.ListenPort != nil && *p.ListenPort
	if port && n.Port == 0 || len(p.Ports) > 0 && !slices.Contains(p.Ports, n.Port) {
		return in, errors.New("XBoard node outside permitted ports")
	}
	if m.Type != "" && m.Type != n.Protocol || len(p.Protocols) > 0 && !slices.Contains(p.Protocols, n.Protocol) || port && (!n.Listen.IsValid() || n.Listen.Zone() != "") {
		return in, errors.New("XBoard node outside permitted listeners or protocols")
	}
	if (len(n.Routes)+len(n.CustomRoutes) > 0 && !p.AllowRoutes) || len(n.Outbounds) > 0 && !p.AllowCustom || n.Network != "" && n.Network != "tcp" && n.Network != "ws" && n.Network != "httpupgrade" && n.Network != "grpc" && n.Network != "h2" && n.Network != "xhttp" && n.Network != "splithttp" && n.Network != "mkcp" && n.Network != "kcp" && !((n.Protocol == "hysteria2" || n.Protocol == "tuic" || n.Protocol == "mieru") && (n.Network == "udp" || n.Network == "quic")) {
		return in, errors.New("unsupported or unauthorized XBoard transport or route")
	}
	in.Name = c.Name(m.ID)
	in.ListenUnix = socket
	if port {
		in.Listen = netip.AddrPortFrom(n.Listen, n.Port).String()
	} else {
		in.Listen, in.Unix = socket, true
	}
	in.Protocol = n.Protocol
	in.Mux = n.Mux
	if err := c.extended(n, &in); err != nil {
		return in, err
	}
	if socket != "" {
		if err := option.ValidateUnixListener(in.Protocol, in.Transport); err != nil {
			return in, err
		}
	}
	if n.Network == "h2" || n.Network == "grpc" {
		var settings struct {
			Path, ServiceName string
			Host              json.RawMessage
		}
		if len(n.Settings) > 0 && json.Unmarshal(n.Settings, &settings) != nil {
			return in, errors.New("invalid HTTP/2 settings")
		}
		in.Transport = n.Network
		in.Path = settings.Path
		in.Service = settings.ServiceName
		if len(settings.Host) > 0 && json.Unmarshal(settings.Host, &in.Hosts) != nil {
			var host string
			if json.Unmarshal(settings.Host, &host) != nil {
				return in, errors.New("invalid HTTP/2 hosts")
			}
			if host != "" {
				in.Hosts = []string{host}
			}
		}
	}
	if n.Network == "ws" || n.Network == "httpupgrade" {
		var settings struct {
			Path    string
			Host    string
			Headers struct{ Host string }
		}
		if len(n.Settings) > 0 && json.Unmarshal(n.Settings, &settings) != nil {
			return in, errors.New("invalid HTTP transport settings")
		}
		in.Transport = n.Network
		in.Path = settings.Path
		in.Host = settings.Host
		if in.Host == "" {
			in.Host = settings.Headers.Host
		}
	}
	if n.Protocol == "anytls" && len(n.Padding) > 0 && string(n.Padding) != "null" {
		if json.Unmarshal(n.Padding, &in.Padding) != nil {
			var lines []string
			if json.Unmarshal(n.Padding, &lines) != nil {
				return in, errors.New("invalid AnyTLS padding scheme")
			}
			in.Padding = strings.Join(lines, "\n")
		}
	}
	var tlsConfig *option.TLS
	var err error
	if in.Reality == nil {
		tlsConfig, err = c.certificate(ctx, n)
	}
	if err != nil {
		return in, err
	}
	switch n.Protocol {
	case "mieru":
		in.Transport = strings.ToLower(n.Transport)
		in.Pattern = n.Pattern
	case "tuic":
		if tlsConfig == nil || n.Version != 5 {
			return in, errors.New("TUIC requires version 5 and TLS")
		}
		in.Version = n.Version
		in.TLS = tlsConfig
		in.Congestion = n.Congestion
		in.ALPN = n.ALPN
		in.ZeroRTT = n.ZeroRTT
		if n.Heartbeat != "" {
			if in.Heartbeat, err = time.ParseDuration(n.Heartbeat); err != nil {
				return in, err
			}
		}
		if n.AuthTimeout != "" {
			if in.AuthTimeout, err = time.ParseDuration(n.AuthTimeout); err != nil {
				return in, err
			}
		}
	case "hysteria2":
		if tlsConfig == nil {
			return in, errors.New("Hysteria 2 requires TLS")
		}
		in.TLS = tlsConfig
		in.Version = 2
		in.Obfs = n.Obfuscation
		in.UpMbps = n.Up
		in.DownMbps = n.Down
	case "vmess", "http", "socks", "anytls", "trojan", "naive":
		if in.Reality != nil {
			break
		}
		if n.TLS == 1 || n.Protocol == "trojan" || n.Protocol == "anytls" || n.Protocol == "naive" {
			if tlsConfig == nil {
				return in, errors.New("TLS configuration required")
			}
			in.TLS = tlsConfig
		}
	case "vless":
		if n.Decryption != "" && n.Decryption != "none" {
			in.Decryption = n.Decryption
		}
		if n.TLS == 1 {
			if tlsConfig == nil {
				return in, errors.New("missing VLESS certificate")
			}
			in.TLS = tlsConfig
		}
		if in.TLS == nil && in.Reality == nil && in.Decryption == "" && in.Transport != "xhttp" && in.Transport != "mkcp" {
			return in, errors.New("VLESS requires transport protection")
		}
		if n.Flow != "none" {
			in.Flow = n.Flow
		}
	case "shadowsocks":
		if n.Plugin != "" && n.Plugin != "none" {
			if err := c.plugin(n, &in, tlsConfig); err != nil {
				return in, err
			}
		}
		in.Method = n.Cipher
	case "snell":
		in.Version = n.Version
		in.Mode = n.Mode
		in.Obfs = n.Obfs
		in.Authentication = n.Auth
	default:
		return in, fmt.Errorf("protocol %q unavailable in this build", n.Protocol)
	}
	if n.TLSSettings.ECH.Enabled {
		if in.TLS == nil || p.TLS == nil {
			return in, errors.New("ECH requires TLS")
		}
		opt := *in.TLS
		opt.ECHFile = p.TLS.ECHFile
		if opt.ECHFile == "" && n.TLSSettings.ECH.Key == "" {
			return in, errors.New("missing ECH key")
		}
		if opt.ECHFile == "" {
			opt.ECH = []byte(n.TLSSettings.ECH.Key)
		}
		in.TLS = &opt
	}
	return in, nil
}
