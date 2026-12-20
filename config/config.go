package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mio/adapter/yaml"
)

type Config struct {
	Log   Log `yaml:"log"`
	State struct {
		Path       string        `yaml:"path"`
		StoreDNS   DNSStore      `yaml:"store-dns"`
		Checkpoint time.Duration `yaml:"traffic-checkpoint-interval"`
	} `yaml:"state"`
	Limits struct {
		Connections int `yaml:"max-connections"`
		UDP         int `yaml:"max-udp-sessions"`
		UDPPerIP    int `yaml:"max-udp-sessions-per-ip"`
		Handshakes  int `yaml:"max-handshakes"`
		Streams     int `yaml:"max-streams"`
		Users       int `yaml:"max-users-per-node"`
		Buffers     struct {
			TCP   Size `yaml:"tcp-relay"`
			Idle  Size `yaml:"idle"`
			Queue Size `yaml:"udp-queue"`
		} `yaml:"buffers"`
	} `yaml:"limits"`
	Timeouts struct {
		Handshake time.Duration `yaml:"handshake"`
		Idle      time.Duration `yaml:"tcp-idle"`
		UDP       time.Duration `yaml:"udp-idle"`
		HalfClose time.Duration `yaml:"half-close"`
		Shutdown  time.Duration `yaml:"shutdown"`
	} `yaml:"timeouts"`
	DNS   DNS `yaml:"dns"`
	Route struct {
		Strategy        DialStrategy  `yaml:"strategy"`
		Concurrent      bool          `yaml:"concurrent-dial"`
		BlockBitTorrent bool          `yaml:"block-bittorrent"`
		DialTimeout     time.Duration `yaml:"dial-timeout"`
		Sets            []RuleSet     `yaml:"rule-sets"`
		Rules           []Rule        `yaml:"rules"`
		Final           string        `yaml:"final"`
	} `yaml:"route"`
	Outbounds []Outbound `yaml:"outbounds"`
	Inbounds  []Inbound  `yaml:"-"`
	Panels    []Panel    `yaml:"-"`
}

type fileConfig struct {
	*Config  `yaml:",inline"`
	Panels   []panelOptions   `yaml:"panels"`
	Inbounds []inboundOptions `yaml:"inbounds"`
}

type Panel struct {
	Group            string `json:"-"`
	RealityTargets   []string
	Plugins          map[string]Plugin
	WSHost           string
	UnixDir          string
	ListenUnix       string `json:",omitempty"`
	ListenPort       *bool  `json:",omitempty"`
	Variant          string
	AllowRoutes      bool
	AllowedOutbounds []string
	AllowCustom      bool
	RateScope        string
	DeviceLimit      *bool
	Snapshot         PanelSnapshot
	Report           PanelReport
	Retry            PanelRetry
	AutoPull         bool
	AutoPush         bool

	Name      string
	Enabled   *bool
	Type      string
	Mode      string
	Version   int
	URL       string
	NodeID    int64
	MachineID int64
	Protocol  string
	Protocols []string
	Ports     []uint16
	Token     string `json:"-"`
	TokenFile string
	Sync      string
	Pull      time.Duration
	Push      time.Duration
	Timeout   time.Duration
	MaxStale  time.Duration
	TLS       *TLS
}

type PanelSnapshot struct {
	Enabled *bool  `yaml:"enabled"`
	Key     string `yaml:"encryption-key-file"`
}

type PanelReport struct {
	Traffic *bool `yaml:"traffic"`
	Online  *bool `yaml:"online-users"`
	Devices *bool `yaml:"online-devices"`
	Status  *bool `yaml:"node-status"`
	Metrics *bool `yaml:"node-metrics"`
	Machine *bool `yaml:"machine-status"`
}

type PanelRetry struct {
	Initial time.Duration `yaml:"initial-delay"`
	Max     time.Duration `yaml:"max-delay"`
	Jitter  float64       `yaml:"jitter-ratio"`
}

func (p *Panel) ValidateToken() error {
	if (p.Token == "") == (p.TokenFile == "") {
		return errors.New("panel requires exactly one of api.token or api.token-file")
	}
	if len(p.Token) > 4096 || strings.TrimSpace(p.Token) != p.Token || strings.ContainsAny(p.Token, "\r\n\x00") {
		return errors.New("invalid panel api.token")
	}
	return nil
}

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

type Proxy struct {
	Host                                   string
	Port                                   uint16
	TLS                                    bool
	ServerName, Username, Password, Method string
}

type DialStrategy string

const (
	PreferIPv4 DialStrategy = "prefer-ipv4"
	PreferIPv6 DialStrategy = "prefer-ipv6"
	OnlyIPv4   DialStrategy = "only-ipv4"
	OnlyIPv6   DialStrategy = "only-ipv6"
)

func (s *DialStrategy) UnmarshalText(text []byte) error {
	switch v := DialStrategy(text); v {
	case PreferIPv4, PreferIPv6, OnlyIPv4, OnlyIPv6:
		*s = v
		return nil
	default:
		return errors.New("expected prefer-ipv4, prefer-ipv6, only-ipv4 or only-ipv6")
	}
}

type Outbound struct {
	Proxy Proxy      `yaml:"-"`
	Name  string     `yaml:"name"`
	Type  string     `yaml:"type"`
	Bind  netip.Addr `yaml:"bind-address"`
}

type RuleSet struct {
	Name     string        `yaml:"name"`
	Type     string        `yaml:"type"`
	Format   string        `yaml:"format"`
	Path     string        `yaml:"path"`
	URL      string        `yaml:"url"`
	Interval time.Duration `yaml:"update-interval"`
}

type Rule struct {
	Sets     []string       `yaml:"rule-set"`
	Domain   []string       `yaml:"domain"`
	Suffix   []string       `yaml:"domain-suffix"`
	Keyword  []string       `yaml:"domain-keyword"`
	Regex    []string       `yaml:"domain-regex"`
	IP       []netip.Prefix `yaml:"ip-cidr"`
	Source   []netip.Prefix `yaml:"source-ip-cidr"`
	Port     []uint16       `yaml:"port"`
	Inbound  string         `yaml:"inbound"`
	Protocol string         `yaml:"protocol"`
	User     []UserRef      `yaml:"user"`
	Network  string         `yaml:"network"`
	Action   string         `yaml:"action"`
	Outbound string         `yaml:"outbound"`
}

type TLS struct {
	ECH      []byte    `yaml:"-"`
	ECHFile  string    `yaml:"ech-key-file"`
	RenewAt  time.Time `yaml:"-"`
	Agree    bool      `yaml:"agree-terms"`
	HTTPPort uint16    `yaml:"http-port"`
	DNSZone  string    `yaml:"dns-zone"`
	DNSToken string    `yaml:"dns-token-file"`
	Allowed  []string  `yaml:"allowed-cert-modes"`
	Domains  []string  `yaml:"allowed-domains"`
	Cert     []byte    `yaml:"-"`
	Key      []byte    `yaml:"-"`
	CertFile string    `yaml:"cert-file"`
	KeyFile  string    `yaml:"key-file"`
}

type QUIC struct {
	Streams      int64         `yaml:"max-streams"`
	Idle         time.Duration `yaml:"max-idle-timeout"`
	StreamWindow Size          `yaml:"max-stream-receive-window"`
	ConnWindow   Size          `yaml:"max-connection-receive-window"`
}

type Multiplex struct {
	Enabled  bool   `json:"enabled"`
	Padding  bool   `json:"padding"`
	Protocol string `json:"protocol"`
	Brutal   struct {
		Enabled bool   `json:"enabled"`
		Up      uint64 `json:"up_mbps"`
		Down    uint64 `json:"down_mbps"`
	} `json:"brutal"`
}

type Inbound struct {
	Reality        *Reality
	Decryption     string
	DecryptionFile string
	XHTTP          HTTPOptions
	KCP            KCPOptions
	Plugin         *Plugin
	Service        string
	Hosts          []string
	Mux            Multiplex
	Path           string
	Host           string
	Unix           bool
	ListenUnix     string `json:",omitempty"`
	Flow           string
	Congestion     string
	Heartbeat      time.Duration
	AuthTimeout    time.Duration
	ZeroRTT        bool
	ALPN           []string
	Pattern        string
	Padding        string
	UserID         int64
	PSK            string
	QUIC           QUIC
	ObfsPassword   string
	UpMbps         int64
	DownMbps       int64
	Name           string
	Enabled        *bool
	Protocol       string
	Listen         string
	Network        []string
	Transport      string
	TLS            *TLS
	Version        int
	Mode           string
	Obfs           string
	Authentication string
	Method         string
	ServerKey      string `json:"-"`
	ServerKeyFile  string
	Users          []User
}

type User struct {
	Name           string      `yaml:"-" json:"-"`
	Inline         userSecrets `yaml:",inline" json:"-"`
	UserKey        string      `yaml:"userkey-file"`
	Username       string      `yaml:"username-file"`
	Password       string      `yaml:"password-file"`
	MaxUDP         int         `yaml:"-"`
	ID             int64       `yaml:"-"`
	UUID           string      `yaml:"uuid-file"`
	PSK            string      `yaml:"psk-file"`
	Key            string      `yaml:"key-file"`
	MaxConnections int         `yaml:"-"`
	Rate           userRate    `yaml:"-"`
}

func (in Inbound) Active() bool { return in.Enabled == nil || *in.Enabled }

func ReadFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fmt.Errorf("%s must be a regular file of at most %d bytes", path, max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return data, err
}

func Load(path string) (Config, error) {
	return LoadWithStateDir(path, "")
}

func LoadWithStateDir(path, stateDir string) (Config, error) {
	return LoadWithDirs(path, "", stateDir)
}

func LoadWithDirs(path, workDir, stateDir string) (Config, error) {
	dir := filepath.Dir(path)
	if workDir != "" {
		if !filepath.IsAbs(workDir) {
			return Config{}, errors.New("working directory must be absolute")
		}
		dir = workDir
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		if stateDir != "" && !filepath.IsAbs(stateDir) {
			stateDir = filepath.Join(dir, stateDir)
		}
	}
	raw, err := ReadFile(path, 8<<20)
	if err != nil {
		return Config{}, err
	}
	c, err := decode(raw, dir, stateDir, workDir != "")
	if err == nil && c.Log.File() && sameFile(c.Log.Output, path) {
		return c, errors.New("log.output cannot overwrite the configuration")
	}
	return c, err
}

func Decode(raw []byte, dir string) (Config, error) {
	return decode(raw, dir, "", false)
}

func decode(raw []byte, dir, stateDir string, relativePlugins bool) (Config, error) {
	var c Config
	file := fileConfig{Config: &c}
	c.Log = defaultLog()
	c.State.Path = "state.db"
	c.State.StoreDNS.Flush = 5 * time.Second
	c.State.StoreDNS.Pending = 8 << 20
	c.State.Checkpoint = 5 * time.Second
	c.Limits.Connections = 2000
	c.Limits.UDP = 2000
	c.Limits.UDPPerIP = 128
	c.Limits.Handshakes = 128
	c.Limits.Streams = 4000
	c.Limits.Users = 50000
	c.Limits.Buffers.TCP = 96 << 20
	c.Limits.Buffers.Idle = 16 << 20
	c.Limits.Buffers.Queue = 16 << 20
	c.Timeouts.Handshake = 8 * time.Second
	c.Timeouts.UDP = 2 * time.Minute
	c.Timeouts.Idle = 30 * time.Minute
	c.Timeouts.HalfClose = 30 * time.Second
	c.Timeouts.Shutdown = 15 * time.Second
	c.Route.DialTimeout = 5 * time.Second
	c.Route.Concurrent = true
	c.Route.Final = "direct"
	c.DNS.Timeout = 3 * time.Second
	c.DNS.Cache.Enabled = true
	c.DNS.Cache.NegativeTTL = 30 * time.Second
	cache := &c.DNS.Cache
	cache.Prefetch.Ratio = 0.1
	cache.Prefetch.Jitter = 2 * time.Second
	cache.Prefetch.Retry = 30 * time.Second
	cache.Optimistic.MaxStale = 5 * time.Minute
	cache.Optimistic.Retry = 30 * time.Second
	c.DNS.Listener.Network = []string{"udp", "tcp"}
	c.DNS.Listener.Listen = "127.0.0.1:5354"
	if err := yaml.DecodeConfig(raw, &file); err != nil {
		return c, err
	}
	if c.State.Path == "" {
		return c, errors.New("state.path cannot be empty")
	}
	store := c.State.StoreDNS
	if store.Flush < time.Millisecond || store.Flush > 24*time.Hour {
		return c, errors.New("state.store-dns.flush-interval must be in range 1ms..24h")
	}
	if store.Pending < 1 || store.Pending > 1<<30 {
		return c, errors.New("state.store-dns.max-pending-bytes must be positive and at most 1GiB")
	}
	if store.Enabled && (!cache.Enabled || len(c.DNS.Servers) == 0) {
		return c, errors.New("state.store-dns requires dns.cache.enabled and dns.servers")
	}
	for _, limit := range []struct {
		name  string
		value int
	}{
		{"max-connections", c.Limits.Connections}, {"max-udp-sessions", c.Limits.UDP}, {"max-udp-sessions-per-ip", c.Limits.UDPPerIP},
		{"max-handshakes", c.Limits.Handshakes}, {"max-streams", c.Limits.Streams}, {"max-users-per-node", c.Limits.Users},
	} {
		if limit.value < 1 || limit.value > 1000000 {
			return c, fmt.Errorf("limits.%s: expected 1..1000000", limit.name)
		}
	}
	for _, timeout := range []struct {
		name  string
		value time.Duration
	}{
		{"state.traffic-checkpoint-interval", c.State.Checkpoint}, {"route.dial-timeout", c.Route.DialTimeout},
		{"timeouts.handshake", c.Timeouts.Handshake}, {"timeouts.tcp-idle", c.Timeouts.Idle}, {"timeouts.udp-idle", c.Timeouts.UDP},
		{"timeouts.half-close", c.Timeouts.HalfClose}, {"timeouts.shutdown", c.Timeouts.Shutdown}, {"dns.query-timeout", c.DNS.Timeout},
		{"dns.cache.prefetch.retry-interval", cache.Prefetch.Retry}, {"dns.cache.optimistic.max-stale", cache.Optimistic.MaxStale},
		{"dns.cache.optimistic.retry-interval", cache.Optimistic.Retry},
	} {
		if timeout.value < time.Millisecond || timeout.value > 24*time.Hour {
			return c, fmt.Errorf("%s: duration outside 1ms..24h", timeout.name)
		}
	}
	if c.Limits.Buffers.Queue < 65536 || c.Limits.Buffers.Queue > 1<<34 {
		return c, errors.New("limits.buffers.udp-queue: expected 64KiB..16GiB")
	}
	if c.DNS.Cache.NegativeTTL < 0 {
		return c, errors.New("dns.cache.negative-ttl-max cannot be negative")
	}
	if (cache.Prefetch.Enabled || cache.Optimistic.Enabled) && (!cache.Enabled || len(c.DNS.Servers) == 0) {
		return c, errors.New("advanced DNS caching requires dns.cache.enabled and dns.servers")
	}
	if math.IsNaN(cache.Prefetch.Ratio) || cache.Prefetch.Ratio <= 0 || cache.Prefetch.Ratio >= 1 {
		return c, errors.New("dns.cache.prefetch.remaining-ttl-ratio must be between 0 and 1")
	}
	if cache.Prefetch.Jitter < 0 || cache.Prefetch.Jitter > time.Hour {
		return c, errors.New("dns.cache.prefetch.jitter must be in range 0s..1h")
	}
	for i, name := range cache.Prefetch.Domains {
		if !ValidDomain(name) {
			return c, fmt.Errorf("dns.cache.prefetch.domains[%d]: invalid domain", i)
		}
	}
	if c.DNS.Listener.Enabled {
		if _, err := netip.ParseAddrPort(c.DNS.Listener.Listen); err != nil {
			return c, fmt.Errorf("dns.listener.listen: %w", err)
		}
		seen := map[string]bool{}
		for _, n := range c.DNS.Listener.Network {
			if (n != "udp" && n != "tcp") || seen[n] {
				return c, errors.New("dns.listener.network: invalid or duplicate network")
			}
			seen[n] = true
		}
		if len(seen) == 0 || len(c.DNS.Servers) == 0 {
			return c, errors.New("DNS listener requires network and servers")
		}
	}
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(dir, *path)
		}
	}
	if stateDir == "" {
		resolve(&c.State.Path)
	} else {
		if !filepath.IsAbs(stateDir) {
			return c, errors.New("state directory must be absolute")
		}
		if !filepath.IsAbs(c.State.Path) {
			c.State.Path = filepath.Join(stateDir, c.State.Path)
		}
		rel, err := filepath.Rel(stateDir, c.State.Path)
		if err != nil || !filepath.IsLocal(rel) || rel == "." {
			return c, errors.New("state.path must name a file inside the state directory")
		}
		c.State.Path = filepath.Join(stateDir, rel)
		for path := c.State.Path; path != filepath.Clean(stateDir); path = filepath.Dir(path) {
			info, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return c, err
			}
			if path == c.State.Path && !info.Mode().IsRegular() || path != c.State.Path && !info.IsDir() {
				return c, errors.New("state.path must be a regular file with no symbolic links")
			}
		}
	}
	if err := c.Log.validate(dir, c.State.Path); err != nil {
		return c, err
	}
	for i := range c.Route.Sets {
		set := &c.Route.Sets[i]
		resolve(&set.Path)
		if set.Type == "remote" && set.Interval == 0 {
			set.Interval = 24 * time.Hour
		}
	}
	names := map[string]bool{}
	addresses := map[string]bool{}
	sockets := map[string]bool{}
	socket := func(name, protocol string, path *string) error {
		if *path == "" {
			return nil
		}
		if err := ValidateUnixListener(protocol, ""); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		_, file := filepath.Split(*path)
		if strings.TrimSpace(file) == "" || file == "." || file == ".." || strings.ContainsAny(*path, "\x00\r\n") {
			return fmt.Errorf("%s: invalid listen-unix path", name)
		}
		resolve(path)
		full, err := filepath.Abs(*path)
		if err != nil || len(full) > 107 {
			return fmt.Errorf("%s: listen-unix requires a path of at most 107 bytes", name)
		}
		if sockets[full] || sameFile(full, c.State.Path) || c.Log.File() && sameFile(full, c.Log.Output) {
			return fmt.Errorf("%s: conflicting listen-unix path %q", name, full)
		}
		sockets[full] = true
		*path = full
		return nil
	}
	for i, options := range file.Inbounds {
		in, err := options.inbound()
		if err != nil {
			return c, fmt.Errorf("inbounds[%d].%w", i, err)
		}
		if in.Name == "" || strings.ContainsAny(in.Name, "/\x00:") || len(in.Name) > 128 || names[in.Name] {
			return c, fmt.Errorf("inbounds[%d].name: invalid or duplicate inbound name", i)
		}
		names[in.Name] = true
		if !in.Active() {
			c.Inbounds = append(c.Inbounds, in)
			continue
		}
		if err := socket(in.Name, in.Protocol, &in.ListenUnix); err != nil {
			return c, err
		}
		if in.Listen == "" && in.ListenUnix != "" {
			in.Listen, in.Unix = in.ListenUnix, true
		} else {
			if addresses[in.Listen] {
				return c, fmt.Errorf("inbounds[%d].listen: duplicate listen address", i)
			}
			addresses[in.Listen] = true
		}
		if relativePlugins && in.Plugin != nil {
			resolve(&in.Plugin.Path)
		}
		if err := in.Validate(); err != nil {
			return c, fmt.Errorf("inbounds[%d].%w", i, err)
		}
		resolve(&in.DecryptionFile)
		if in.Reality != nil {
			resolve(&in.Reality.KeyFile)
		}
		resolve(&in.PSK)
		resolve(&in.ObfsPassword)
		if len(in.Users) == 0 || len(in.Users) > c.Limits.Users {
			return c, fmt.Errorf("inbounds[%d].users: invalid user count", i)
		}
		for j := range in.Users {
			u := &in.Users[j]
			if err := u.validate(in.Protocol, in.Authentication); err != nil {
				if options.Users == nil {
					return c, fmt.Errorf("inbounds[%d].%w", i, err)
				}
				return c, fmt.Errorf("inbounds[%d].users[%d].%w", i, j, err)
			}
			resolve(&u.UUID)
			resolve(&u.Key)
			resolve(&u.PSK)
			resolve(&u.UserKey)
			resolve(&u.Username)
			resolve(&u.Password)
		}
		if in.TLS != nil {
			resolve(&in.TLS.CertFile)
			resolve(&in.TLS.KeyFile)
			resolve(&in.TLS.ECHFile)
		}
		resolve(&in.ServerKeyFile)
		c.Inbounds = append(c.Inbounds, in)
	}
	panels, err := expandPanels(file.Panels, names)
	if err != nil {
		return c, err
	}
	c.Panels = panels
	for i := range c.Panels {
		p := &c.Panels[i]
		resolve(&p.Snapshot.Key)
		if err := socket(p.Name, p.Protocol, &p.ListenUnix); err != nil {
			return c, err
		}
		resolve(&p.TokenFile)
		resolve(&p.UnixDir)
		if relativePlugins {
			for name, plugin := range p.Plugins {
				resolve(&plugin.Path)
				p.Plugins[name] = plugin
			}
		}
		if p.TLS != nil {
			resolve(&p.TLS.DNSToken)
			resolve(&p.TLS.CertFile)
			resolve(&p.TLS.KeyFile)
			resolve(&p.TLS.ECHFile)
		}
	}
	if len(addresses) == 0 && len(sockets) == 0 && !c.DNS.Listener.Enabled && len(c.Panels) == 0 {
		return c, errors.New("no active listeners")
	}
	return c, nil
}

func Rate(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	for suffix, scale := range map[string]int64{"Kbps": 125, "Mbps": 125000, "Gbps": 125000000} {
		if v, ok := strings.CutSuffix(s, suffix); ok {
			n, err := strconv.ParseInt(v, 10, 32)
			if err == nil && n > 0 {
				return n * scale, nil
			}
		}
	}
	return 0, fmt.Errorf("invalid rate %q", s)
}

func Host(addr net.Addr) netip.Addr {
	a, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	return a.Addr().Unmap()
}

type Size int64

func (s *Size) UnmarshalJSON(data []byte) error {
	n, err := strconv.ParseInt(string(data), 10, 64)
	if err == nil {
		*s = Size(n)
	}
	return err
}

func (s *Size) UnmarshalText(text []byte) error {
	input := string(text)
	for suffix, scale := range map[string]int64{"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30} {
		if value, ok := strings.CutSuffix(input, suffix); ok {
			n, err := strconv.ParseUint(value, 10, 32)
			if err == nil {
				*s = Size(int64(n) * scale)
				return nil
			}
		}
	}
	return errors.New("expected a non-negative integer size in KiB, MiB or GiB")
}
