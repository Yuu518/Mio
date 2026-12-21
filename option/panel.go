package option

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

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
	Initial time.Duration
	Max     time.Duration
	Jitter  float64
}

type panelPlugin struct {
	Path    string   `yaml:"path"`
	Options string   `yaml:"options"`
	Args    []string `yaml:"args"`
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

type panelOptions struct {
	Name      string      `yaml:"name"`
	Enabled   *bool       `yaml:"enabled"`
	MachineID *int64      `yaml:"machine-id"`
	Nodes     []panelNode `yaml:"nodes"`
	API       struct {
		Version   *int          `yaml:"version"`
		Variant   string        `yaml:"variant"`
		URL       string        `yaml:"url"`
		Token     string        `yaml:"token" json:"-"`
		TokenFile string        `yaml:"token-file"`
		Timeout   time.Duration `yaml:"timeout"`
	} `yaml:"api"`
	Permissions struct {
		Protocols      []string               `yaml:"protocols"`
		Ports          []uint16               `yaml:"ports"`
		AcceptRoutes   bool                   `yaml:"accept-routes"`
		LocalOutbounds []string               `yaml:"local-outbounds"`
		AcceptCustom   bool                   `yaml:"accept-custom-outbounds"`
		RealityTargets []string               `yaml:"reality-targets"`
		Plugins        map[string]panelPlugin `yaml:"plugins"`
		UnixDir        string                 `yaml:"unix-socket-dir"`
		WSHost         string                 `yaml:"websocket-host"`
	} `yaml:"permissions"`
	Sync struct {
		Mode     string        `yaml:"mode"`
		Pull     time.Duration `yaml:"pull-interval"`
		MaxStale time.Duration `yaml:"max-stale"`
	} `yaml:"sync"`
	Report struct {
		PanelReport `yaml:",inline"`
		Interval    time.Duration `yaml:"interval"`
	} `yaml:"report"`
	UserPolicy struct {
		RateScope   string `yaml:"rate-limit-scope"`
		DeviceLimit *bool  `yaml:"enforce-device-limit"`
	} `yaml:"user-policy"`
	Snapshot PanelSnapshot `yaml:"snapshot"`
	TLS      *TLS          `yaml:"node-tls"`
}

type panelNode struct {
	ID         int64  `yaml:"id"`
	Name       string `yaml:"name"`
	Protocol   string `yaml:"protocol"`
	Enabled    *bool  `yaml:"enabled"`
	ListenUnix string `yaml:"listen-unix"`
	ListenPort *bool  `yaml:"use-panel-port"`
	TLS        *TLS   `yaml:"tls"`
}

func (o panelOptions) panel() Panel {
	a, p := o.API, o.Permissions
	version := 2
	if a.Version != nil {
		version = *a.Version
	}
	var plugins map[string]Plugin
	if p.Plugins != nil {
		plugins = make(map[string]Plugin, len(p.Plugins))
		for name, plugin := range p.Plugins {
			plugins[name] = Plugin{Path: plugin.Path, Options: plugin.Options, Args: plugin.Args}
		}
	}
	return Panel{
		Name: o.Name, Type: "xboard", Enabled: o.Enabled, TLS: o.TLS, Snapshot: o.Snapshot,
		Version: version, Variant: a.Variant, URL: a.URL, Token: a.Token, TokenFile: a.TokenFile, Timeout: a.Timeout,
		Protocols: p.Protocols, Ports: p.Ports, RealityTargets: p.RealityTargets, Plugins: plugins,
		WSHost: p.WSHost, UnixDir: p.UnixDir, AllowRoutes: p.AcceptRoutes,
		AllowedOutbounds: p.LocalOutbounds, AllowCustom: p.AcceptCustom,
		Sync: o.Sync.Mode, Pull: o.Sync.Pull, MaxStale: o.Sync.MaxStale,
		Push: o.Report.Interval, Report: o.Report.PanelReport,
		RateScope: o.UserPolicy.RateScope, DeviceLimit: o.UserPolicy.DeviceLimit,
	}
}

func validPanelName(name string) bool {
	return name != "" && len(name) <= 128 && !strings.ContainsAny(name, "/\x00:")
}

func expandPanels(panels []panelOptions, names map[string]bool) ([]Panel, error) {
	var out []Panel
	for index, o := range panels {
		p := o.panel()
		if !validPanelName(p.Name) || names[p.Name] {
			return nil, fmt.Errorf("panels[%d].name: invalid or duplicate panel name", index)
		}
		names[p.Name] = true
		if (o.MachineID != nil) == (o.Nodes != nil) {
			return nil, fmt.Errorf("panels[%d]: specify exactly one of machine-id or nodes", index)
		}
		if o.MachineID != nil && *o.MachineID <= 0 {
			return nil, fmt.Errorf("panels[%d].machine-id: expected a positive ID", index)
		}
		if o.Nodes != nil && len(o.Nodes) == 0 {
			return nil, fmt.Errorf("panels[%d].nodes: expected at least one node", index)
		}
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		if err := p.prepare(o.MachineID != nil); err != nil {
			return nil, fmt.Errorf("panels[%d].%w", index, err)
		}
		if o.MachineID != nil {
			p.Mode, p.MachineID = "machine", *o.MachineID
			out = append(out, p)
			continue
		}
		ids := make(map[int64]bool, len(o.Nodes))
		for i, n := range o.Nodes {
			if n.ID <= 0 || ids[n.ID] {
				return nil, fmt.Errorf("panels[%d].nodes[%d].id: invalid or duplicate node ID %d", index, i, n.ID)
			}
			ids[n.ID] = true
			if n.Enabled != nil && !*n.Enabled {
				continue
			}
			if n.Protocol == "" || len(p.Protocols) != 0 && !slices.Contains(p.Protocols, n.Protocol) {
				return nil, fmt.Errorf("panels[%d].nodes[%d].protocol: missing or disallowed by permissions.protocols", index, i)
			}
			if p.Variant == "tidalab" && n.Protocol != "trojan" && n.Protocol != "shadowsocks" {
				return nil, fmt.Errorf("panels[%d].nodes[%d].protocol: tidalab requires trojan or shadowsocks", index, i)
			}
			if n.ListenPort != nil && !*n.ListenPort && n.ListenUnix == "" {
				return nil, fmt.Errorf("panels[%d].nodes[%d].use-panel-port: false requires listen-unix", index, i)
			}
			child := p
			if len(child.Protocols) == 0 {
				child.Protocols = []string{n.Protocol}
			}
			child.Group = p.Name
			child.Name = n.Name
			if child.Name == "" {
				child.Name = p.Name + "-" + strconv.FormatInt(n.ID, 10)
			}
			if !validPanelName(child.Name) || names[child.Name] {
				return nil, fmt.Errorf("panels[%d].nodes[%d].name: invalid or duplicate node name", index, i)
			}
			names[child.Name] = true
			child.Mode = "node"
			child.NodeID = n.ID
			child.Protocol = n.Protocol
			child.ListenUnix = n.ListenUnix
			child.ListenPort = n.ListenPort
			child.Plugins = maps.Clone(p.Plugins)
			if n.TLS != nil {
				child.TLS = n.TLS
			} else if p.TLS != nil {
				tls := *p.TLS
				child.TLS = &tls
			}
			out = append(out, child)
		}
	}
	return out, nil
}

func (p *Panel) prepare(machine bool) error {
	if p.Version != 1 && p.Version != 2 {
		return errors.New("api.version: expected 1 or 2")
	}
	if p.Sync != "" && p.Sync != "poll" && p.Sync != "auto" && p.Sync != "delta" {
		return errors.New("sync.mode: expected poll, auto or delta")
	}
	if p.Version == 1 {
		if machine {
			return errors.New("machine-id: requires api.version 2")
		}
		if p.Sync != "" && p.Sync != "poll" {
			return errors.New("sync.mode: XBoard V1 requires poll")
		}
		if p.Variant == "" {
			p.Variant = "uniproxy"
		}
		if p.Variant != "uniproxy" && p.Variant != "tidalab" {
			return errors.New("api.variant: expected uniproxy or tidalab")
		}
	} else if p.Variant != "" {
		return errors.New("api.variant: applies to XBoard V1")
	}
	if p.RateScope != "" && p.RateScope != "node-user" && p.RateScope != "panel-user" {
		return errors.New("user-policy.rate-limit-scope: expected node-user or panel-user")
	}
	if err := p.ValidateToken(); err != nil {
		return fmt.Errorf("api.token: %w", err)
	}
	for i, port := range p.Ports {
		if port == 0 {
			return fmt.Errorf("permissions.ports[%d]: invalid panel port", i)
		}
	}
	if p.MaxStale < 0 || p.MaxStale > 0 && p.MaxStale < time.Second {
		return errors.New("sync.max-stale: expected 0s or at least 1s")
	}
	p.Retry = PanelRetry{Initial: 2 * time.Second, Max: 2 * time.Minute, Jitter: 0.2}
	p.AutoPull, p.AutoPush = p.Pull == 0, p.Push == 0
	for _, d := range []struct {
		name     string
		value    *time.Duration
		fallback time.Duration
	}{
		{"sync.pull-interval", &p.Pull, time.Minute}, {"report.interval", &p.Push, time.Minute}, {"api.timeout", &p.Timeout, 10 * time.Second},
	} {
		if *d.value == 0 {
			*d.value = d.fallback
		}
		if *d.value < time.Second || *d.value > 24*time.Hour {
			return fmt.Errorf("%s: expected 1s..24h", d.name)
		}
	}
	return nil
}
