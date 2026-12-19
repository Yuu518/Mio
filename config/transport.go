package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type Reality struct {
	ServerName string `yaml:"server-name"`
	Target     string `yaml:"target"`
	ShortID    string `yaml:"short-id"`
	KeyFile    string `yaml:"private-key-file"`
	Key        string `yaml:"-"`
	PublicKey  string `yaml:"-"`
}
type Plugin struct {
	Name    string   `yaml:"name"`
	Path    string   `yaml:"path"`
	Options string   `yaml:"options"`
	Args    []string `yaml:"args"`
}
type HTTPOptions struct {
	Mode        string `yaml:"mode" json:"mode"`
	NoGRPC      bool   `yaml:"no-grpc-header" json:"noGRPCHeader"`
	NoSSE       bool   `yaml:"no-sse-header" json:"noSSEHeader"`
	Padding     string `yaml:"padding-bytes" json:"xPaddingBytes"`
	MaxBuffered int64  `yaml:"max-buffered-posts" json:"scMaxBufferedPosts"`
}
type KCPOptions struct {
	MTU        uint32 `yaml:"mtu" json:"mtu"`
	TTI        uint32 `yaml:"tti" json:"tti"`
	Up         uint32 `yaml:"uplink-capacity" json:"uplinkCapacity"`
	Down       uint32 `yaml:"downlink-capacity" json:"downlinkCapacity"`
	Window     uint32 `yaml:"max-sending-window" json:"maxSendingWindow"`
	Multiplier uint32 `yaml:"cwnd-multiplier" json:"cwndMultiplier"`
	Seed       string `yaml:"seed" json:"seed"`
	Header     struct {
		Type string `yaml:"type" json:"type"`
	} `yaml:"header" json:"header"`
}

func (in Inbound) checkTransport() error {
	if in.Reality != nil && (in.TLS != nil || in.Protocol != "vless" && in.Protocol != "trojan" || in.Transport == "mkcp") {
		return errors.New("reality: invalid protocol, TLS or transport combination")
	}
	if (in.Decryption != "" || in.DecryptionFile != "") && in.Protocol != "vless" {
		return errors.New("decryption requires VLESS")
	}
	if p := in.Plugin; p != nil {
		a, err := netip.ParseAddrPort(in.Listen)
		if err != nil || a.Port() == 0 || in.Unix || in.Protocol != "shadowsocks" || in.Transport != "" && in.Transport != "tcp" || !in.Allows("tcp") || in.TLS != nil || p.Name == "" || !filepath.IsAbs(p.Path) || strings.ContainsRune(p.Options+strings.Join(p.Args, ""), 0) || p.Name == "kcptun" && in.Allows("udp") {
			return errors.New("plugin: invalid Shadowsocks plugin configuration")
		}
		if info, err := os.Stat(p.Path); err != nil || !info.Mode().IsRegular() {
			return errors.New("invalid Shadowsocks plugin executable")
		}
	}
	if in.Transport != "xhttp" && in.XHTTP != (HTTPOptions{}) || in.Transport != "mkcp" && in.KCP != (KCPOptions{}) {
		return errors.New("mismatched transport options")
	}
	h := in.XHTTP
	if !slices.Contains([]string{"", "auto", "packet-up", "stream-up", "stream-one"}, h.Mode) || h.MaxBuffered < 0 || h.MaxBuffered > 256 {
		return errors.New("transport: invalid XHTTP settings")
	}
	k := in.KCP
	if k.MTU != 0 && (k.MTU < 576 || k.MTU > 1460) || k.TTI != 0 && (k.TTI < 10 || k.TTI > 100) || k.Up > 4095 || k.Down > 4095 || k.Window > 64<<20 || k.Window != 0 && k.Window < 65536 || k.Multiplier > 100 {
		return errors.New("transport: invalid mKCP settings")
	}
	return nil
}
