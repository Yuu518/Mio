package option

import (
	"errors"
	"slices"
	"strings"
	"time"

	"mio/constant"
)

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

func (in Inbound) Active() bool { return in.Enabled == nil || *in.Enabled }

func (in Inbound) Allows(network string) bool {
	return len(in.Network) == 0 || slices.Contains(in.Network, network)
}

func ValidateUnixListener(protocol, transport string) error {
	if protocol != constant.TypeTrojan && protocol != constant.TypeVMess {
		return errors.New("listen-unix requires trojan or vmess")
	}
	if transport == "xhttp" || transport == "mkcp" {
		return errors.New("XHTTP and mKCP require an IP port and cannot use listen-unix")
	}
	return nil
}

func (in Inbound) Validate() error {
	if in.Unix || in.ListenUnix != "" {
		if err := ValidateUnixListener(in.Protocol, in.Transport); err != nil {
			return err
		}
	}
	if err := in.checkTransport(); err != nil {
		return err
	}
	if in.Flow != "" && (in.Protocol != constant.TypeVLESS || in.Transport != "" && in.Transport != constant.NetworkTCP) {
		return errors.New("flow: requires VLESS TCP")
	}
	if in.Protocol != constant.TypeSnell && (in.PSK != "" || in.UserID != 0) {
		return errors.New("unexpected Snell credentials")
	}
	if in.Protocol != constant.TypeTUIC && in.Protocol != constant.TypeHysteria2 && (in.QUIC != (QUIC{}) || in.ObfsPassword != "" || in.UpMbps != 0 || in.DownMbps != 0) {
		return errors.New("unexpected QUIC settings")
	}
	stream := in.Protocol == constant.TypeVMess || in.Protocol == constant.TypeVLESS || in.Protocol == constant.TypeTrojan
	upgrade := in.Transport == "ws" || in.Transport == "httpupgrade" || in.Transport == "h2" || in.Transport == "xhttp"
	if in.Transport == "grpc" && (in.Service == "" || strings.ContainsAny(in.Service, "/?#")) || in.Service != "" && in.Transport != "grpc" || len(in.Hosts) > 0 && in.Transport != "h2" {
		return errors.New("transport.service-name: invalid HTTP/2 transport settings")
	}
	if in.Mux.Enabled && (!stream || in.Mux.Protocol != "" && !slices.Contains([]string{"smux", "yamux", "h2mux"}, in.Mux.Protocol)) {
		return errors.New("multiplex.protocol: invalid multiplex settings")
	}
	if upgrade && (in.Path != "" && !strings.HasPrefix(in.Path, "/") || strings.ContainsAny(in.Path, "?#")) || !upgrade && (in.Host != "" || in.Path != "") {
		return errors.New("transport.path: invalid HTTP transport settings")
	}
	if in.Transport != "" && !((stream || in.Protocol == constant.TypeShadowsocks && in.Transport == "ws") && (upgrade || in.Transport == "grpc" || in.Transport == "mkcp") || in.Protocol == constant.TypeMieru && (in.Transport == constant.NetworkUDP || in.Transport == constant.NetworkTCP) || (in.Protocol == constant.TypeTUIC || in.Protocol == constant.TypeHysteria2) && in.Transport == "quic" || in.Protocol != constant.TypeHysteria2 && in.Protocol != constant.TypeTUIC && in.Transport == constant.NetworkTCP) {
		return errors.New("transport.type: unsupported for this protocol")
	}
	for i, n := range in.Network {
		if n != constant.NetworkTCP && n != constant.NetworkUDP || slices.Contains(in.Network[:i], n) {
			return errors.New("network: expected distinct tcp or udp entries")
		}
	}
	return nil
}
