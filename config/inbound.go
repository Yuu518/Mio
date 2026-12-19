package config

import (
	"errors"
	"slices"
	"strings"
)

func (in Inbound) Allows(network string) bool {
	return len(in.Network) == 0 || slices.Contains(in.Network, network)
}

func ValidateUnixListener(protocol, transport string) error {
	if protocol != "trojan" && protocol != "vmess" {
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
	if in.Flow != "" && (in.Protocol != "vless" || in.Transport != "" && in.Transport != "tcp") {
		return errors.New("settings.flow: requires VLESS TCP")
	}
	if in.Protocol != "snell" && (in.PSK != "" || in.UserID != 0) {
		return errors.New("unexpected Snell credentials")
	}
	if in.Protocol != "tuic" && in.Protocol != "hysteria2" && (in.QUIC != (QUIC{}) || in.ObfsPassword != "" || in.UpMbps != 0 || in.DownMbps != 0) {
		return errors.New("unexpected QUIC settings")
	}
	stream := in.Protocol == "vmess" || in.Protocol == "vless" || in.Protocol == "trojan"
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
	if in.Transport != "" && !((stream || in.Protocol == "shadowsocks" && in.Transport == "ws") && (upgrade || in.Transport == "grpc" || in.Transport == "mkcp") || in.Protocol == "mieru" && (in.Transport == "udp" || in.Transport == "tcp") || (in.Protocol == "tuic" || in.Protocol == "hysteria2") && in.Transport == "quic" || in.Protocol != "hysteria2" && in.Protocol != "tuic" && in.Transport == "tcp") {
		return errors.New("transport.type: unsupported for this protocol")
	}
	for i, n := range in.Network {
		if n != "tcp" && n != "udp" || slices.Contains(in.Network[:i], n) {
			return errors.New("target-networks: expected distinct tcp or udp entries")
		}
	}
	return nil
}
