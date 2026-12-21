package testclient

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss2022 "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing-vmess/vless"
)

type Options struct {
	Protocol     string
	Proxy        netip.AddrPort
	LocalIP      netip.Addr
	Timeout      time.Duration
	TLS          bool
	NoTLS        bool
	TLSConfig    *tls.Config
	Username     string
	Password     string
	UUID         string
	ServerKey    string
	UserKey      string
	Cipher       string
	Flow         string
	Transport    string
	Path         string
	Host         string
	Service      string
	Mux          string
	MuxPadding   bool
	UDPMode      string
	Obfs         string
	ObfsPassword string
	Congestion   string
	ALPN         []string
	AnyTLSReuse  bool
}

type Resolved struct {
	Protocol     string
	Family       string
	WireProtocol string
	Transport    string
	UDPEncoding  string
	Cipher       string
	Flow         string
	Obfs         string
	UseTLS       bool
	LocalIP      netip.Addr
}

func Resolve(opts Options, network string) (Resolved, error) {
	var r Resolved
	if network != "tcp" && network != "udp" {
		return r, fmt.Errorf("unsupported target network %q", network)
	}
	kind := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if kind == "" {
		return r, errors.New("missing -protocol")
	}
	r.Protocol = kind
	if kind != "direct" {
		if !opts.Proxy.IsValid() || opts.Proxy.Port() == 0 || !opts.Proxy.Addr().Unmap().IsLoopback() {
			return r, errors.New("proxy address must be a loopback IP with a non-zero port")
		}
	}
	local := opts.LocalIP
	if local.IsValid() {
		local = local.Unmap()
		if !local.IsLoopback() {
			return r, errors.New("local bind IP must be a loopback address")
		}
		if kind != "direct" && local.Is4() != opts.Proxy.Addr().Unmap().Is4() {
			return r, errors.New("local bind IP family must match proxy IP family")
		}
	} else if kind != "direct" && opts.Proxy.Addr().Unmap().Is6() {
		local = netip.IPv6Loopback()
	} else {
		local = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	r.LocalIP = local

	tr := strings.ToLower(strings.TrimSpace(opts.Transport))
	udpMode := strings.ToLower(strings.TrimSpace(opts.UDPMode))
	muxProto := strings.ToLower(strings.TrimSpace(opts.Mux))
	if muxProto != "" && !slices.Contains([]string{"smux", "yamux", "h2mux"}, muxProto) {
		return r, fmt.Errorf("unsupported mux protocol %q", opts.Mux)
	}

	switch kind {
	case "direct":
		if tr != "" && tr != network || muxProto != "" || opts.TLS {
			return r, errors.New("direct mode does not accept proxy transport, mux or TLS")
		}
		r.Family, r.WireProtocol, r.Transport = "direct", "direct", network
		if network == "udp" {
			r.UDPEncoding = "native"
		}
		return r, nil

	case "http":
		if network == "udp" {
			return r, errors.New("http inbound only supports TCP CONNECT; UDP is unsupported")
		}
		if (opts.Username == "") != (opts.Password == "") {
			return r, errors.New("http authentication requires both username and password, or neither for anonymous")
		}
		if tr != "" && tr != "tcp" || muxProto != "" {
			return r, errors.New("http inbound only supports tcp transport without mux")
		}
		r.Family, r.WireProtocol, r.Transport = "http", "http-connect", "tcp"
		r.UseTLS = opts.TLS && !opts.NoTLS

	case "socks", "socks5":
		if (opts.Username == "") != (opts.Password == "") {
			return r, errors.New("socks authentication requires both username and password, or neither for anonymous")
		}
		if tr != "" && tr != "tcp" || muxProto != "" {
			return r, errors.New("socks inbound only supports tcp control transport without mux")
		}
		r.Family, r.WireProtocol, r.Transport = "socks", "socks5", "tcp"
		r.UseTLS = opts.TLS && !opts.NoTLS
		if network == "udp" {
			r.UDPEncoding = "socks5-associate"
		}

	case "mixed", "mixed-socks":
		if (opts.Username == "") != (opts.Password == "") {
			return r, errors.New("mixed authentication requires both username and password, or neither for anonymous")
		}
		if tr != "" && tr != "tcp" || muxProto != "" {
			return r, errors.New("mixed inbound only supports tcp transport without mux")
		}
		r.Family, r.WireProtocol, r.Transport = "mixed", "socks5", "tcp"
		r.UseTLS = opts.TLS && !opts.NoTLS
		if network == "udp" {
			r.UDPEncoding = "socks5-associate"
		}

	case "mixed-http":
		if network == "udp" {
			return r, errors.New("mixed-http uses HTTP CONNECT and does not support UDP; use mixed or mixed-socks for UDP")
		}
		if (opts.Username == "") != (opts.Password == "") {
			return r, errors.New("mixed authentication requires both username and password, or neither for anonymous")
		}
		if tr != "" && tr != "tcp" || muxProto != "" {
			return r, errors.New("mixed-http only supports tcp transport without mux")
		}
		r.Family, r.WireProtocol, r.Transport = "mixed", "http-connect", "tcp"
		r.UseTLS = opts.TLS && !opts.NoTLS

	case "ss", "shadowsocks", "ss-aes-128-gcm", "ss-aes-192-gcm", "ss-aes-256-gcm", "ss-chacha20", "ss-xchacha20":
		cipher := opts.Cipher
		switch kind {
		case "ss-aes-128-gcm":
			cipher = "aes-128-gcm"
		case "ss-aes-192-gcm":
			cipher = "aes-192-gcm"
		case "ss-aes-256-gcm":
			cipher = "aes-256-gcm"
		case "ss-chacha20":
			cipher = "chacha20-ietf-poly1305"
		case "ss-xchacha20":
			cipher = "xchacha20-ietf-poly1305"
		}
		if cipher == "" {
			cipher = "aes-256-gcm"
		}
		if slices.Contains(ss2022.List, cipher) {
			return r, errors.New("use ss2022-128 or ss2022-256 for Shadowsocks 2022 ciphers")
		}
		if !slices.Contains(shadowaead.List, cipher) {
			return r, fmt.Errorf("unsupported classic Shadowsocks AEAD cipher %q", cipher)
		}
		if opts.Password == "" {
			return r, errors.New("shadowsocks requires -password")
		}
		if muxProto != "" {
			return r, errors.New("shadowsocks does not support sing-mux")
		}
		r.Family, r.WireProtocol, r.Cipher = "shadowsocks", "shadowsocks-aead", cipher
		if network == "udp" {
			if tr == "ws" || opts.TLS {
				return r, errors.New("shadowsocks UDP uses native UDP and cannot run over WebSocket/TLS")
			}
			if tr != "" && tr != "udp" {
				return r, fmt.Errorf("unsupported shadowsocks UDP transport %q", tr)
			}
			r.Transport, r.UDPEncoding = "udp", "native"
		} else {
			if tr == "" {
				tr = "tcp"
			}
			if tr != "tcp" && tr != "ws" {
				return r, fmt.Errorf("unsupported shadowsocks TCP transport %q", tr)
			}
			if opts.TLS && tr != "ws" {
				return r, errors.New("shadowsocks TLS requires -transport ws")
			}
			r.Transport = tr
			r.UseTLS = opts.TLS && !opts.NoTLS
		}

	case "ss2022-128", "ss128", "ss2022-256", "ss256":
		cipher := "2022-blake3-aes-128-gcm"
		if kind == "ss2022-256" || kind == "ss256" {
			cipher = "2022-blake3-aes-256-gcm"
		}
		if opts.Cipher != "" && opts.Cipher != cipher {
			return r, fmt.Errorf("protocol %s fixes cipher to %s", kind, cipher)
		}
		if opts.Password == "" {
			return r, errors.New("SS2022 requires -password (and optional -server-key for multi-user)")
		}
		if muxProto != "" {
			return r, errors.New("SS2022 does not support sing-mux")
		}
		r.Family, r.WireProtocol, r.Cipher = "shadowsocks-2022", "shadowsocks-2022", cipher
		if network == "udp" {
			if tr == "ws" || opts.TLS {
				return r, errors.New("SS2022 UDP uses native UDP and cannot run over WebSocket/TLS")
			}
			if tr != "" && tr != "udp" {
				return r, fmt.Errorf("unsupported SS2022 UDP transport %q", tr)
			}
			r.Transport, r.UDPEncoding = "udp", "native"
		} else {
			if tr == "" {
				tr = "tcp"
			}
			if tr != "tcp" && tr != "ws" {
				return r, fmt.Errorf("unsupported SS2022 TCP transport %q", tr)
			}
			if opts.TLS && tr != "ws" {
				return r, errors.New("SS2022 TLS requires -transport ws")
			}
			r.Transport = tr
			r.UseTLS = opts.TLS && !opts.NoTLS
		}

	case "snell5", "snell5-http", "snell5-tls", "snell6", "snell6-default", "snell6-unshaped":
		if tr != "" && tr != "tcp" || muxProto != "" || opts.TLS {
			return r, errors.New("snell only supports raw tcp transport without TLS or sing-mux")
		}
		psk := opts.Password
		if psk == "" {
			psk = opts.ServerKey
		}
		if psk == "" {
			return r, errors.New("snell requires -password (PSK) or -server-key + -user-key")
		}
		r.Family, r.Transport = "snell", "tcp"
		if strings.HasPrefix(kind, "snell5") {
			r.WireProtocol = "snell-v5"
			obfsMode := strings.ToLower(opts.Obfs)
			if kind == "snell5-http" {
				obfsMode = "http"
			} else if kind == "snell5-tls" {
				obfsMode = "tls"
			}
			if obfsMode != "" && obfsMode != "none" && obfsMode != "http" && obfsMode != "tls" {
				return r, fmt.Errorf("unsupported Snell v5 obfs %q", obfsMode)
			}
			r.Obfs = obfsMode
		} else {
			r.WireProtocol = "snell-v6"
			if opts.Obfs != "" && opts.Obfs != "none" {
				return r, errors.New("Snell v6 does not use obfs")
			}
		}
		if network == "udp" {
			r.UDPEncoding = "snell-tunnel"
		}

	case "vless", "vless-vision":
		if opts.UUID == "" && opts.Password == "" {
			return r, errors.New("vless requires -uuid")
		}
		flow := opts.Flow
		if kind == "vless-vision" {
			if flow != "" && flow != vless.FlowVision {
				return r, fmt.Errorf("conflicting flow %q for vless-vision", flow)
			}
			flow = vless.FlowVision
		}
		if flow != "" && flow != vless.FlowVision {
			return r, fmt.Errorf("unsupported VLESS flow %q", flow)
		}
		if tr == "" {
			tr = "tcp"
		}
		if !slices.Contains([]string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, tr) {
			return r, fmt.Errorf("unsupported VLESS transport %q", tr)
		}
		if tr == "grpc" && opts.Service == "" {
			return r, errors.New("grpc transport requires -service")
		}
		useTLS := !opts.NoTLS
		if flow == vless.FlowVision {
			if tr != "tcp" || !useTLS || muxProto != "" {
				return r, errors.New("vless xtls-rprx-vision requires TCP + TLS without mux")
			}
		}
		r.Family, r.WireProtocol, r.Transport, r.Flow, r.UseTLS = "vless", "vless", tr, flow, useTLS
		if network == "udp" {
			if muxProto != "" {
				r.UDPEncoding = "mux"
			} else if flow == vless.FlowVision {
				switch udpMode {
				case "", "xudp":
					r.UDPEncoding = "xudp"
				case "uot":
					r.UDPEncoding = "uot"
				case "native":
					return r, errors.New("vless xtls-rprx-vision does not support native VLESS UDP command; use xudp or uot")
				default:
					return r, fmt.Errorf("unsupported VLESS UDP mode %q", udpMode)
				}
			} else {
				switch udpMode {
				case "", "native":
					r.UDPEncoding = "native"
				case "xudp":
					r.UDPEncoding = "xudp"
				case "uot":
					r.UDPEncoding = "uot"
				default:
					return r, fmt.Errorf("unsupported VLESS UDP mode %q", udpMode)
				}
			}
		}

	case "vmess":
		if opts.UUID == "" && opts.Password == "" {
			return r, errors.New("vmess requires -uuid")
		}
		cipher := opts.Cipher
		if cipher == "" {
			cipher = "aes-128-gcm"
		}
		if !slices.Contains([]string{"aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"}, cipher) {
			return r, fmt.Errorf("unsupported VMess cipher %q", cipher)
		}
		if tr == "" {
			tr = "tcp"
		}
		if !slices.Contains([]string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, tr) {
			return r, fmt.Errorf("unsupported VMess transport %q", tr)
		}
		if tr == "grpc" && opts.Service == "" {
			return r, errors.New("grpc transport requires -service")
		}
		useTLS := (opts.TLS || opts.TLSConfig != nil) && !opts.NoTLS
		r.Family, r.WireProtocol, r.Transport, r.Cipher, r.UseTLS = "vmess", "vmess", tr, cipher, useTLS
		if network == "udp" {
			if muxProto != "" {
				r.UDPEncoding = "mux"
			} else {
				switch udpMode {
				case "", "native":
					r.UDPEncoding = "native"
				case "xudp":
					r.UDPEncoding = "xudp"
				case "uot":
					r.UDPEncoding = "uot"
				default:
					return r, fmt.Errorf("unsupported VMess UDP mode %q", udpMode)
				}
			}
		}

	case "trojan":
		if opts.Password == "" {
			return r, errors.New("trojan requires -password")
		}
		if tr == "" {
			tr = "tcp"
		}
		if !slices.Contains([]string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, tr) {
			return r, fmt.Errorf("unsupported Trojan transport %q", tr)
		}
		if tr == "grpc" && opts.Service == "" {
			return r, errors.New("grpc transport requires -service")
		}
		r.Family, r.WireProtocol, r.Transport, r.UseTLS = "trojan", "trojan", tr, !opts.NoTLS
		if network == "udp" {
			if muxProto != "" {
				r.UDPEncoding = "mux"
			} else if udpMode == "" || udpMode == "native" {
				r.UDPEncoding = "native"
			} else {
				return r, fmt.Errorf("unsupported Trojan UDP mode %q (Trojan supports native command 0x03 or -mux)", udpMode)
			}
		}

	case "anytls":
		if opts.Password == "" {
			return r, errors.New("anytls requires -password")
		}
		if opts.NoTLS || (tr != "" && tr != "tcp") || muxProto != "" {
			return r, errors.New("anytls requires TCP + TLS without external sing-mux")
		}
		r.Family, r.WireProtocol, r.Transport, r.UseTLS = "anytls", "anytls", "tcp", true
		if network == "udp" {
			if udpMode != "" && udpMode != "uot" {
				return r, fmt.Errorf("anytls only supports UDP over UoT (-udp-mode uot), got %q", udpMode)
			}
			r.UDPEncoding = "uot"
		}

	case "hysteria2", "hy2", "hysteria2-salamander":
		if opts.Password == "" {
			return r, errors.New("hysteria2 requires -password")
		}
		if opts.NoTLS || (tr != "" && tr != "quic") || muxProto != "" {
			return r, errors.New("hysteria2 requires QUIC + TLS without sing-mux")
		}
		obfsMode := strings.ToLower(opts.Obfs)
		if kind == "hysteria2-salamander" {
			obfsMode = "salamander"
		}
		if obfsMode == "" && opts.ObfsPassword != "" {
			obfsMode = "salamander"
		}
		if obfsMode != "" && obfsMode != "none" && obfsMode != "salamander" {
			return r, fmt.Errorf("unsupported Hysteria2 obfs %q", obfsMode)
		}
		if obfsMode == "salamander" && len(opts.ObfsPassword) < 4 {
			return r, errors.New("hysteria2 salamander requires -obfs-password of at least 4 bytes")
		}
		r.Family, r.WireProtocol, r.Transport, r.Obfs, r.UseTLS = "hysteria2", "hysteria2", "quic", obfsMode, true
		if network == "udp" {
			r.UDPEncoding = "quic-datagram"
		}

	case "tuic", "tuic5":
		if opts.UUID == "" || opts.Password == "" {
			return r, errors.New("tuic requires both -uuid and -password")
		}
		if _, err := parseUUIDBytes(opts.UUID); err != nil {
			return r, fmt.Errorf("invalid TUIC UUID: %w", err)
		}
		if opts.NoTLS || (tr != "" && tr != "quic") || muxProto != "" {
			return r, errors.New("tuic requires QUIC + TLS 1.3 without sing-mux")
		}
		cc := strings.ToLower(opts.Congestion)
		if cc != "" && !slices.Contains([]string{"cubic", "new_reno", "bbr"}, cc) {
			return r, fmt.Errorf("unsupported TUIC congestion control %q", opts.Congestion)
		}
		r.Family, r.WireProtocol, r.Transport, r.UseTLS = "tuic", "tuic-v5", "quic", true
		if network == "udp" {
			switch udpMode {
			case "", "native", "datagram":
				r.UDPEncoding = "quic-datagram"
			case "stream":
				r.UDPEncoding = "quic-stream"
			default:
				return r, fmt.Errorf("unsupported TUIC UDP mode %q (expected native or stream)", udpMode)
			}
		}

	case "naive", "naive-h2", "naive-h1":
		if network == "udp" {
			return r, errors.New("naive inbound only supports TCP CONNECT; UDP is unsupported")
		}
		if opts.Username == "" || opts.Password == "" {
			return r, errors.New("naive requires both -username and -password")
		}
		if opts.NoTLS || muxProto != "" {
			return r, errors.New("naive requires TLS without sing-mux")
		}
		r.Family, r.UseTLS = "naive", true
		if kind == "naive-h1" || tr == "http/1.1" || tr == "h1" {
			r.WireProtocol, r.Transport = "naive-h1", "http/1.1"
		} else {
			if tr != "" && tr != "h2" && tr != "tcp" {
				return r, fmt.Errorf("unsupported Naive transport %q", tr)
			}
			r.WireProtocol, r.Transport = "naive-h2", "h2"
		}

	case "mieru", "mieru-tcp", "mieru-udp":
		if opts.Username == "" || opts.Password == "" {
			return r, errors.New("mieru requires both -username and -password")
		}
		if opts.TLS || muxProto != "" {
			return r, errors.New("mieru uses its own encrypted transport without TLS or sing-mux")
		}
		if kind == "mieru-udp" {
			tr = "udp"
		} else if kind == "mieru-tcp" || tr == "" {
			tr = "tcp"
		}
		if tr != "tcp" && tr != "udp" {
			return r, fmt.Errorf("unsupported Mieru transport %q", tr)
		}
		r.Family, r.WireProtocol, r.Transport = "mieru", "mieru", tr
		if network == "udp" {
			r.UDPEncoding = "mieru-associate"
		}

	default:
		return r, fmt.Errorf("unsupported protocol %q", opts.Protocol)
	}
	return r, nil
}
