package testclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/anytls/sing-anytls"
	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mux "github.com/sagernet/sing-mux"
	tuic "github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss2022 "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

type Spec struct {
	Family       string   `json:"family"`
	Variants     []string `json:"variants"`
	WireProtocol string   `json:"wire_protocol"`
	TCP          bool     `json:"tcp"`
	UDP          bool     `json:"udp"`
	UDPEncoding  string   `json:"udp_encoding,omitempty"`
	Transports   []string `json:"transports"`
	TLS          string   `json:"tls"`
	MioInbound   string   `json:"mio_inbound"`
	SingBox      string   `json:"sing_box_inbound"`
	Credentials  []string `json:"credentials"`
	Limitations  []string `json:"limitations,omitempty"`
}

func Catalog() []Spec {
	return []Spec{
		{
			Family: "http", Variants: []string{"http"}, WireProtocol: "http-connect",
			TCP: true, UDP: false, Transports: []string{"tcp"}, TLS: "optional",
			MioInbound: "http", SingBox: "http", Credentials: []string{"optional username + password"},
			Limitations: []string{"HTTP/1.1 CONNECT protocol does not carry UDP"},
		},
		{
			Family: "socks", Variants: []string{"socks", "socks5"}, WireProtocol: "socks5",
			TCP: true, UDP: true, UDPEncoding: "socks5-associate", Transports: []string{"tcp"}, TLS: "optional",
			MioInbound: "socks", SingBox: "socks", Credentials: []string{"optional username + password"},
			Limitations: []string{"SOCKS4/4a unsupported; UDP uses negotiated loopback UDP relay port"},
		},
		{
			Family: "mixed", Variants: []string{"mixed", "mixed-socks", "mixed-http"}, WireProtocol: "socks5 / http-connect",
			TCP: true, UDP: true, UDPEncoding: "socks5-associate", Transports: []string{"tcp"}, TLS: "optional",
			MioInbound: "mixed", SingBox: "mixed", Credentials: []string{"optional username + password"},
			Limitations: []string{"mixed-http uses HTTP CONNECT and supports TCP only; mixed and mixed-socks use SOCKS5 and support TCP + UDP"},
		},
		{
			Family:       "shadowsocks",
			Variants:     []string{"ss", "shadowsocks", "ss-aes-128-gcm", "ss-aes-192-gcm", "ss-aes-256-gcm", "ss-chacha20", "ss-xchacha20"},
			WireProtocol: "shadowsocks-aead", TCP: true, UDP: true, UDPEncoding: "native",
			Transports: []string{"tcp", "udp", "ws"}, TLS: "optional-with-ws",
			MioInbound: "shadowsocks", SingBox: "shadowsocks", Credentials: []string{"cipher + password"},
			Limitations: []string{"WebSocket transport applies to TCP only; external SIP003 plugin processes are out-of-scope for pure client"},
		},
		{
			Family: "shadowsocks-2022", Variants: []string{"ss2022-128", "ss128", "ss2022-256", "ss256"},
			WireProtocol: "shadowsocks-2022", TCP: true, UDP: true, UDPEncoding: "native",
			Transports: []string{"tcp", "udp", "ws"}, TLS: "optional-with-ws",
			MioInbound: "shadowsocks", SingBox: "shadowsocks", Credentials: []string{"base64 key or server_key:user_key"},
			Limitations: []string{"Multi-user SS2022 supports AES-128-GCM and AES-256-GCM; WebSocket transport applies to TCP only"},
		},
		{
			Family: "snell", Variants: []string{"snell5", "snell5-http", "snell5-tls", "snell6", "snell6-default", "snell6-unshaped"},
			WireProtocol: "snell-v5 / snell-v6", TCP: true, UDP: true, UDPEncoding: "snell-tunnel",
			Transports: []string{"tcp"}, TLS: "none",
			MioInbound: "snell", SingBox: "unsupported-in-upstream-sing-box (requires sing-snell fork)",
			Credentials: []string{"psk, or shared server-key + user-key"},
			Limitations: []string{"Upstream sing-box has no built-in snell inbound"},
		},
		{
			Family: "vless", Variants: []string{"vless", "vless-vision"}, WireProtocol: "vless",
			TCP: true, UDP: true, UDPEncoding: "native / xudp / uot / mux",
			Transports: []string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, TLS: "required (optional -no-tls for plain ws/h2c)",
			MioInbound: "vless", SingBox: "vless", Credentials: []string{"uuid"},
			Limitations: []string{"xtls-rprx-vision requires TCP+TLS without mux and uses XUDP or UoT for UDP; REALITY, XHTTP, mKCP and mlkem768x25519plus encryption are not dialed by this client"},
		},
		{
			Family: "vmess", Variants: []string{"vmess"}, WireProtocol: "vmess",
			TCP: true, UDP: true, UDPEncoding: "native / xudp / uot / mux",
			Transports: []string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, TLS: "optional",
			MioInbound: "vmess", SingBox: "vmess", Credentials: []string{"uuid (+ optional AEAD cipher)"},
			Limitations: []string{"AEAD only (alterId=0); XHTTP and mKCP transports are not dialed by this client"},
		},
		{
			Family: "trojan", Variants: []string{"trojan"}, WireProtocol: "trojan",
			TCP: true, UDP: true, UDPEncoding: "native / mux",
			Transports: []string{"tcp", "ws", "httpupgrade", "h2", "grpc"}, TLS: "required (optional -no-tls)",
			MioInbound: "trojan", SingBox: "trojan", Credentials: []string{"password"},
			Limitations: []string{"REALITY, XHTTP and mKCP transports are not dialed by this client"},
		},
		{
			Family: "anytls", Variants: []string{"anytls"}, WireProtocol: "anytls",
			TCP: true, UDP: true, UDPEncoding: "uot",
			Transports: []string{"tcp"}, TLS: "required",
			MioInbound: "anytls", SingBox: "anytls", Credentials: []string{"password"},
			Limitations: []string{"UDP is carried over sing UoT v2 stream"},
		},
		{
			Family: "hysteria2", Variants: []string{"hysteria2", "hy2", "hysteria2-salamander"}, WireProtocol: "hysteria2",
			TCP: true, UDP: true, UDPEncoding: "quic-datagram",
			Transports: []string{"quic"}, TLS: "required",
			MioInbound: "hysteria2", SingBox: "hysteria2", Credentials: []string{"password (+ optional salamander obfs-password)"},
		},
		{
			Family: "tuic", Variants: []string{"tuic", "tuic5"}, WireProtocol: "tuic-v5",
			TCP: true, UDP: true, UDPEncoding: "quic-datagram / quic-stream",
			Transports: []string{"quic"}, TLS: "required (TLS 1.3)",
			MioInbound: "tuic", SingBox: "tuic", Credentials: []string{"uuid + password"},
			Limitations: []string{"TUIC v5 only with 0-RTT disabled"},
		},
		{
			Family: "naive", Variants: []string{"naive", "naive-h2", "naive-h1"}, WireProtocol: "naive-h2 / naive-h1",
			TCP: true, UDP: false, Transports: []string{"h2", "http/1.1"}, TLS: "required",
			MioInbound: "naive", SingBox: "naive (HTTP/2 h2)", Credentials: []string{"username + password"},
			Limitations: []string{"Naive inbound does not support UDP; sing-box naive inbound supports HTTP/2 (naive / naive-h2), while naive-h1 is Mio-only"},
		},
		{
			Family: "mieru", Variants: []string{"mieru", "mieru-tcp", "mieru-udp"}, WireProtocol: "mieru",
			TCP: true, UDP: true, UDPEncoding: "mieru-associate",
			Transports: []string{"tcp", "udp"}, TLS: "none",
			MioInbound: "mieru", SingBox: "unsupported-in-upstream-sing-box",
			Credentials: []string{"username + password"},
			Limitations: []string{"Upstream sing-box has no built-in mieru inbound"},
		},
	}
}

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

type Endpoint struct {
	opts     Options
	resolved Resolved
	timeout  time.Duration
}

func NewEndpoint(opts Options, network string) (*Endpoint, Resolved, error) {
	resolved, err := Resolve(opts, network)
	if err != nil {
		return nil, resolved, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Endpoint{opts: opts, resolved: resolved, timeout: timeout}, resolved, nil
}

func (e *Endpoint) tlsConfig(defaultALPN []string) *tls.Config {
	var base *tls.Config
	if e.opts.TLSConfig != nil {
		base = e.opts.TLSConfig.Clone()
	} else {
		base = &tls.Config{}
	}
	if base.ServerName == "" && e.opts.Proxy.IsValid() {
		base.ServerName = e.opts.Proxy.Addr().Unmap().String()
	}
	if len(e.opts.ALPN) > 0 {
		base.NextProtos = slices.Clone(e.opts.ALPN)
	} else if len(base.NextProtos) == 0 && len(defaultALPN) > 0 {
		base.NextProtos = slices.Clone(defaultALPN)
	}
	return base
}

func (e *Endpoint) dialRawTCP(ctx context.Context) (net.Conn, error) {
	network := "tcp4"
	if e.resolved.LocalIP.Is6() {
		network = "tcp6"
	}
	d := net.Dialer{
		Timeout:   e.timeout,
		LocalAddr: &net.TCPAddr{IP: e.resolved.LocalIP.AsSlice()},
	}
	return d.DialContext(ctx, network, e.opts.Proxy.String())
}

func (e *Endpoint) dialTLSConn(ctx context.Context, alpn []string) (*tls.Conn, net.Conn, error) {
	raw, err := e.dialRawTCP(ctx)
	if err != nil {
		return nil, nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	tc := tls.Client(raw, e.tlsConfig(alpn))
	if err := tc.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, nil, err
	}
	return tc, raw, nil
}

func (e *Endpoint) dialCarrier(ctx context.Context) (net.Conn, func(), error) {
	switch e.resolved.Transport {
	case "h2", "grpc":
		service := ""
		if e.resolved.Transport == "grpc" {
			service = e.opts.Service
		}
		return H2Transport(ctx, func(dctx context.Context) (net.Conn, error) {
			if e.resolved.UseTLS {
				tc, _, err := e.dialTLSConn(dctx, []string{"h2"})
				return tc, err
			}
			return e.dialRawTCP(dctx)
		}, e.resolved.UseTLS, e.opts.Host, e.opts.Path, service)

	case "ws":
		var base net.Conn
		var raw net.Conn
		var err error
		if e.resolved.UseTLS {
			base, raw, err = e.dialTLSConn(ctx, []string{"http/1.1"})
		} else {
			raw, err = e.dialRawTCP(ctx)
			base = raw
		}
		if err != nil {
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(e.timeout))
		host := e.opts.Host
		if host == "" {
			host = e.opts.Proxy.String()
		}
		path := e.opts.Path
		if path == "" {
			path = "/"
		} else if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		wsConn, err := WebSocket(ctx, base, "ws://"+host+path)
		if err != nil {
			base.Close()
			raw.Close()
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		return wsConn, func() { wsConn.Close(); base.Close(); raw.Close() }, nil

	case "httpupgrade":
		var base net.Conn
		var raw net.Conn
		var err error
		if e.resolved.UseTLS {
			base, raw, err = e.dialTLSConn(ctx, []string{"http/1.1"})
		} else {
			raw, err = e.dialRawTCP(ctx)
			base = raw
		}
		if err != nil {
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(e.timeout))
		upConn, err := HTTPUpgrade(base, e.opts.Host, e.opts.Path)
		if err != nil {
			base.Close()
			raw.Close()
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		return upConn, func() { upConn.Close(); base.Close(); raw.Close() }, nil

	default:
		if e.resolved.UseTLS {
			tc, raw, err := e.dialTLSConn(ctx, nil)
			if err != nil {
				return nil, nil, err
			}
			_ = raw.SetDeadline(time.Now().Add(e.timeout))
			return tc, func() { tc.Close(); raw.Close() }, nil
		}
		raw, err := e.dialRawTCP(ctx)
		if err != nil {
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(e.timeout))
		return raw, func() { raw.Close() }, nil
	}
}

func (e *Endpoint) ssPassword() string {
	if e.opts.ServerKey != "" && !strings.Contains(e.opts.Password, ":") {
		return e.opts.ServerKey + ":" + e.opts.Password
	}
	return e.opts.Password
}

func (e *Endpoint) snellCredentials() (string, string) {
	psk := e.opts.Password
	if e.opts.UserKey != "" && e.opts.ServerKey != "" {
		psk = e.opts.ServerKey
	}
	return psk, e.opts.UserKey
}

func (e *Endpoint) uuidCredential() string {
	if e.opts.UUID != "" {
		return e.opts.UUID
	}
	return e.opts.Password
}

func (e *Endpoint) dialStreamProtocol(conn net.Conn, dst M.Socksaddr) (net.Conn, error) {
	switch e.resolved.Family {
	case "vless":
		c, err := vless.NewClient(e.uuidCredential(), e.resolved.Flow, logger.NOP())
		if err != nil {
			return nil, err
		}
		return c.DialConn(conn, dst)
	case "vmess":
		c, err := vmess.NewClient(e.uuidCredential(), e.resolved.Cipher, 0)
		if err != nil {
			return nil, err
		}
		return c.DialConn(conn, dst)
	case "trojan":
		sum := sha256.Sum224([]byte(e.opts.Password))
		if _, err := conn.Write([]byte(hex.EncodeToString(sum[:]) + "\r\n\x01")); err != nil {
			return nil, err
		}
		if err := M.SocksaddrSerializer.WriteAddrPort(conn, dst); err != nil {
			return nil, err
		}
		if _, err := conn.Write([]byte("\r\n")); err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, errors.New("protocol does not support stream mux")
	}
}

type muxBaseDialer struct {
	N.Dialer
	endpoint *Endpoint
	baseCtx  context.Context
	mu       sync.Mutex
	closed   bool
	closers  []func()
}

func (d *muxBaseDialer) DialContext(ctx context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	parent := d.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	carrierCtx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, cancel)
	carrier, cleanup, err := d.endpoint.dialCarrier(carrierCtx)
	if err != nil {
		stop()
		cancel()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	c, err := d.endpoint.dialStreamProtocol(carrier, dst)
	stop()
	if err != nil {
		cancel()
		cleanup()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	fullCleanup := func() {
		cancel()
		cleanup()
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = c.Close()
		fullCleanup()
		return nil, net.ErrClosed
	}
	d.closers = append(d.closers, fullCleanup)
	d.mu.Unlock()
	return c, nil
}

func (d *muxBaseDialer) closeAll() {
	d.mu.Lock()
	d.closed = true
	list := slices.Clone(d.closers)
	d.closers = nil
	d.mu.Unlock()
	for _, fn := range list {
		fn()
	}
}

func (e *Endpoint) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, func(), error) {
	if !dst.IsValid() || dst.Port() == 0 || !dst.Addr().Unmap().IsLoopback() {
		return nil, nil, errors.New("target address must be a loopback IP with a non-zero port")
	}
	if e.opts.Mux != "" {
		base := &muxBaseDialer{endpoint: e, baseCtx: ctx}
		mc, err := mux.NewClient(mux.Options{
			Dialer:         base,
			Logger:         logger.NOP(),
			Protocol:       strings.ToLower(e.opts.Mux),
			Padding:        e.opts.MuxPadding,
			MaxConnections: 1,
		})
		if err != nil {
			return nil, nil, err
		}
		c, err := mc.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(dst))
		if err != nil {
			mc.Close()
			base.closeAll()
			return nil, nil, err
		}
		return c, func() { c.Close(); mc.Close(); base.closeAll() }, nil
	}

	switch e.resolved.Family {
	case "direct":
		network := "tcp4"
		if dst.Addr().Unmap().Is6() {
			network = "tcp6"
		}
		d := net.Dialer{Timeout: e.timeout, LocalAddr: &net.TCPAddr{IP: e.resolved.LocalIP.AsSlice()}}
		c, err := d.DialContext(ctx, network, dst.String())
		if err != nil {
			return nil, nil, err
		}
		return c, func() { c.Close() }, nil

	case "hysteria2":
		obfsKey := ""
		if e.resolved.Obfs == "salamander" {
			obfsKey = e.opts.ObfsPassword
		}
		h, err := ConnectLocal(net.UDPAddrFromAddrPort(e.opts.Proxy), e.resolved.LocalIP, e.tlsConfig(nil), e.opts.Password, obfsKey)
		if err != nil {
			return nil, nil, err
		}
		c, err := h.TCP(dst.String())
		if err != nil {
			h.Close()
			return nil, nil, err
		}
		return c, func() { c.Close(); h.Close() }, nil

	case "tuic":
		cli, err := e.newTUICClient(ctx)
		if err != nil {
			return nil, nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		c, err := cli.DialConn(dctx, M.SocksaddrFromNetIP(dst))
		if err != nil {
			cli.CloseWithError(net.ErrClosed)
			return nil, nil, err
		}
		return c, func() { c.Close(); cli.CloseWithError(net.ErrClosed) }, nil

	case "mieru":
		mc, err := e.newMieruClient()
		if err != nil {
			return nil, nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		c, err := mc.DialContext(dctx, net.TCPAddrFromAddrPort(dst))
		if err != nil {
			mc.Stop()
			return nil, nil, err
		}
		return c, func() { c.Close(); mc.Stop() }, nil

	case "anytls":
		var closers []func()
		var closersMu chan struct{} = make(chan struct{}, 1)
		closersMu <- struct{}{}
		ac, err := anytls.NewClient(ctx, anytls.ClientConfig{
			Password:                 e.opts.Password,
			Logger:                   logger.NOP(),
			DisableReuse:             !e.opts.AnyTLSReuse,
			IdleSessionTimeout:       time.Minute,
			IdleSessionCheckInterval: time.Minute,
			DialOut: func(dctx context.Context) (net.Conn, error) {
				tc, raw, derr := e.dialTLSConn(dctx, nil)
				if derr != nil {
					return nil, derr
				}
				<-closersMu
				closers = append(closers, func() { tc.Close(); raw.Close() })
				closersMu <- struct{}{}
				return tc, nil
			},
		})
		if err != nil {
			return nil, nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		c, err := ac.CreateProxy(dctx, M.SocksaddrFromNetIP(dst))
		cleanup := func() {
			ac.Close()
			<-closersMu
			for _, fn := range closers {
				fn()
			}
			closersMu <- struct{}{}
		}
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		return c, func() { c.Close(); cleanup() }, nil

	case "naive":
		if e.resolved.WireProtocol == "naive-h2" {
			return NaiveH2(ctx, func(dctx context.Context) (*tls.Conn, error) {
				tc, _, err := e.dialTLSConn(dctx, []string{"h2"})
				return tc, err
			}, dst, e.opts.Username, e.opts.Password)
		}
		tc, raw, err := e.dialTLSConn(ctx, []string{"http/1.1"})
		if err != nil {
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(e.timeout))
		c, err := NaiveH1(tc, dst, e.opts.Username, e.opts.Password)
		if err != nil {
			tc.Close()
			raw.Close()
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		return c, func() { c.Close(); tc.Close(); raw.Close() }, nil
	}

	carrier, cleanup, err := e.dialCarrier(ctx)
	if err != nil {
		return nil, nil, err
	}
	var c net.Conn
	switch e.resolved.Family {
	case "http":
		c, err = HTTPConnect(carrier, dst, e.opts.Username, e.opts.Password)
	case "socks":
		err = Socks(carrier, dst, e.opts.Username, e.opts.Password)
		c = carrier
	case "mixed":
		if e.resolved.WireProtocol == "http-connect" {
			c, err = HTTPConnect(carrier, dst, e.opts.Username, e.opts.Password)
		} else {
			err = Socks(carrier, dst, e.opts.Username, e.opts.Password)
			c = carrier
		}
	case "shadowsocks", "shadowsocks-2022":
		c, err = Dial(carrier, dst, "shadowsocks", e.ssPassword(), e.resolved.Cipher)
	case "snell":
		psk, userKey := e.snellCredentials()
		kind := e.resolved.Protocol
		if kind == "snell5" && e.resolved.Obfs != "" && e.resolved.Obfs != "none" {
			kind = "snell5-" + e.resolved.Obfs
		}
		c, err = Dial(carrier, dst, kind, psk, userKey)
	case "vless", "vmess", "trojan":
		c, err = e.dialStreamProtocol(carrier, M.SocksaddrFromNetIP(dst))
	default:
		err = fmt.Errorf("unsupported TCP protocol %q", e.resolved.Protocol)
	}
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	_ = carrier.SetDeadline(time.Time{})
	return c, func() { c.Close(); cleanup() }, nil
}

func (e *Endpoint) DialUDP(ctx context.Context, dst netip.AddrPort) (net.PacketConn, func(), error) {
	if !dst.IsValid() || dst.Port() == 0 || !dst.Addr().Unmap().IsLoopback() {
		return nil, nil, errors.New("target address must be a loopback IP with a non-zero port")
	}
	if e.opts.Mux != "" {
		base := &muxBaseDialer{endpoint: e, baseCtx: ctx}
		mc, err := mux.NewClient(mux.Options{
			Dialer:         base,
			Logger:         logger.NOP(),
			Protocol:       strings.ToLower(e.opts.Mux),
			Padding:        e.opts.MuxPadding,
			MaxConnections: 1,
		})
		if err != nil {
			return nil, nil, err
		}
		pc, err := mc.ListenPacket(ctx, M.SocksaddrFromNetIP(dst))
		if err != nil {
			mc.Close()
			base.closeAll()
			return nil, nil, err
		}
		return pc, func() { pc.Close(); mc.Close(); base.closeAll() }, nil
	}

	switch e.resolved.Family {
	case "direct":
		network := "udp4"
		if dst.Addr().Unmap().Is6() {
			network = "udp6"
		}
		pc, err := net.ListenUDP(network, &net.UDPAddr{IP: e.resolved.LocalIP.AsSlice()})
		if err != nil {
			return nil, nil, err
		}
		return pc, func() { pc.Close() }, nil

	case "socks", "mixed":
		carrier, cleanup, err := e.dialCarrier(ctx)
		if err != nil {
			return nil, nil, err
		}
		pc, closeAssoc, err := e.socksUDPAssociate(carrier)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		return pc, func() { closeAssoc(); cleanup() }, nil

	case "shadowsocks", "shadowsocks-2022":
		network := "udp4"
		if e.resolved.LocalIP.Is6() {
			network = "udp6"
		}
		raw, err := net.DialUDP(network, &net.UDPAddr{IP: e.resolved.LocalIP.AsSlice()}, net.UDPAddrFromAddrPort(e.opts.Proxy))
		if err != nil {
			return nil, nil, err
		}
		pc, err := Packet(raw, dst, "shadowsocks", e.ssPassword(), e.resolved.Cipher)
		if err != nil {
			raw.Close()
			return nil, nil, err
		}
		return pc, func() { pc.Close(); raw.Close() }, nil

	case "snell":
		carrier, cleanup, err := e.dialCarrier(ctx)
		if err != nil {
			return nil, nil, err
		}
		psk, userKey := e.snellCredentials()
		kind := e.resolved.Protocol
		if kind == "snell5" && e.resolved.Obfs != "" && e.resolved.Obfs != "none" {
			kind = "snell5-" + e.resolved.Obfs
		}
		pc, err := Packet(carrier, dst, kind, psk, userKey)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		_ = carrier.SetDeadline(time.Time{})
		return pc, func() { pc.Close(); cleanup() }, nil

	case "vless":
		carrier, cleanup, err := e.dialCarrier(ctx)
		if err != nil {
			return nil, nil, err
		}
		c, err := vless.NewClient(e.uuidCredential(), e.resolved.Flow, logger.NOP())
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		var pc net.PacketConn
		switch e.resolved.UDPEncoding {
		case "xudp":
			pc, err = c.DialEarlyXUDPPacketConn(carrier, M.SocksaddrFromNetIP(dst))
		case "uot":
			stream, serr := c.DialConn(carrier, uot.RequestDestination(uot.Version))
			if serr != nil {
				cleanup()
				return nil, nil, serr
			}
			req := uot.Request{IsConnect: true, Destination: M.SocksaddrFromNetIP(dst)}
			if err = uot.WriteRequest(stream, req); err == nil {
				pc = uot.NewConn(stream, req)
			} else {
				stream.Close()
			}
		default:
			pc, err = c.DialEarlyPacketConn(carrier, M.SocksaddrFromNetIP(dst))
		}
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		_ = carrier.SetDeadline(time.Time{})
		return pc, func() { pc.Close(); cleanup() }, nil

	case "vmess":
		carrier, cleanup, err := e.dialCarrier(ctx)
		if err != nil {
			return nil, nil, err
		}
		c, err := vmess.NewClient(e.uuidCredential(), e.resolved.Cipher, 0)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		var pc net.PacketConn
		switch e.resolved.UDPEncoding {
		case "xudp":
			pc = c.DialEarlyXUDPPacketConn(carrier, M.SocksaddrFromNetIP(dst))
		case "uot":
			stream, serr := c.DialConn(carrier, uot.RequestDestination(uot.Version))
			if serr != nil {
				cleanup()
				return nil, nil, serr
			}
			req := uot.Request{IsConnect: true, Destination: M.SocksaddrFromNetIP(dst)}
			if err = uot.WriteRequest(stream, req); err == nil {
				pc = uot.NewConn(stream, req)
			} else {
				stream.Close()
			}
		default:
			pc = c.DialEarlyPacketConn(carrier, M.SocksaddrFromNetIP(dst))
		}
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		_ = carrier.SetDeadline(time.Time{})
		return pc, func() { pc.Close(); cleanup() }, nil

	case "trojan":
		carrier, cleanup, err := e.dialCarrier(ctx)
		if err != nil {
			return nil, nil, err
		}
		pc, err := Packet(carrier, dst, "trojan", e.opts.Password, "")
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		_ = carrier.SetDeadline(time.Time{})
		return pc, func() { pc.Close(); cleanup() }, nil

	case "anytls":
		var closers []func()
		var closersMu chan struct{} = make(chan struct{}, 1)
		closersMu <- struct{}{}
		ac, err := anytls.NewClient(ctx, anytls.ClientConfig{
			Password:                 e.opts.Password,
			Logger:                   logger.NOP(),
			DisableReuse:             !e.opts.AnyTLSReuse,
			IdleSessionTimeout:       time.Minute,
			IdleSessionCheckInterval: time.Minute,
			DialOut: func(dctx context.Context) (net.Conn, error) {
				tc, raw, derr := e.dialTLSConn(dctx, nil)
				if derr != nil {
					return nil, derr
				}
				<-closersMu
				closers = append(closers, func() { tc.Close(); raw.Close() })
				closersMu <- struct{}{}
				return tc, nil
			},
		})
		if err != nil {
			return nil, nil, err
		}
		cleanup := func() {
			ac.Close()
			<-closersMu
			for _, fn := range closers {
				fn()
			}
			closersMu <- struct{}{}
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		stream, err := ac.CreateProxy(dctx, uot.RequestDestination(uot.Version))
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		req := uot.Request{IsConnect: true, Destination: M.SocksaddrFromNetIP(dst)}
		if err := uot.WriteRequest(stream, req); err != nil {
			stream.Close()
			cleanup()
			return nil, nil, err
		}
		pc := uot.NewConn(stream, req)
		return pc, func() { pc.Close(); cleanup() }, nil

	case "hysteria2":
		obfsKey := ""
		if e.resolved.Obfs == "salamander" {
			obfsKey = e.opts.ObfsPassword
		}
		h, err := ConnectLocal(net.UDPAddrFromAddrPort(e.opts.Proxy), e.resolved.LocalIP, e.tlsConfig(nil), e.opts.Password, obfsKey)
		if err != nil {
			return nil, nil, err
		}
		pc, err := h.PacketConn(e.resolved.LocalIP)
		if err != nil {
			h.Close()
			return nil, nil, err
		}
		return pc, func() { pc.Close(); h.Close() }, nil

	case "tuic":
		cli, err := e.newTUICClient(ctx)
		if err != nil {
			return nil, nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		pc, err := cli.ListenPacket(dctx)
		if err != nil {
			cli.CloseWithError(net.ErrClosed)
			return nil, nil, err
		}
		wrapped := tuicPacketWrap{PacketConn: pc}
		return wrapped, func() { wrapped.Close(); cli.CloseWithError(net.ErrClosed) }, nil

	case "mieru":
		mc, err := e.newMieruClient()
		if err != nil {
			return nil, nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, e.timeout)
		defer cancel()
		stream, err := mc.DialContext(dctx, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			mc.Stop()
			return nil, nil, err
		}
		pc := mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(stream), mierucommon.UDPAssociateReadFromFQDN{})
		return pc, func() { pc.Close(); mc.Stop() }, nil
	}
	return nil, nil, fmt.Errorf("unsupported UDP protocol %q", e.resolved.Protocol)
}

func (e *Endpoint) socksUDPAssociate(control net.Conn) (net.PacketConn, func(), error) {
	bindHint := M.Socksaddr{Addr: netip.IPv4Unspecified(), Port: 0}
	if e.resolved.LocalIP.Is6() {
		bindHint.Addr = netip.IPv6Unspecified()
	}
	resp, err := socks.ClientHandshake5(control, socks5.CommandUDPAssociate, bindHint, e.opts.Username, e.opts.Password)
	if err != nil {
		return nil, nil, err
	}
	_ = control.SetDeadline(time.Time{})
	relayIP := resp.Bind.Addr.Unmap()
	if !relayIP.IsValid() || relayIP.IsUnspecified() {
		relayIP = e.opts.Proxy.Addr().Unmap()
	}
	if !relayIP.IsLoopback() || resp.Bind.Port == 0 {
		return nil, nil, fmt.Errorf("SOCKS5 UDP relay bind %s:%d is not a valid loopback endpoint", relayIP, resp.Bind.Port)
	}
	network := "udp4"
	if relayIP.Is6() {
		network = "udp6"
	}
	udpConn, err := net.DialUDP(network, &net.UDPAddr{IP: e.resolved.LocalIP.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(relayIP, resp.Bind.Port)))
	if err != nil {
		return nil, nil, err
	}
	assoc := socks.NewAssociatePacketConn(udpConn, M.SocksaddrFrom(relayIP, resp.Bind.Port), control)
	return assoc, func() { assoc.Close(); udpConn.Close() }, nil
}

func (e *Endpoint) newMieruClient() (mieruclient.Client, error) {
	mc := mieruclient.NewClient()
	ip := e.opts.Proxy.Addr().Unmap().String()
	port := int32(e.opts.Proxy.Port())
	name := "bench"
	username, password := e.opts.Username, e.opts.Password
	proto := pb.TransportProtocol_TCP
	if e.resolved.Transport == "udp" {
		proto = pb.TransportProtocol_UDP
	}
	profile := &pb.ClientProfile{
		ProfileName: &name,
		User:        &pb.User{Name: &username, Password: &password},
		Servers: []*pb.ServerEndpoint{{
			IpAddress:    &ip,
			PortBindings: []*pb.PortBinding{{Port: &port, Protocol: &proto}},
		}},
	}
	d := &net.Dialer{Timeout: e.timeout, LocalAddr: &net.TCPAddr{IP: e.resolved.LocalIP.AsSlice()}}
	if err := mc.Store(&mieruclient.ClientConfig{Profile: profile, Dialer: d}); err != nil {
		return nil, err
	}
	if err := mc.Start(); err != nil {
		return nil, err
	}
	return mc, nil
}

func parseUUIDBytes(raw string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(clean) != 32 {
		return out, errors.New("expected 32 hex digits")
	}
	_, err := hex.Decode(out[:], []byte(clean))
	return out, err
}

type tuicTLS struct {
	cfg     *tls.Config
	timeout time.Duration
}

func (t *tuicTLS) ServerName() string                   { return t.cfg.ServerName }
func (t *tuicTLS) SetServerName(s string)               { t.cfg.ServerName = s }
func (t *tuicTLS) NextProtos() []string                 { return t.cfg.NextProtos }
func (t *tuicTLS) SetNextProtos(v []string)             { t.cfg.NextProtos = v }
func (t *tuicTLS) HandshakeTimeout() time.Duration      { return t.timeout }
func (t *tuicTLS) SetHandshakeTimeout(d time.Duration)  { t.timeout = d }
func (t *tuicTLS) STDConfig() (*tls.Config, error)      { return t.cfg, nil }
func (t *tuicTLS) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, t.cfg), nil }
func (t *tuicTLS) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, t.cfg), nil }
func (t *tuicTLS) Clone() aTLS.Config                   { return &tuicTLS{t.cfg.Clone(), t.timeout} }
func (t *tuicTLS) Start() error                         { return nil }
func (t *tuicTLS) Close() error                         { return nil }

type loopbackSingDialer struct {
	local   netip.Addr
	timeout time.Duration
}

func (d loopbackSingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ip := destination.Addr.Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return nil, errors.New("loopback dialer rejected non-loopback target")
	}
	switch N.NetworkName(network) {
	case N.NetworkUDP:
		netName := "udp4"
		if d.local.Is6() {
			netName = "udp6"
		}
		return net.DialUDP(netName, &net.UDPAddr{IP: d.local.AsSlice()}, destination.UDPAddr())
	default:
		netName := "tcp4"
		if d.local.Is6() {
			netName = "tcp6"
		}
		nd := net.Dialer{Timeout: d.timeout, LocalAddr: &net.TCPAddr{IP: d.local.AsSlice()}}
		return nd.DialContext(ctx, netName, destination.String())
	}
}

func (d loopbackSingDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	netName := "udp4"
	if d.local.Is6() {
		netName = "udp6"
	}
	return net.ListenUDP(netName, &net.UDPAddr{IP: d.local.AsSlice()})
}

type tuicPacketWrap struct {
	net.PacketConn
}

func (w tuicPacketWrap) SetDeadline(t time.Time) error      { return w.PacketConn.SetReadDeadline(t) }
func (w tuicPacketWrap) SetWriteDeadline(_ time.Time) error { return nil }

func (e *Endpoint) newTUICClient(ctx context.Context) (*tuic.Client, error) {
	uuid, err := parseUUIDBytes(e.opts.UUID)
	if err != nil {
		return nil, err
	}
	tc := e.tlsConfig([]string{"h3"})
	tc.MinVersion = tls.VersionTLS13
	return tuic.NewClient(tuic.ClientOptions{
		Context:           ctx,
		Dialer:            loopbackSingDialer{local: e.resolved.LocalIP, timeout: e.timeout},
		ServerAddress:     M.SocksaddrFromNetIP(e.opts.Proxy),
		TLSConfig:         &tuicTLS{cfg: tc, timeout: e.timeout},
		UUID:              uuid,
		Password:          e.opts.Password,
		CongestionControl: strings.ToLower(e.opts.Congestion),
		UDPStream:         e.resolved.UDPEncoding == "quic-stream",
		Heartbeat:         10 * time.Second,
	})
}
