package testclient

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
