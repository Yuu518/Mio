package xtransport

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	native "github.com/xtls/reality"
	xn "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/original"
	"github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"

	"mio/option"
)

type Transport struct {
	stream  *internet.MemoryStreamConfig
	reality *reality.Config
	server  *native.Config
	key     [32]byte
	tls     bool
}

func (t *Transport) Same(other *Transport) bool {
	return t == other || t != nil && other != nil && t.key == other.key
}
func (t *Transport) Listener() bool { return t != nil && t.stream != nil }
func (t *Transport) Activate() {
	if t != nil && t.server != nil {
		native.DetectPostHandshakeRecordsLens(t.server)
	}
}
func (t *Transport) Handshake(ctx context.Context, c net.Conn) (net.Conn, error) {
	if t == nil || t.server == nil {
		return c, nil
	}
	return reality.Server(ctx, c, t.server)
}

func serverConfig(r *option.Reality) (*reality.Config, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(r.Key, "="))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid REALITY key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || r.PublicKey != "" && strings.TrimRight(r.PublicKey, "=") != base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()) {
		return nil, errors.New("invalid REALITY key pair")
	}
	short, err := hex.DecodeString(r.ShortID)
	if err != nil || len(short) > 8 {
		return nil, errors.New("invalid REALITY short ID")
	}
	id := make([]byte, 8)
	copy(id, short)
	host, port, err := net.SplitHostPort(r.Target)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || p == 0 || host == "" || !option.ValidDomain(r.ServerName) {
		return nil, errors.New("invalid REALITY target or server name")
	}
	return &reality.Config{Dest: r.Target, Type: "tcp", PrivateKey: raw, ShortIds: [][]byte{id}, ServerNames: []string{r.ServerName}}, nil
}

func New(in option.Inbound) (*Transport, error) {
	if in.Reality == nil && in.Transport != "xhttp" && in.Transport != "mkcp" {
		return nil, nil
	}
	t := new(Transport)
	var err error
	if in.Reality != nil {
		t.reality, err = serverConfig(in.Reality)
		if err != nil {
			return nil, err
		}
	}
	switch in.Transport {
	case "xhttp":
		h := in.XHTTP
		cfg := &splithttp.Config{Path: in.Path, Host: in.Host, Mode: h.Mode, NoGRPCHeader: h.NoGRPC, NoSSEHeader: h.NoSSE, ScMaxBufferedPosts: h.MaxBuffered, ServerMaxHeaderBytes: 32768}
		if cfg.Mode == "" {
			cfg.Mode = "auto"
		}
		if h.Padding != "" {
			a, b, ok := strings.Cut(h.Padding, "-")
			if !ok {
				b = a
			}
			from, e := strconv.Atoi(a)
			to, f := strconv.Atoi(b)
			if e != nil || f != nil || from < 0 || to < from || to > 16384 {
				return nil, errors.New("invalid XHTTP padding")
			}
			cfg.XPaddingBytes = &splithttp.RangeConfig{From: int32(from), To: int32(to)}
		}
		t.stream = &internet.MemoryStreamConfig{ProtocolName: "xhttp", ProtocolSettings: cfg}
		if t.reality != nil {
			t.stream.SecuritySettings = t.reality
		}
		if in.TLS != nil {
			if len(in.TLS.ECH) > 0 || in.TLS.ECHFile != "" {
				return nil, errors.New("XHTTP cannot apply ECH keys")
			}
			t.tls = true
		}
	case "mkcp":
		k := in.KCP
		cfg := kcp.NewConfig().(*kcp.Config)
		if k.MTU != 0 {
			cfg.Mtu = k.MTU
		}
		if k.TTI != 0 {
			cfg.Tti = k.TTI
		}
		if k.Up != 0 {
			cfg.UplinkCapacity = k.Up
		}
		if k.Down != 0 {
			cfg.DownlinkCapacity = k.Down
		}
		if k.Window != 0 {
			cfg.MaxSendingWindow = k.Window
		}
		if k.Multiplier != 0 {
			cfg.CwndMultiplier = k.Multiplier
		}
		var masks []internet.UDPMask
		if v := k.Header.Type; v != "" && v != "none" {
			id, ok := map[string]int32{"dns": 0, "dtls": 1, "srtp": 2, "utp": 3, "wechat-video": 4, "wechat": 4, "wireguard": 5}[v]
			if !ok {
				return nil, errors.New("unsupported mKCP header")
			}
			masks = append(masks, &header.Config{ID: id, Domain: "www.example.com"})
		}
		if k.Seed != "" {
			masks = append(masks, &aes128gcm.Config{Password: k.Seed})
		} else {
			masks = append(masks, &original.Config{})
		}
		t.stream = &internet.MemoryStreamConfig{ProtocolName: "mkcp", ProtocolSettings: cfg, FinalMask: internet.NewFinalMask(nil, masks, nil)}
	}
	if t.reality != nil && t.stream == nil {
		t.server = t.reality.GetREALITYConfig()
	}
	raw, err := json.Marshal([]any{in.Transport, in.XHTTP, in.KCP, in.Host, in.Path, in.Reality, t.tls})
	if err != nil {
		return nil, err
	}
	t.key = sha256.Sum256(raw)
	return t, nil
}

type listener struct {
	internet.Listener
	ctx    context.Context
	cancel context.CancelFunc
	ready  chan net.Conn
}

type serverTLS struct {
	config *tls.Config
}

func (s serverTLS) WrapConnServer(_ context.Context, c net.Conn) (net.Conn, error) {
	return tls.Server(c, s.config), nil
}

func (s serverTLS) WrapConnClient(context.Context, net.Conn, *xn.Destination, *internet.MaskDialer) (net.Conn, error) {
	return nil, errors.New("server TLS cannot dial")
}

func (t *Transport) Listen(ctx context.Context, addr string, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (net.Listener, error) {
	a, err := netip.ParseAddrPort(addr)
	if err != nil || a.Port() == 0 {
		return nil, errors.New("XHTTP and mKCP require a fixed IP port")
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &listener{ctx: ctx, cancel: cancel, ready: make(chan net.Conn)}
	bind := splithttp.ListenXH
	k := t.stream.ProtocolName == "mkcp"
	if k {
		bind = kcp.ListenKCP
	}
	stream := *t.stream
	if t.tls {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: certificate, SessionTicketsDisabled: true}
		stream.FinalMask = internet.NewFinalMask([]internet.TCPMask{serverTLS{cfg}}, nil, nil)
	}
	l.Listener, err = bind(ctx, xn.IPAddress(a.Addr().AsSlice()), xn.Port(a.Port()), &stream, func(parent context.Context, c stat.Connection) {
		var client net.Conn = c
		if !k {
			client = &timed{Conn: c}
		}
		select {
		case l.ready <- client:
		case <-ctx.Done():
			client.Close()
		case <-parent.Done():
			client.Close()
		}
	})
	if err != nil {
		cancel()
		return nil, err
	}
	return l, nil
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *listener) Close() error { l.cancel(); return l.Listener.Close() }

type timed struct {
	net.Conn
	mu         sync.Mutex
	generation uint64
	timer      *time.Timer
	closed     bool
}

func (c *timed) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	c.generation++
	if !t.IsZero() {
		generation := c.generation
		c.timer = time.AfterFunc(time.Until(t), func() { c.close(generation) })
	}
	return nil
}
func (c *timed) Close() error { return c.close(0) }
func (c *timed) close(generation uint64) error {
	c.mu.Lock()
	if c.closed || generation != 0 && generation != c.generation {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}
