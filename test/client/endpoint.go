package testclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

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
