package testclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/sing-anytls"
	mux "github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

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
		ac, err := anytls.NewClient(anytls.ClientOptions{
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
		c, err := ac.DialContext(dctx, M.SocksaddrFromNetIP(dst))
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
