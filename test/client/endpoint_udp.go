package testclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/sagernet/sing-anytls"
	mux "github.com/sagernet/sing-mux"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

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
		stream, err := ac.DialContext(dctx, uot.RequestDestination(uot.Version))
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
