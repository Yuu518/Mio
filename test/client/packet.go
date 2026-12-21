package testclient

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func SnellQUIC(raw net.Conn, dst netip.AddrPort, psk, userKey string, initial []byte) (net.PacketConn, error) {
	return snell.NewQUICProxyPacketConn(raw, []byte(psk), []byte(userKey), M.SocksaddrFromNetIP(dst), initial)
}

func Packet(raw net.Conn, dst netip.AddrPort, kind, key, method string) (net.PacketConn, error) {
	switch kind {
	case "vless":
		c, err := vless.NewClient(key, method, logger.NOP())
		if err != nil {
			return nil, err
		}
		if method == vless.FlowVision {
			return c.DialEarlyXUDPPacketConn(raw, M.SocksaddrFromNetIP(dst))
		}
		return c.DialEarlyPacketConn(raw, M.SocksaddrFromNetIP(dst))
	case "vmess":
		if method == "" {
			method = "aes-128-gcm"
		}
		c, err := vmess.NewClient(key, method, 0)
		if err != nil {
			return nil, err
		}
		return c.DialEarlyPacketConn(raw, M.SocksaddrFromNetIP(dst)), nil
	case "trojan":
		return trojanPacket(raw, dst, key)
	case "snell5-http", "snell5-tls":
		mode, err := snell.ParseObfsMode(kind[7:])
		if err != nil {
			return nil, err
		}
		c, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method), ObfsMode: mode})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell5":
		c, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell6-unshaped":
		c, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method), Mode: snellv6.ModeUnshaped})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell6", "snell6-default":
		c, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "ss128", "ss256":
		c, err := ss.NewWithPassword(method, key, nil)
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw), nil
	case "ss", "shadowsocks":
		if slices.Contains(ss.List, method) {
			c, err := ss.NewWithPassword(method, key, nil)
			if err != nil {
				return nil, err
			}
			return c.DialPacketConn(raw), nil
		}
		c, err := shadowaead.New(method, nil, key)
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw), nil
	}
	return nil, errors.New("unknown UDP protocol")
}
