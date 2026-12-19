package testclient

import (
	"errors"
	"net"
	"net/netip"

	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func Dial(raw net.Conn, dst netip.AddrPort, kind, key, method string) (net.Conn, error) {
	var c interface {
		DialConn(net.Conn, M.Socksaddr) (net.Conn, error)
	}
	var err error
	switch kind {
	case "vless":
		c, err = vless.NewClient(key, method, logger.NOP())
	case "snell5-http", "snell5-tls":
		mode, e := snell.ParseObfsMode(kind[7:])
		if e != nil {
			return nil, e
		}
		c, err = snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method), ObfsMode: mode})
	case "snell6-unshaped":
		c, err = snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method), Mode: snellv6.ModeUnshaped})
	case "snell5":
		c, err = snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
	case "snell6":
		c, err = snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
	case "ss128", "ss256":
		c, err = ss.NewWithPassword(method, key, nil)
	default:
		return nil, errors.New("unknown test protocol")
	}
	if err != nil {
		return nil, err
	}
	return c.DialConn(raw, M.SocksaddrFromNetIP(dst))
}
