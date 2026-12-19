package testclient

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"

	hy "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func Packet(raw net.Conn, dst netip.AddrPort, kind, key, method string) (net.PacketConn, error) {
	switch kind {
	case "vless":
		c, err := vless.NewClient(key, "", logger.NOP())
		if err != nil {
			return nil, err
		}
		return c.DialEarlyPacketConn(raw, M.SocksaddrFromNetIP(dst))
	case "snell5":
		c, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell6":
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
	}
	return nil, errors.New("unknown UDP protocol")
}

type Hysteria struct{ client hy.Client }
type Datagram struct{ conn hy.HyUDPConn }
type salamander string

func (s salamander) New(_ net.Addr) (net.PacketConn, error) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return obfs.WrapPacketConnSalamander(c, []byte(s))
}

func Connect(addr net.Addr, tc *tls.Config, key, obfs string) (*Hysteria, error) {
	cfg := &hy.Config{ServerAddr: addr, Auth: key, TLSConfig: hy.TLSConfig{RootCAs: tc.RootCAs, ServerName: tc.ServerName}}
	if obfs != "" {
		cfg.ConnFactory = salamander(obfs)
	}
	c, _, err := hy.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Hysteria{c}, nil
}
func (h *Hysteria) Close() error                      { return h.client.Close() }
func (h *Hysteria) TCP(addr string) (net.Conn, error) { return h.client.TCP(addr) }
func (h *Hysteria) UDP() (*Datagram, error) {
	c, err := h.client.UDP()
	return &Datagram{c}, err
}
func (d *Datagram) Close() error                        { return d.conn.Close() }
func (d *Datagram) Send(data []byte, addr string) error { return d.conn.Send(data, addr) }
func (d *Datagram) Receive() ([]byte, string, error)    { return d.conn.Receive() }
