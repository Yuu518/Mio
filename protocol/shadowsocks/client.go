package shadowsocks

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

func (Adapter) Client(p config.Proxy) (*protocol.Client, error) {
	var m shadowsocks.Method
	var err error
	switch {
	case slices.Contains(ss.List, p.Method):
		m, err = ss.NewWithPassword(p.Method, p.Password, nil)
	case slices.Contains(shadowaead.List, p.Method):
		m, err = shadowaead.New(p.Method, nil, p.Password)
	default:
		return nil, errors.New("unsupported Shadowsocks outbound method")
	}
	if err != nil {
		return nil, err
	}
	client := &protocol.Client{TCP: func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
		return m.DialConn(c, M.SocksaddrFromNetIP(dst))
	}}
	if !p.TLS {
		client.NativeUDP = true
		client.UDP = func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
			return &connected{m.DialPacketConn(c), net.UDPAddrFromAddrPort(dst)}, nil
		}
	}
	return client, nil
}

type connected struct {
	net.PacketConn
	target *net.UDPAddr
}

func (c *connected) RemoteAddr() net.Addr        { return c.target }
func (c *connected) Write(b []byte) (int, error) { return c.WriteTo(b, c.target) }
func (c *connected) Read(b []byte) (int, error) {
	n, from, err := c.ReadFrom(b)
	if err == nil && (from == nil || from.String() != c.target.String()) {
		return 0, errors.New("unexpected UDP source")
	}
	return n, err
}
