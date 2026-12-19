package vmess

import (
	"net"
	"net/netip"

	client "github.com/sagernet/sing-vmess"

	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

func (Adapter) Client(p config.Proxy) (*protocol.Client, error) {
	c, err := client.NewClient(p.Password, p.Method, 0)
	if err != nil {
		return nil, err
	}
	return &protocol.Client{
		TCP: func(conn net.Conn, dst netip.AddrPort) (net.Conn, error) {
			return c.DialConn(conn, M.SocksaddrFromNetIP(dst))
		},
		UDP: func(conn net.Conn, dst netip.AddrPort) (net.Conn, error) {
			return c.DialPacketConn(conn, M.SocksaddrFromNetIP(dst))
		},
	}, nil
}
