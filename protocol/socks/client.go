package socks

import (
	"net"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"

	"mio/config"
	"mio/protocol"
)

func (Adapter) Client(p config.Proxy) (*protocol.Client, error) {
	return &protocol.Client{TCP: func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
		_, err := socks.ClientHandshake5(c, 1, M.SocksaddrFromNetIP(dst), p.Username, p.Password)
		return c, err
	}}, nil
}
