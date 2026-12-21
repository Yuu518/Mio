package protocol

import (
	"net"
	"net/netip"

	"mio/config"
)

type Connector interface {
	Client(config.Proxy) (*Client, error)
}

type Client struct {
	TCP, UDP  func(net.Conn, netip.AddrPort) (net.Conn, error)
	EarlyTCP  func(net.Conn, netip.AddrPort) (net.Conn, error)
	NativeUDP bool
}
