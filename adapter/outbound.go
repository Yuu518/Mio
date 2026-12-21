package adapter

import (
	"net"
	"net/netip"

	"mio/option"
)

type Connector interface {
	Client(option.Proxy) (*Client, error)
}

type Client struct {
	TCP, UDP  func(net.Conn, netip.AddrPort) (net.Conn, error)
	EarlyTCP  func(net.Conn, netip.AddrPort) (net.Conn, error)
	NativeUDP bool
}
