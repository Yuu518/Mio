package adapter

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"time"
)

type Listener interface {
	Serve() error
	Close() error
}
type Host struct {
	ECH          func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error)
	Context      context.Context
	Stream       func(context.Context, int64, netip.Addr, net.Conn, Destination) error
	Packet       func(context.Context, int64, netip.Addr, Datagrams) error
	Certificate  func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Authenticate func(string) string
	Current      func() *Server
	TCP          func(string, netip.Addr, string) (net.Conn, error)
	UDP          func(string, netip.Addr, Datagrams) error
	Idle         time.Duration
}
