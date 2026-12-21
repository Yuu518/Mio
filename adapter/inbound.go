package adapter

import (
	"context"
	"iter"
	"net"

	"mio/option"
)

type Server struct {
	Rekey        func(Credentials) (*Server, error)
	Retire       func()
	ALPN         []string
	Managed      func(Host) (Listener, error)
	TCP          func(context.Context, net.Conn) error
	Connected    func(net.Conn, net.Conn) (net.Conn, error)
	TCPFrameSize int
	Packet       func(context.Context, net.PacketConn) PacketHandler
	Listen       func(net.PacketConn, Host) (Listener, error)
	Authenticate func(string) int64
	Passwords    iter.Seq2[string, int64]
}

type Inbound interface {
	Read(option.Inbound) (Credentials, error)
	New(option.Inbound, Credentials, Handle) (*Server, error)
}

type Lookup func(string) (Inbound, error)
