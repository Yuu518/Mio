package adapter

import (
	"context"
	"net"
	"net/netip"
)

type PacketHandler func(netip.AddrPort, []byte) error

type Handle struct {
	Stream func(context.Context, int64, net.Conn, Destination) error
	Packet func(context.Context, int64, netip.Addr, Datagrams) error
}
