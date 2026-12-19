package hysteria2

import (
	"hash/maphash"
	"net"
	"net/netip"
	"sync/atomic"
)

type socket struct {
	*net.UDPConn
	seed  maphash.Seed
	peers [256]atomic.Pointer[net.UDPAddr]
}

var withBatch = func(c *socket) net.PacketConn { return c }

func wrapSocket(c net.PacketConn) net.PacketConn {
	udp, ok := c.(*net.UDPConn)
	if !ok {
		return c
	}
	return withBatch(&socket{UDPConn: udp, seed: maphash.MakeSeed()})
}

func (c *socket) peer(src netip.AddrPort) *net.UDPAddr {
	index := uint8(maphash.Comparable(c.seed, src)) & 0xfe
	if a := c.peers[index].Load(); a != nil && a.AddrPort() == src {
		return a
	}
	if a := c.peers[index+1].Load(); a != nil && a.AddrPort() == src {
		return a
	}
	addr := net.UDPAddrFromAddrPort(src)
	if old := c.peers[index].Swap(addr); old != nil {
		c.peers[index+1].Store(old)
	}
	return addr
}

func (c *socket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, src, err := c.ReadFromUDPAddrPort(p)
	if !src.IsValid() {
		return n, nil, err
	}
	return n, c.peer(src), err
}
