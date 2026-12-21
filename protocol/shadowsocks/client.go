package shadowsocks

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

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
	client.EarlyTCP = func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
		conn := m.DialEarlyConn(c, M.SocksaddrFromNetIP(dst))
		return &earlyConn{Conn: conn, ready: make(chan struct{})}, nil
	}
	if !p.TLS {
		client.NativeUDP = true
		client.UDP = func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
			return &connected{m.DialPacketConn(c), net.UDPAddrFromAddrPort(dst)}, nil
		}
	}
	return client, nil
}

type earlyConn struct {
	net.Conn
	first sync.Once
	ready chan struct{}
	err   error
}

func (c *earlyConn) Write(p []byte) (int, error) {
	n := -1
	c.first.Do(func() {
		n, c.err = c.Conn.Write(p)
		close(c.ready)
	})
	if n >= 0 || c.err != nil {
		return max(n, 0), c.err
	}
	return c.Conn.Write(p)
}

func (c *earlyConn) Read(p []byte) (int, error) {
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func (c *earlyConn) Close() error {
	err := c.Conn.Close()
	c.first.Do(func() {
		c.err = net.ErrClosed
		close(c.ready)
	})
	return err
}

type connected struct {
	N.NetPacketConn
	target *net.UDPAddr
}

func (c *connected) RemoteAddr() net.Addr        { return c.target }
func (c *connected) Write(b []byte) (int, error) { return c.WriteTo(b, c.target) }
func (c *connected) Read(b []byte) (int, error) {
	packet := buf.With(b)
	from, err := c.ReadPacket(packet)
	if err != nil {
		return 0, err
	}
	if from.Unwrap() != M.SocksaddrFromNetIP(c.target.AddrPort()).Unwrap() {
		return 0, errors.New("unexpected UDP source")
	}
	return copy(b, packet.Bytes()), nil
}
