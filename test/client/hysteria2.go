package testclient

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	hy "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

type Hysteria struct{ client hy.Client }
type Datagram struct{ conn hy.HyUDPConn }

type hyPacketFactory struct {
	local netip.Addr
	obfs  string
}

func (f hyPacketFactory) New(target net.Addr) (net.PacketConn, error) {
	bind := "127.0.0.1:0"
	if f.local.IsValid() {
		bind = netip.AddrPortFrom(f.local, 0).String()
	} else if ap, err := netip.ParseAddrPort(target.String()); err == nil && ap.Addr().Is6() {
		bind = "[::1]:0"
	}
	c, err := net.ListenPacket("udp", bind)
	if err != nil {
		return nil, err
	}
	if f.obfs != "" {
		wrapped, err := obfs.WrapPacketConnSalamander(c, []byte(f.obfs))
		if err != nil {
			c.Close()
			return nil, err
		}
		return wrapped, nil
	}
	return c, nil
}

func Connect(addr net.Addr, tc *tls.Config, key, obfsKey string) (*Hysteria, error) {
	return ConnectLocal(addr, netip.Addr{}, tc, key, obfsKey)
}

func ConnectLocal(addr net.Addr, local netip.Addr, tc *tls.Config, key, obfsKey string) (*Hysteria, error) {
	var tlsCfg hy.TLSConfig
	if tc != nil {
		tlsCfg = hy.TLSConfig{
			RootCAs:            tc.RootCAs,
			ServerName:         tc.ServerName,
			InsecureSkipVerify: tc.InsecureSkipVerify,
		}
	}
	cfg := &hy.Config{
		ServerAddr: addr,
		Auth:       key,
		TLSConfig:  tlsCfg,
	}
	if local.IsValid() || obfsKey != "" {
		cfg.ConnFactory = hyPacketFactory{local: local, obfs: obfsKey}
	}
	c, _, err := hy.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Hysteria{c}, nil
}

func (h *Hysteria) Close() error                      { return h.client.Close() }
func (h *Hysteria) TCP(addr string) (net.Conn, error) { return h.client.TCP(addr) }
func (h *Hysteria) UDP() (*Datagram, error) {
	c, err := h.client.UDP()
	if err != nil {
		return nil, err
	}
	return &Datagram{c}, nil
}
func (d *Datagram) Close() error                        { return d.conn.Close() }
func (d *Datagram) Send(data []byte, addr string) error { return d.conn.Send(data, addr) }
func (d *Datagram) Receive() ([]byte, string, error)    { return d.conn.Receive() }

type hyPacketItem struct {
	data []byte
	addr string
	err  error
}

type hyPacketConn struct {
	d            *Datagram
	local        net.Addr
	inbox        chan hyPacketItem
	done         chan struct{}
	closeOnce    sync.Once
	readDeadline pipe.Deadline
	writeMu      sync.Mutex
}

func (h *Hysteria) PacketConn(local netip.Addr) (net.PacketConn, error) {
	d, err := h.UDP()
	if err != nil {
		return nil, err
	}
	if !local.IsValid() {
		local = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	p := &hyPacketConn{
		d:            d,
		local:        net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)),
		inbox:        make(chan hyPacketItem, 128),
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
	go p.readLoop()
	return p, nil
}

func (p *hyPacketConn) readLoop() {
	defer close(p.inbox)
	for {
		data, addr, err := p.d.Receive()
		select {
		case <-p.done:
			return
		case p.inbox <- hyPacketItem{data: data, addr: addr, err: err}:
			if err != nil {
				return
			}
		}
	}
}

func (p *hyPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.done:
		return 0, nil, net.ErrClosed
	case <-p.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case item, ok := <-p.inbox:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		if item.err != nil {
			return 0, nil, item.err
		}
		if len(item.data) > len(b) {
			return 0, nil, io.ErrShortBuffer
		}
		n := copy(b, item.data)
		if ap, err := netip.ParseAddrPort(item.addr); err == nil {
			return n, net.UDPAddrFromAddrPort(ap), nil
		}
		return n, M.ParseSocksaddr(item.addr), nil
	}
}

func (p *hyPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	default:
	}
	p.writeMu.Lock()
	err := p.d.Send(b, addr.String())
	p.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *hyPacketConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		close(p.done)
		err = p.d.Close()
	})
	return err
}

func (p *hyPacketConn) LocalAddr() net.Addr                { return p.local }
func (p *hyPacketConn) SetDeadline(t time.Time) error      { p.readDeadline.Set(t); return nil }
func (p *hyPacketConn) SetReadDeadline(t time.Time) error  { p.readDeadline.Set(t); return nil }
func (p *hyPacketConn) SetWriteDeadline(t time.Time) error { return nil }
