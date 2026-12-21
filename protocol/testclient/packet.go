package testclient

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	hy "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

func SnellQUIC(raw net.Conn, dst netip.AddrPort, psk, userKey string, initial []byte) (net.PacketConn, error) {
	return snell.NewQUICProxyPacketConn(raw, []byte(psk), []byte(userKey), M.SocksaddrFromNetIP(dst), initial)
}

func Packet(raw net.Conn, dst netip.AddrPort, kind, key, method string) (net.PacketConn, error) {
	switch kind {
	case "vless":
		c, err := vless.NewClient(key, method, logger.NOP())
		if err != nil {
			return nil, err
		}
		if method == vless.FlowVision {
			return c.DialEarlyXUDPPacketConn(raw, M.SocksaddrFromNetIP(dst))
		}
		return c.DialEarlyPacketConn(raw, M.SocksaddrFromNetIP(dst))
	case "vmess":
		if method == "" {
			method = "aes-128-gcm"
		}
		c, err := vmess.NewClient(key, method, 0)
		if err != nil {
			return nil, err
		}
		return c.DialEarlyPacketConn(raw, M.SocksaddrFromNetIP(dst)), nil
	case "trojan":
		return trojanPacket(raw, dst, key)
	case "snell5-http", "snell5-tls":
		mode, err := snell.ParseObfsMode(kind[7:])
		if err != nil {
			return nil, err
		}
		c, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method), ObfsMode: mode})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell5":
		c, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell6-unshaped":
		c, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method), Mode: snellv6.ModeUnshaped})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "snell6", "snell6-default":
		c, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), UserKey: []byte(method)})
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw)
	case "ss128", "ss256":
		c, err := ss.NewWithPassword(method, key, nil)
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw), nil
	case "ss", "shadowsocks":
		if slices.Contains(ss.List, method) {
			c, err := ss.NewWithPassword(method, key, nil)
			if err != nil {
				return nil, err
			}
			return c.DialPacketConn(raw), nil
		}
		c, err := shadowaead.New(method, nil, key)
		if err != nil {
			return nil, err
		}
		return c.DialPacketConn(raw), nil
	}
	return nil, errors.New("unknown UDP protocol")
}

type trojanUDPConn struct {
	net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
}

func trojanPacket(raw net.Conn, dst netip.AddrPort, key string) (net.PacketConn, error) {
	sum := sha256.Sum224([]byte(key))
	w := bufio.NewWriterSize(raw, 96)
	_, _ = w.WriteString(hex.EncodeToString(sum[:]) + "\r\n\x03")
	if err := M.SocksaddrSerializer.WriteAddrPort(w, M.SocksaddrFromNetIP(dst)); err != nil {
		return nil, err
	}
	_, _ = w.WriteString("\r\n")
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return &trojanUDPConn{Conn: raw, reader: bufio.NewReaderSize(raw, 4096)}, nil
}

func (c *trojanUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	addr, err := M.SocksaddrSerializer.ReadAddrPort(c.reader)
	if err != nil {
		return 0, nil, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c.reader, head[:]); err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(head[:2]))
	if string(head[2:]) != "\r\n" {
		return 0, nil, errors.New("invalid Trojan UDP frame")
	}
	if size > len(p) {
		if _, err := io.CopyN(io.Discard, c.reader, int64(size)); err != nil {
			return 0, nil, err
		}
		return 0, nil, io.ErrShortBuffer
	}
	n, err := io.ReadFull(c.reader, p[:size])
	if err != nil {
		return 0, nil, err
	}
	if addr.IsFqdn() {
		return n, addr, nil
	}
	return n, addr.UDPAddr(), nil
}

func (c *trojanUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > math.MaxUint16 {
		return 0, io.ErrShortBuffer
	}
	dst := M.SocksaddrFromNet(addr)
	if !dst.IsValid() {
		dst = M.ParseSocksaddr(addr.String())
	}
	raw := buf.Get(M.SocksaddrSerializer.AddrPortLen(dst) + 4 + len(p))
	defer buf.Put(raw)
	frame := buf.With(raw)
	if err := M.SocksaddrSerializer.WriteAddrPort(frame, dst); err != nil {
		return 0, err
	}
	head := frame.Extend(4)
	binary.BigEndian.PutUint16(head[:2], uint16(len(p)))
	copy(head[2:], "\r\n")
	_, _ = frame.Write(p)
	c.mu.Lock()
	n, err := c.Conn.Write(frame.Bytes())
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if n != frame.Len() {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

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
