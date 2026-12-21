package trojan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

type bufferedStream struct {
	net.Conn
	reader  *bufio.Reader
	drained atomic.Bool
}

func (c *bufferedStream) releaseReader() {
	if c.reader != nil {
		c.drained.Store(true)
		c.reader.Reset(nil)
		readers.Put(c.reader)
		c.reader = nil
	}
}

func (c *bufferedStream) HasInitialPayload() bool {
	return !c.drained.Load() && c.reader != nil && c.reader.Buffered() > 0
}

func (c *bufferedStream) InitialPayload() []byte {
	if c.drained.Load() || c.reader == nil {
		return nil
	}
	data, _ := c.reader.Peek(c.reader.Buffered())
	return data
}

func (c *bufferedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.reader != nil {
		n, err := c.reader.Read(p)
		if c.reader.Buffered() == 0 {
			c.releaseReader()
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
	return c.Conn.Read(p)
}

func (c *bufferedStream) ReadTCPConn() *net.TCPConn {
	if !c.drained.Load() {
		return nil
	}
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func (c *bufferedStream) WriteTCPConn() *net.TCPConn {
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func (c *bufferedStream) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

var readers = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, 512) }}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil && in.Reality == nil || c.ServerKey != "" {
		return nil, errors.New("Trojan requires TLS and user passwords")
	}
	h, err := singbridge.Multiplex(in.Mux, h)
	if err != nil {
		return nil, err
	}
	return protocol.Passwords(c, func(key protocol.Credential) string {
		digest := sha256.Sum224([]byte(key.Key))
		return hex.EncodeToString(digest[:])
	}, func(lookup func(string) int64) *protocol.Server {
		return &protocol.Server{TCP: func(ctx context.Context, conn net.Conn) error {
			reader := readers.Get().(*bufio.Reader)
			reader.Reset(conn)
			defer func() {
				if reader != nil {
					reader.Reset(nil)
					readers.Put(reader)
				}
			}()
			head, err := reader.Peek(59)
			if err != nil {
				return err
			}
			id := lookup(string(head[:56]))
			if id <= 0 || string(head[56:58]) != "\r\n" {
				return protocol.ErrAuthentication
			}
			command := head[58]
			reader.Discard(len(head))
			addr, err := readAddrPort(reader)
			if err != nil {
				return err
			}
			end, err := reader.Peek(2)
			if err != nil || string(end) != "\r\n" {
				return errors.New("invalid Trojan header")
			}
			reader.Discard(2)
			switch command {
			case 1:
				if reader.Buffered() > 0 {
					bs := &bufferedStream{Conn: conn, reader: reader}
					reader = nil
					defer bs.releaseReader()
					conn = bs
				} else {
					reader.Reset(nil)
					readers.Put(reader)
					reader = nil
				}
				return h.Stream(ctx, id, conn, singbridge.Target(addr))
			case 3:
				r := reader
				reader = nil
				defer func() {
					r.Reset(nil)
					readers.Put(r)
				}()
				return h.Packet(ctx, id, config.Host(conn.RemoteAddr()), &packet{Conn: conn, reader: r})
			default:
				return errors.New("unsupported Trojan command")
			}
		}}
	})
}

func readAddrPort(r *bufio.Reader) (M.Socksaddr, error) {
	first, err := r.Peek(1)
	if err != nil {
		return M.Socksaddr{}, err
	}
	var length int
	switch first[0] {
	case 1:
		length = 7
	case 4:
		length = 19
	default:
		return M.SocksaddrSerializer.ReadAddrPort(r)
	}
	b, err := r.Peek(length)
	if err != nil {
		return M.Socksaddr{}, err
	}
	ip, _ := netip.AddrFromSlice(b[1 : length-2])
	port := binary.BigEndian.Uint16(b[length-2:])
	r.Discard(length)
	return M.Socksaddr{Addr: ip.Unmap(), Port: port}, nil
}

type packet struct {
	net.Conn
	reader  *bufio.Reader
	last    M.Socksaddr
	address string
}

func (p *packet) ReadFrom(data []byte) (int, string, error) {
	addr, err := readAddrPort(p.reader)
	if err != nil {
		return 0, "", err
	}
	head, err := p.reader.Peek(4)
	if err != nil {
		return 0, "", err
	}
	size := int(binary.BigEndian.Uint16(head))
	if size > len(data) || string(head[2:]) != "\r\n" {
		return 0, "", errors.New("invalid UDP frame")
	}
	p.reader.Discard(4)
	n, err := io.ReadFull(p.reader, data[:size])
	if p.address == "" || addr != p.last {
		p.last, p.address = addr, addr.String()
	}
	return n, p.address, err
}
func (p *packet) WriteTo(data []byte, addr string) (int, error) {
	if len(data) > math.MaxUint16 {
		return 0, io.ErrShortBuffer
	}
	dst := M.ParseSocksaddr(addr)
	raw := buf.Get(M.SocksaddrSerializer.AddrPortLen(dst) + 4 + len(data))
	defer buf.Put(raw)
	frame := buf.With(raw)
	if err := M.SocksaddrSerializer.WriteAddress(frame, dst); err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint16(frame.Extend(2), dst.Port)
	head := frame.Extend(4)
	binary.BigEndian.PutUint16(head, uint16(len(data)))
	copy(head[2:], "\r\n")
	frame.Write(data)
	n, err := p.Conn.Write(frame.Bytes())
	if err != nil {
		return 0, err
	}
	if n != frame.Len() {
		return 0, io.ErrShortWrite
	}
	return len(data), nil
}
