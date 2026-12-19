package trojan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"

	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in, func(u config.User) string { return u.Password })
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil && in.Reality == nil || c.ServerKey != "" {
		return nil, errors.New("Trojan requires TLS and user passwords")
	}
	h, err := singbridge.Multiplex(in.Mux, h)
	if err != nil {
		return nil, err
	}
	return protocol.Passwords(c, func(key string) string {
		digest := sha256.Sum224([]byte(key))
		return hex.EncodeToString(digest[:])
	}, func(lookup func(string) int64) *protocol.Server {
		return &protocol.Server{TCP: func(ctx context.Context, conn net.Conn) error {
			var head [59]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil {
				return err
			}
			id := lookup(string(head[:56]))
			if id <= 0 || string(head[56:58]) != "\r\n" {
				return protocol.ErrAuthentication
			}
			addr, err := M.SocksaddrSerializer.ReadAddrPort(conn)
			if err != nil {
				return err
			}
			if _, err = io.ReadFull(conn, head[:2]); err != nil || string(head[:2]) != "\r\n" {
				return errors.New("invalid Trojan header")
			}
			switch head[58] {
			case 1:
				return h.Stream(ctx, id, conn, singbridge.Target(addr))
			case 3:
				return h.Packet(ctx, id, config.Host(conn.RemoteAddr()), &packet{Conn: conn, out: bufio.NewWriter(conn)})
			default:
				return errors.New("unsupported Trojan command")
			}
		}}
	})
}

type packet struct {
	net.Conn
	out *bufio.Writer
}

func (p *packet) ReadFrom(data []byte) (int, string, error) {
	addr, err := M.SocksaddrSerializer.ReadAddrPort(p.Conn)
	if err != nil {
		return 0, "", err
	}
	var head [4]byte
	if _, err = io.ReadFull(p.Conn, head[:]); err != nil {
		return 0, "", err
	}
	size := int(binary.BigEndian.Uint16(head[:]))
	if size > len(data) || string(head[2:]) != "\r\n" {
		return 0, "", errors.New("invalid UDP frame")
	}
	n, err := io.ReadFull(p.Conn, data[:size])
	return n, addr.String(), err
}
func (p *packet) WriteTo(data []byte, addr string) (int, error) {
	if err := M.SocksaddrSerializer.WriteAddrPort(p.out, M.ParseSocksaddr(addr)); err != nil {
		return 0, err
	}
	var head [4]byte
	binary.BigEndian.PutUint16(head[:], uint16(len(data)))
	copy(head[2:], "\r\n")
	if _, err := p.out.Write(head[:]); err != nil {
		return 0, err
	}
	n, err := p.out.Write(data)
	if err != nil {
		return n, err
	}
	return n, p.out.Flush()
}
