package trojan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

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
				return h.Packet(ctx, id, config.Host(conn.RemoteAddr()), &packet{conn})
			default:
				return errors.New("unsupported Trojan command")
			}
		}}
	})
}

type packet struct{ net.Conn }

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
	if len(data) > math.MaxUint16 {
		return 0, io.ErrShortBuffer
	}
	dst := M.ParseSocksaddr(addr)
	frame := buf.NewSize(M.SocksaddrSerializer.AddrPortLen(dst) + 4 + len(data))
	defer frame.Release()
	if err := M.SocksaddrSerializer.WriteAddrPort(frame, dst); err != nil {
		return 0, err
	}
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
