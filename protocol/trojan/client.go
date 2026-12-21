package trojan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"

	"mio/config"
	"mio/protocol"
)

func (Adapter) Client(p config.Proxy) (*protocol.Client, error) {
	sum := sha256.Sum224([]byte(p.Password))
	auth := hex.EncodeToString(sum[:]) + "\r\n"
	dial := func(cmd byte) func(net.Conn, netip.AddrPort) (net.Conn, error) {
		return func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
			w := bufio.NewWriterSize(c, 80)
			w.WriteString(auth)
			w.WriteByte(cmd)
			if err := M.SocksaddrSerializer.WriteAddrPort(w, M.SocksaddrFromNetIP(dst)); err != nil {
				return nil, err
			}
			w.WriteString("\r\n")
			if err := w.Flush(); err != nil {
				return nil, err
			}
			if cmd == 3 {
				return &connected{&packet{Conn: c, reader: bufio.NewReaderSize(c, 512)}, dst.String()}, nil
			}
			return c, nil
		}
	}
	return &protocol.Client{TCP: dial(1), UDP: dial(3)}, nil
}

type connected struct {
	*packet
	target string
}

func (c *connected) Write(b []byte) (int, error) { return c.packet.WriteTo(b, c.target) }
func (c *connected) Read(b []byte) (int, error) {
	n, from, err := c.packet.ReadFrom(b)
	if err == nil && from != c.target {
		return 0, errors.New("unexpected UDP source")
	}
	return n, err
}
