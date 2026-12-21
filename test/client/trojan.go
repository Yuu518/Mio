package testclient

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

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
