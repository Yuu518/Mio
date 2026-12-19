package hysteria2

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

type batchSocket struct {
	*socket
	raw     syscall.RawConn
	mu      sync.Mutex
	headers [8]unix.Mmsghdr
	vectors [8]unix.Iovec
	names   [8][unix.SizeofSockaddrInet6]byte
	read    func(uintptr) bool
	count   int
	errno   syscall.Errno
	single  bool
}

func init() {
	withBatch = func(c *socket) net.PacketConn {
		raw, err := c.SyscallConn()
		if err != nil {
			return c
		}
		b := &batchSocket{socket: c, raw: raw}
		b.read = b.receive
		return b
	}
}

func (c *batchSocket) receive(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&c.headers[0])), uintptr(c.count), unix.MSG_DONTWAIT, 0, 0)
		switch errno {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return false
		default:
			c.count, c.errno = int(n), errno
			return true
		}
	}
}

func (c *batchSocket) readOne(m *ipv4.Message) (int, error) {
	n, nn, flags, addr, err := c.ReadMsgUDPAddrPort(m.Buffers[0], m.OOB)
	if err != nil {
		return 0, err
	}
	m.N, m.NN, m.Flags, m.Addr = n, nn, flags, c.peer(addr)
	return 1, nil
}

func (c *batchSocket) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ms) == 0 {
		return 0, unix.EINVAL
	}
	n := min(len(ms), len(c.headers))
	for i := range ms[:n] {
		if flags != 0 || len(ms[i].Buffers) != 1 || len(ms[i].Buffers[0]) == 0 {
			return ipv4.NewPacketConn(c.UDPConn).ReadBatch(ms, flags)
		}
	}
	if c.single {
		return c.readOne(&ms[0])
	}
	c.count = n
	for i, m := range ms[:n] {
		vec := &c.vectors[i]
		vec.Base = &m.Buffers[0][0]
		vec.SetLen(len(m.Buffers[0]))
		h := &c.headers[i].Hdr
		h.Iov = vec
		h.SetIovlen(1)
		h.Name = &c.names[i][0]
		h.Namelen = uint32(len(c.names[i]))
		if len(m.OOB) > 0 {
			h.Control = &m.OOB[0]
			h.SetControllen(len(m.OOB))
		}
	}
	defer func() { clear(c.headers[:n]); clear(c.vectors[:n]) }()
	if err := c.raw.Read(c.read); err != nil {
		return 0, err
	}
	if c.errno == unix.ENOSYS || c.errno == unix.EPERM {
		c.single = true
		return c.readOne(&ms[0])
	}
	if c.errno != 0 {
		return 0, c.errno
	}
	for i := range c.count {
		h := &c.headers[i]
		src, err := source(c.names[i][:], h.Hdr.Namelen)
		if err != nil {
			return 0, err
		}
		m := &ms[i]
		m.N, m.NN, m.Flags = int(h.Len), int(h.Hdr.Controllen), int(h.Hdr.Flags)
		m.Addr = c.peer(src)
	}
	return c.count, nil
}

func source(b []byte, n uint32) (netip.AddrPort, error) {
	var ip netip.Addr
	switch {
	case n == unix.SizeofSockaddrInet4 && binary.NativeEndian.Uint16(b) == unix.AF_INET:
		ip = netip.AddrFrom4([4]byte(b[4:8]))
	case n == unix.SizeofSockaddrInet6 && binary.NativeEndian.Uint16(b) == unix.AF_INET6:
		ip = netip.AddrFrom16([16]byte(b[8:24]))
		if zone := binary.NativeEndian.Uint32(b[24:28]); zone != 0 {
			ip = ip.WithZone(strconv.FormatUint(uint64(zone), 10))
		}
	default:
		return netip.AddrPort{}, unix.EAFNOSUPPORT
	}
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[2:4])), nil
}
