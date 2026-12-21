package hysteria2

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

type batchReader interface {
	ReadBatch([]ipv4.Message, int) (int, error)
}

func batchMessages(n int) []ipv4.Message {
	msgs := make([]ipv4.Message, n)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 1500)}
		msgs[i].OOB = make([]byte, 128)
	}
	return msgs
}

func TestBatchSources(t *testing.T) {
	dst, src := socketPair(t)
	raw, err := dst.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var opt error
	if err = raw.Control(func(fd uintptr) { opt = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1) }); err != nil || opt != nil {
		t.Fatal(err, opt)
	}
	c, ok := wrapSocket(dst).(batchReader)
	if !ok {
		t.Fatal("Linux receive path bypasses peer cache")
	}
	second, err := net.DialUDP("udp4", nil, dst.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	msgs := batchMessages(8)
	peers := []*net.UDPConn{src, second, src, second, src}
	for i, p := range peers {
		if _, err = p.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	var first net.Addr
	for total := 0; total < len(peers); {
		n, err := c.ReadBatch(msgs, 0)
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
		for _, m := range msgs[:n] {
			if m.N != 1 || m.NN == 0 || int(m.Buffers[0][0]) != total || m.Addr.String() != peers[total].LocalAddr().String() {
				t.Fatal(total, m.N, m.NN, m.Addr)
			}
			if total == 0 {
				first = m.Addr
			} else if total%2 == 0 && m.Addr != first {
				t.Fatal("batch sender address was not reused")
			}
			total++
		}
	}
	dst.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err = c.ReadBatch(msgs, 0); err == nil {
		t.Fatal("ignored deadline")
	}
	dst.Close()
	if _, err = c.ReadBatch(msgs, 0); err == nil {
		t.Fatal("ignored close")
	}
}

func TestBatchIPv6(t *testing.T) {
	var name [unix.SizeofSockaddrInet6]byte
	binary.NativeEndian.PutUint16(name[:], unix.AF_INET6)
	binary.BigEndian.PutUint16(name[2:], 5353)
	ip := netip.MustParseAddr("fe80::12").As16()
	copy(name[8:24], ip[:])
	binary.NativeEndian.PutUint32(name[24:], 3)
	if got, err := source(name[:], uint32(len(name))); err != nil || got != netip.MustParseAddrPort("[fe80::12%3]:5353") {
		t.Fatal(got, err)
	}
	if _, err := source(name[:], unix.SizeofSockaddrInet4); err == nil {
		t.Fatal("accepted truncated address")
	}
	dst, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip(err)
	}
	defer dst.Close()
	dst.SetReadDeadline(time.Now().Add(time.Second))
	src, err := net.DialUDP("udp6", nil, dst.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	c := wrapSocket(dst).(*batchSocket)
	msgs := batchMessages(1)
	if _, err = src.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if n, err := c.ReadBatch(msgs, 0); err != nil || n != 1 || msgs[0].Addr.String() != src.LocalAddr().String() {
		t.Fatal(n, err, msgs[0].Addr)
	}
	if c.vectors[0].Base != nil || c.headers[0].Hdr.Control != nil {
		t.Fatal("batch retained caller buffers")
	}
}

func TestBlockedBatchSyscall(t *testing.T) {
	dst, src := socketPair(t)
	c := wrapSocket(dst).(*batchSocket)
	attempts := 0
	c.read = func(uintptr) bool { attempts++; c.errno = unix.EPERM; return true }
	msgs := batchMessages(8)
	for i := range 2 {
		if _, err := src.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if n, err := c.ReadBatch(msgs, 0); err != nil || n != 1 || msgs[0].Buffers[0][0] != byte(i) || msgs[0].Addr.String() != src.LocalAddr().String() {
			t.Fatal(n, err)
		}
	}
	if attempts != 1 {
		t.Fatal(attempts)
	}
}

func BenchmarkBatch(b *testing.B) {
	for _, name := range []string{"native", "cached"} {
		b.Run(name, func(b *testing.B) {
			dst, src := socketPair(b)
			var reader batchReader = ipv4.NewPacketConn(dst)
			if name == "cached" {
				reader = wrapSocket(dst).(batchReader)
			}
			msgs := batchMessages(8)
			data := make([]byte, 1200)
			b.ReportAllocs()
			for b.Loop() {
				for range msgs {
					if _, err := src.Write(data); err != nil {
						b.Fatal(err)
					}
				}
				for n := 0; n < len(msgs); {
					count, err := reader.ReadBatch(msgs, 0)
					if err != nil || count == 0 {
						b.Fatal(count, err)
					}
					n += count
				}
			}
		})
	}
}
