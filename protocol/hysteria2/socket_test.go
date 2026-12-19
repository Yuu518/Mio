package hysteria2

import (
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func socketPair(t testing.TB) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.Close() })
	src, err := net.DialUDP("udp4", nil, dst.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { src.Close() })
	dst.SetReadDeadline(time.Now().Add(20 * time.Second))
	return dst, src
}

func TestRepeatedSender(t *testing.T) {
	dst, src := socketPair(t)
	c := wrapSocket(dst)
	data := []byte{3, 5, 7}
	buf := make([]byte, len(data))
	read := func() net.Addr {
		if _, err := src.Write(data); err != nil {
			t.Fatal(err)
		}
		n, addr, err := c.ReadFrom(buf)
		if err != nil || n != len(data) || addr.(*net.UDPAddr).AddrPort() != src.LocalAddr().(*net.UDPAddr).AddrPort() {
			t.Fatal(n, addr, err)
		}
		return addr
	}
	if read() != read() {
		t.Fatal("repeated UDP sender allocated another address")
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if _, a, err := c.ReadFrom(buf); err == nil || a != nil {
		t.Fatal(a, err)
	}
}

func TestPeerLifetime(t *testing.T) {
	c := &socket{seed: maphash.MakeSeed()}
	first := netip.MustParseAddrPort("[fe80::1%2]:1234")
	saved := c.peer(first)
	var wg sync.WaitGroup
	for _, host := range []string{"192.0.2.1", "::ffff:192.0.2.1", "fe80::1%2", "fe80::1%3", "2001:db8::1"} {
		wg.Go(func() {
			ip := netip.MustParseAddr(host)
			for i := 1; i <= 4096; i++ {
				addr := netip.AddrPortFrom(ip, uint16(i))
				if got := c.peer(addr).AddrPort(); got != addr {
					t.Errorf("got %v, want %v", got, addr)
					return
				}
			}
		})
	}
	wg.Wait()
	if saved.AddrPort() != first {
		t.Fatal("replaced entry modified a live connection")
	}
	if n := testing.AllocsPerRun(1000, func() { c.peer(first) }); n != 0 {
		t.Fatalf("cached peer: %v allocations", n)
	}
}

func BenchmarkPeer(b *testing.B) {
	c := &socket{seed: maphash.MakeSeed()}
	peer := netip.MustParseAddrPort("192.0.2.1:443")
	b.ReportAllocs()
	for b.Loop() {
		c.peer(peer)
	}
}
