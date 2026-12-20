package app

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"mio/protocol/builtin"
	"mio/protocol/testclient"
)

func TestShadowsocksUDPAdmissionRetry(t *testing.T) {
	cfg, _ := fixture(t, "ss128")
	cfg.Limits.UDP = 1
	in := cfg.Inbounds[0]
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	raw, err := net.Dial("udp", s.ports[loopback].pc.LocalAddr().String())
	check(t, err)
	defer raw.Close()
	parent, err := os.ReadFile(in.ServerKeyFile)
	check(t, err)
	user, err := os.ReadFile(in.Users[0].Key)
	check(t, err)
	dst := udpEcho(t)
	c, err := testclient.Packet(raw, dst, "ss128", string(parent)+":"+string(user), in.Method)
	check(t, err)
	defer c.Close()
	addr := net.UDPAddrFromAddrPort(dst)
	data := make([]byte, 2048)
	func() {
		f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("127.0.0.1"), in.Users[0].ID, "", nil, "udp")
		check(t, err)
		defer f.end()
		for range 256 {
			_, err = c.WriteTo([]byte("blocked"), addr)
			check(t, err)
		}
		check(t, raw.SetReadDeadline(time.Now().Add(80*time.Millisecond)))
		if _, _, err := c.ReadFrom(data); !os.IsTimeout(err) {
			t.Fatal("packet admitted above limit", err)
		}
	}()
	eventually(t, func() bool {
		check(t, raw.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
		_, err := c.WriteTo([]byte("retry"), addr)
		check(t, err)
		n, _, err := c.ReadFrom(data)
		return err == nil && string(data[:n]) == "retry"
	})
}

func TestShadowsocksShutdownWithSlowUDP(t *testing.T) {
	cfg, _ := fixture(t, "ss128")
	in := cfg.Inbounds[0]
	in.Users[0].Rate.Upload = "1Kbps"
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	raw, err := net.Dial("udp", s.ports[loopback].pc.LocalAddr().String())
	check(t, err)
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	parent, err := os.ReadFile(in.ServerKeyFile)
	check(t, err)
	user, err := os.ReadFile(in.Users[0].Key)
	check(t, err)
	dst := udpEcho(t)
	c, err := testclient.Packet(raw, dst, "ss128", string(parent)+":"+string(user), in.Method)
	check(t, err)
	defer c.Close()
	addr := net.UDPAddrFromAddrPort(dst)
	payload := make([]byte, 1200)
	for range 512 {
		_, err = c.WriteTo(payload, addr)
		check(t, err)
	}
	eventually(t, func() bool { return s.sockets.Load() > 0 })
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		check(t, err)
	case <-time.After(4 * time.Second):
		t.Fatal("shutdown blocked behind UDP rate limit")
	}
	if s.sockets.Load() != 0 || s.queued.Load() != 0 {
		t.Fatal("datagrams remain after shutdown")
	}
}
