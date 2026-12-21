package app

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"mio/config"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/route"
)

func TestUDPTargetCacheAndPlanRefresh(t *testing.T) {
	s, a := testAssociation(t, nil)
	first, second := udpEcho(t), udpEcho(t)
	addrA, addrB := first.String(), second.String()

	roundtrip := func(addr, msg string) {
		t.Helper()
		n, err := a.WriteTo([]byte(msg), addr)
		check(t, err)
		if n != len(msg) {
			t.Fatal(n)
		}
		buf := make([]byte, 64)
		n, from, err := a.ReadFrom(buf)
		check(t, err)
		if from != addr || string(buf[:n]) != msg {
			t.Fatal(from, string(buf[:n]))
		}
	}

	roundtrip(addrA, "a1")
	a.mu.Lock()
	peerA := a.lastPeer
	cachedAddr := a.lastAddr
	a.mu.Unlock()
	if peerA == nil || cachedAddr != addrA || s.sockets.Load() != 1 {
		t.Fatal("target cache was not populated")
	}

	roundtrip(addrA, "a2")
	a.mu.Lock()
	samePeerA := a.lastPeer == peerA
	a.mu.Unlock()
	if !samePeerA || s.sockets.Load() != 1 {
		t.Fatal("cached target redialed unexpectedly")
	}

	cur := s.current.Load()
	swapped := *cur
	s.current.Store(&swapped)
	roundtrip(addrA, "a3")
	a.mu.Lock()
	samePeerA = a.lastPeer == peerA
	a.mu.Unlock()
	if !samePeerA || s.sockets.Load() != 1 {
		t.Fatal("cached target redialed across compatible plan swap")
	}

	roundtrip(addrB, "b1")
	a.mu.Lock()
	peerB := a.lastPeer
	a.mu.Unlock()
	if peerB == nil || peerB == peerA || s.sockets.Load() != 2 {
		t.Fatal("target switch did not cache second peer")
	}

	roundtrip(addrA, "a4")
	a.mu.Lock()
	backToA := a.lastPeer == peerA && a.lastAddr == addrA
	a.mu.Unlock()
	if !backToA || s.sockets.Load() != 2 {
		t.Fatal("returning to first target did not reuse peerA")
	}

	var cfg config.Config
	cfg.Route.Final = "direct"
	cfg.Route.Rules = []config.Rule{{Port: []uint16{first.Port()}, Action: "reject"}}
	blocked, err := route.New(cfg)
	check(t, err)
	rejectedPlan := swapped
	rejectedPlan.table = blocked
	s.current.Store(&rejectedPlan)
	defer s.current.Store(cur)

	if _, err := a.WriteTo([]byte("denied"), addrA); err == nil {
		t.Fatal("target cache bypassed route update")
	}
	a.mu.Lock()
	cleared := a.lastPeer == nil && a.lastAddr == "" && a.peers[addrA] == nil
	a.mu.Unlock()
	if !cleared {
		t.Fatal("rejected cached peer was not evicted")
	}

	roundtrip(addrB, "b2")
}

func TestUDPLazyIdleTimerExtensionAndExpiry(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Timeouts.UDP = 180 * time.Millisecond
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()

	f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("192.0.2.8"), cfg.Inbounds[0].Users[0].ID, "", nil, "udp")
	check(t, err)
	a := newAssociation(f, nil)
	defer a.Close()

	dst := udpEcho(t).String()
	buf := make([]byte, 16)
	for range 6 {
		_, err = a.WriteTo([]byte("ping"), dst)
		check(t, err)
		n, from, err := a.ReadFrom(buf)
		check(t, err)
		if from != dst || string(buf[:n]) != "ping" {
			t.Fatal(from, string(buf[:n]))
		}
		time.Sleep(60 * time.Millisecond)
	}
	if a.ctx.Err() != nil {
		t.Fatal("active association expired prematurely")
	}

	eventually(t, func() bool { return a.ctx.Err() != nil })
	eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.udpCount == 0 && s.sockets.Load() == 0
	})
}

func TestUDPConcurrentWriteAndClose(t *testing.T) {
	_, a := testAssociation(t, nil)
	targets := []string{udpEcho(t).String(), udpEcho(t).String()}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			addr := targets[i%len(targets)]
			payload := []byte("pkt")
			for range 64 {
				if _, err := a.WriteTo(payload, addr); err != nil {
					return
				}
			}
		})
	}
	time.Sleep(5 * time.Millisecond)
	check(t, a.Close())
	wg.Wait()
}

func BenchmarkSS2022UDPEcho(b *testing.B) {
	cfg, _ := fixture(b, "ss128")
	s, err := Start(cfg, builtin.Lookup)
	check(b, err)
	defer s.Close()

	in := cfg.Inbounds[0]
	serverKey, err := os.ReadFile(in.ServerKeyFile)
	check(b, err)
	userKey, err := os.ReadFile(in.Users[0].Key)
	check(b, err)

	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(b, err)
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		buf := make([]byte, 2048)
		for {
			n, from, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if _, err = echoConn.WriteToUDPAddrPort(buf[:n], from); err != nil {
				return
			}
		}
	}()
	defer func() {
		echoConn.Close()
		<-echoDone
	}()
	dst := echoConn.LocalAddr().(*net.UDPAddr).AddrPort()
	raw, err := net.Dial("udp4", s.ports[loopback].pc.LocalAddr().String())
	check(b, err)
	defer raw.Close()
	c, err := testclient.Packet(raw, dst, "ss128", string(serverKey)+":"+string(userKey), in.Method)
	check(b, err)
	defer c.Close()

	payload := bytes.Repeat([]byte{0x6b}, 1200)
	reply := make([]byte, 2048)
	target := net.UDPAddrFromAddrPort(dst)

	check(b, raw.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = c.WriteTo(payload, target)
	check(b, err)
	if n, _, err := c.ReadFrom(reply); err != nil || n != len(payload) {
		b.Fatal(n, err)
	}
	check(b, raw.SetDeadline(time.Time{}))

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		if _, err := c.WriteTo(payload, target); err != nil {
			b.Fatal(err)
		}
		n, _, err := c.ReadFrom(reply)
		if err != nil || n != len(payload) {
			b.Fatal(n, err)
		}
	}
	b.StopTimer()
}
