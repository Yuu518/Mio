package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter"
	"mio/common/relay"
	"mio/include"
	"mio/option"
	"mio/route/rule"
	"mio/test/testdns"
)

type testDatagram struct {
	payload  []byte
	releases int
}

func (d *testDatagram) Bytes() []byte { return d.payload }
func (d *testDatagram) Release()      { d.releases++; clear(d.payload) }

type datagramPipe struct {
	target  string
	packets [2]testDatagram
	next    int
	closed  chan struct{}
	reply   string
}

func (d *datagramPipe) ReadFrom([]byte) (int, string, error) { return 0, "", io.ErrUnexpectedEOF }
func (d *datagramPipe) ReadDatagram() (adapter.DatagramBuffer, string, error) {
	switch d.next {
	case 0:
		d.next++
		return &d.packets[0], "invalid", nil
	case 1:
		d.next++
		return &d.packets[1], d.target, nil
	default:
		<-d.closed
		return nil, "", net.ErrClosed
	}
}
func (d *datagramPipe) WriteTo(data []byte, addr string) (int, error) {
	if addr == d.target && len(data) == cap(data) {
		d.reply = string(data)
	}
	return 0, net.ErrClosed
}
func (d *datagramPipe) Close() error { close(d.closed); return nil }

func TestUDPBufferLifetime(t *testing.T) {
	cfg, _ := fixture(t, "ss128")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	local := &datagramPipe{target: udpEcho(t).String(), closed: make(chan struct{})}
	local.packets[0].payload = []byte("bad")
	local.packets[1].payload = []byte("good")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, packetKey{}, packetOrigin{s, loopback, s.current.Load().nodes[loopback].serve})
	check(t, handlePacket(ctx, cfg.Inbounds[0].Users[0].ID, netip.MustParseAddr("192.0.2.7"), local))
	if local.reply != "good" || local.packets[0].releases != 1 || local.packets[1].releases != 1 {
		t.Fatal(local.reply, local.packets[0].releases, local.packets[1].releases)
	}
	if s.queued.Load() != 0 || s.sockets.Load() != 0 {
		t.Fatal("unreleased response")
	}
	check(t, s.store.Checkpoint())
	up, down, err := s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
	check(t, err)
	if up != 4 || down != 4 {
		t.Fatal(up, down)
	}
}

type responseSink struct {
	adapter.Datagrams
	packets chan datagram
	closed  chan struct{}
	writing atomic.Int32
}

func (s *responseSink) Close() error { close(s.closed); return nil }

func (s *responseSink) WriteTo(data []byte, from string) (int, error) {
	writers := s.writing.Add(1)
	defer s.writing.Add(-1)
	if writers != 1 || cap(data) != len(data) {
		return 0, io.ErrShortWrite
	}
	select {
	case s.packets <- datagram{from: from, data: append([]byte(nil), data...)}:
		return len(data), nil
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func testAssociation(t *testing.T, local adapter.Datagrams) (*Server, *association) {
	t.Helper()
	cfg, _ := fixture(t, "snell6")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	t.Cleanup(func() { s.Close() })
	f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("192.0.2.7"), cfg.Inbounds[0].Users[0].ID, "", nil, "udp")
	check(t, err)
	a := newAssociation(f, local)
	t.Cleanup(func() { a.Close() })
	return s, a
}

func TestSnellPendingPeers(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6"} {
		t.Run(kind, func(t *testing.T) {
			started, resume := make(chan struct{}, 2), make(chan struct{})
			cfg, _ := fixture(t, kind)
			cfg.DNS.Servers = []option.DNSServer{{Address: testdns.Serve(t, func(_ string, typ uint16) testdns.Reply {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-resume:
				case <-t.Context().Done():
				}
				if typ == testdns.A {
					return testdns.Reply{Address: "127.0.0.1", TTL: 60}
				}
				return testdns.Reply{TTL: 60}
			})}}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("127.0.0.1"), cfg.Inbounds[0].Users[0].ID, "", nil, "udp")
			check(t, err)
			local := &responseSink{packets: make(chan datagram, 64), closed: make(chan struct{})}
			a := newAssociation(f, local)
			defer a.Close()
			first, second := udpEcho(t).String(), udpEcho(t)
			slow := net.JoinHostPort("slow.example", strconv.Itoa(int(second.Port())))
			send := func(addr string, value byte) {
				data := []byte{value}
				_, err := a.writeTo(data, addr, true)
				check(t, err)
				clear(data)
			}
			receive := func(addr string, value byte) {
				select {
				case packet := <-local.packets:
					if packet.from != addr || len(packet.data) != 1 || packet.data[0] != value {
						t.Fatal(packet.from, packet.data)
					}
				case <-time.After(time.Second):
					t.Fatal("stalled UDP peer", addr)
				}
			}
			send(first, 1)
			receive(first, 1)
			send(slow, 2)
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("missing DNS request")
			}
			send(slow, 3)
			send(first, 4)
			receive(first, 4)
			eventually(t, func() bool { return s.queued.Load() == 512 })
			close(resume)
			receive(second.String(), 2)
			receive(second.String(), 3)
			check(t, a.Close())
			if s.queued.Load() != 0 || s.sockets.Load() != 0 || len(a.pending) != 0 || a.counter.Upload.Load() != 4 || a.counter.Download.Load() != 4 {
				t.Fatal("pending UDP packets not accounted or released")
			}
		})
	}
}

func TestSnellPendingCancellation(t *testing.T) {
	local := &responseSink{packets: make(chan datagram), closed: make(chan struct{})}
	s, a := testAssociation(t, local)
	a.a.owner.bandwidth.Update(1, 0)
	check(t, a.a.owner.bandwidth.Wait(a.ctx, true, relay.Large))
	addr := udpEcho(t).String()
	_, err := a.writeTo(make([]byte, 1200), addr, true)
	check(t, err)
	eventually(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.peers[addr] != nil && len(a.pending[addr]) == 0
	})
	for range maxPendingPackets {
		_, err = a.writeTo([]byte{1}, addr, true)
		check(t, err)
	}
	if _, err = a.writeTo([]byte{1}, addr, true); err == nil || s.queued.Load() != 1536+maxPendingPackets*256 {
		t.Fatal("missing pending queue limit", err, s.queued.Load())
	}
	check(t, a.Close())
	if s.queued.Load() != 0 || s.sockets.Load() != 0 || len(a.pending) != 0 || a.counter.Upload.Load() != 0 {
		t.Fatal("cancelled pending requests retained resources or counted traffic")
	}
}

func TestUDPDirectBurst(t *testing.T) {
	local := &responseSink{packets: make(chan datagram), closed: make(chan struct{})}
	s, a := testAssociation(t, local)
	peers := []string{udpEcho(t).String(), udpEcho(t).String()}
	for i := range 24 {
		for _, addr := range peers {
			_, err := a.WriteTo([]byte{byte(i)}, addr)
			check(t, err)
		}
	}
	eventually(t, func() bool { return s.queued.Load() == 512 && local.writing.Load() == 1 })
	next := map[string]int{}
	timeout := time.After(3 * time.Second)
	for range 48 {
		select {
		case pkt := <-local.packets:
			if len(pkt.data) != 1 || int(pkt.data[0]) != next[pkt.from] {
				t.Fatal(pkt)
			}
			next[pkt.from]++
		case <-timeout:
			t.Fatal(next)
		}
	}
	if next[peers[0]] != 24 || next[peers[1]] != 24 || a.counter.Download.Load() != 48 {
		t.Fatal(next, a.counter.Download.Load())
	}
	_, err := a.WriteTo(make([]byte, 1200), peers[0])
	check(t, err)
	eventually(t, func() bool { return s.queued.Load() == 1536 && local.writing.Load() == 1 })
	check(t, a.Close())
	if s.queued.Load() != 0 || s.sockets.Load() != 0 || local.writing.Load() != 0 {
		t.Fatal("blocked write retained resources")
	}
}

func TestUDPQueuedBurst(t *testing.T) {
	s, a := testAssociation(t, nil)
	addr := udpEcho(t).String()
	for i := range 32 {
		_, err := a.WriteTo([]byte{byte(i)}, addr)
		check(t, err)
	}
	eventually(t, func() bool { return len(a.responses) == 32 })
	for i := range 32 {
		var b [1]byte
		n, from, err := a.ReadFrom(b[:])
		check(t, err)
		if from != addr || n != 1 || int(b[0]) != i {
			t.Fatal(from, n, b)
		}
	}
	if s.queued.Load() != 0 || a.counter.Download.Load() != 32 {
		t.Fatal(s.queued.Load(), a.counter.Download.Load())
	}
}

func TestUDPDirectRateCancellation(t *testing.T) {
	local := &responseSink{packets: make(chan datagram), closed: make(chan struct{})}
	s, a := testAssociation(t, local)
	a.a.owner.bandwidth.Update(0, 1)
	check(t, a.a.owner.bandwidth.Wait(a.ctx, false, relay.Large))
	_, err := a.WriteTo(make([]byte, 1200), udpEcho(t).String())
	check(t, err)
	eventually(t, func() bool { return s.queued.Load() == 1536 })
	check(t, a.Close())
	if s.queued.Load() != 0 || s.sockets.Load() != 0 || a.counter.Download.Load() != 0 {
		t.Fatal("cancelled response leaked budget or counted traffic")
	}
}

func TestUDPPeerIdle(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Timeouts.UDP = 350 * time.Millisecond
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("192.0.2.7"), cfg.Inbounds[0].Users[0].ID, "", nil, "udp")
	check(t, err)
	a := newAssociation(f, nil)
	defer a.Close()
	exchange := func(addr string) {
		_, err := a.WriteTo([]byte("a"), addr)
		check(t, err)
		_, from, err := a.ReadFrom(make([]byte, 1))
		check(t, err)
		if from != addr {
			t.Fatal(from)
		}
	}
	active, idle := udpEcho(t).String(), udpEcho(t).String()
	exchange(active)
	exchange(idle)
	a.mu.Lock()
	first := a.peers[active]
	a.mu.Unlock()
	for range 6 {
		time.Sleep(80 * time.Millisecond)
		exchange(active)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.peers[active] != first || a.peers[idle] != nil || s.sockets.Load() != 1 {
		t.Fatal("incorrect UDP peer expiry")
	}
}

func TestUDPRouteChange(t *testing.T) {
	s, a := testAssociation(t, nil)
	old, allowed := udpEcho(t), udpEcho(t)
	_, err := a.WriteTo([]byte("old"), old.String())
	check(t, err)
	eventually(t, func() bool { return len(a.responses) == 1 })
	var cfg option.Options
	cfg.Route.Final = "direct"
	cfg.Route.Rules = []option.Rule{{Port: []uint16{old.Port()}, Action: "reject"}}
	table, err := rule.New(cfg)
	check(t, err)
	current := s.current.Load()
	next := *current
	next.table = table
	s.current.Store(&next)
	defer s.current.Store(current)
	if _, err = a.WriteTo([]byte("blocked"), old.String()); err == nil {
		t.Fatal("cached UDP destination survived a route change")
	}
	_, err = a.WriteTo([]byte("ok"), allowed.String())
	check(t, err)
	eventually(t, func() bool { return len(a.responses) == 2 })
	n, from, err := a.ReadFrom(make([]byte, 64))
	check(t, err)
	if from != allowed.String() || n != 2 || a.counter.Download.Load() != 2 || s.queued.Load() != 0 {
		t.Fatal(n, from, a.counter.Download.Load(), s.queued.Load())
	}
}
