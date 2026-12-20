package app

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"mio/protocol"
	"mio/protocol/builtin"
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
func (d *datagramPipe) ReadDatagram() (protocol.DatagramBuffer, string, error) {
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
	s, err := Start(cfg, builtin.Lookup)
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
