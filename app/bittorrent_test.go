package app

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"mio/protocol/builtin"
	"mio/protocol/testclient"
)

const handshake = "\x13BitTorrent protocol"

func TestBitTorrentTCP(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6", "vless", "ss128", "ss256", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			base := kind
			if kind == "hysteria2" {
				base = "vless"
			}
			cfg, tc := fixture(t, base)
			if kind == "hysteria2" {
				in := &cfg.Inbounds[0]
				in.Protocol = kind
				in.Users[0].Password = in.Users[0].UUID
				in.Users[0].UUID = ""
			}
			s, err := Start(cfg, builtin.Lookup)
			check(t, err)
			defer s.Close()
			var client *testclient.Hysteria
			defer func() {
				if client != nil {
					client.Close()
				}
			}()
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer l.Close()
			dial := func() net.Conn {
				t.Helper()
				if kind != "hysteria2" {
					return connectTest(t, s, kind, tc, l.Addr().(*net.TCPAddr).AddrPort())
				}
				if client == nil {
					client, err = testclient.Connect(s.ports[loopback].pc.LocalAddr(), tc, testUUID, "")
					check(t, err)
				}
				c, err := client.TCP(l.Addr().String())
				check(t, err)
				return c
			}
			var forwarded uint64
			for _, sample := range []struct {
				enabled    bool
				data, want string
			}{
				{false, handshake, handshake},
				{true, handshake, ""},
				{true, handshake + "payload", ""},
				{true, "\x13BitTorrent protocoX", "\x13BitTorrent protocoX"},
				{true, "GET " + handshake, "GET " + handshake},
				{true, "\x13", "\x13"},
				{false, handshake, handshake},
			} {
				if cfg.Route.BlockBitTorrent != sample.enabled {
					cfg.Route.BlockBitTorrent = sample.enabled
					if client != nil {
						client.Close()
						client = nil
					}
					s = restartServer(t, s, cfg)
				}
				c := dial()
				defer c.Close()
				check(t, l.SetDeadline(time.Now().Add(3*time.Second)))
				split := 1
				if len(sample.data) > len(handshake) {
					split = len(sample.data)
				}
				_, err = io.WriteString(c, sample.data[:split])
				check(t, err)
				dst, err := l.AcceptTCP()
				check(t, err)
				defer dst.Close()
				check(t, dst.SetReadDeadline(time.Now().Add(2*time.Second)))
				if split < len(sample.data) {
					_, err = io.WriteString(c, sample.data[split:])
					check(t, err)
				}
				buf := make([]byte, max(1, len(sample.want)))
				n, err := io.ReadFull(dst, buf)
				if string(buf[:n]) != sample.want || sample.want == "" && (err == nil || errors.Is(err, os.ErrDeadlineExceeded)) {
					t.Fatalf("enabled=%t sent %q received %q: %v", sample.enabled, sample.data, buf[:n], err)
				}
				if len(sample.want) == 1 {
					_, err = io.WriteString(c, "X")
					check(t, err)
					_, err = io.ReadFull(dst, buf)
					check(t, err)
					if string(buf) != "X" {
						t.Fatal("lost data after partial prefix timeout")
					}
					forwarded++
				}
				dst.Close()
				c.Close()
				forwarded += uint64(len(sample.want))
			}
			eventually(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.streams == 0
			})
			check(t, s.store.Checkpoint())
			up, _, err := s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
			check(t, err)
			if up != forwarded {
				t.Fatalf("accounted %d bytes, forwarded %d", up, forwarded)
			}
		})
	}
}

func TestBitTorrentUDP(t *testing.T) {
	t.Run("enabled", func(t *testing.T) { testBitTorrentUDP(t, true) })
	t.Run("disabled", func(t *testing.T) { testBitTorrentUDP(t, false) })
}

func testBitTorrentUDP(t *testing.T, enabled bool) {
	cfg, _ := fixture(t, "snell6")
	cfg.Route.BlockBitTorrent = enabled
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
	check(t, err)
	defer raw.Close()
	check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
	first, second := udpEcho(t), udpEcho(t)
	c, err := testclient.Packet(raw, first, "snell6", testPSK, "")
	check(t, err)
	defer c.Close()
	a, b := net.UDPAddrFromAddrPort(first), net.UDPAddrFromAddrPort(second)
	ping := "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
	send := func(dst net.Addr, data string) {
		t.Helper()
		_, err := c.WriteTo([]byte(data), dst)
		check(t, err)
	}
	receive := func(dst net.Addr, want string) {
		t.Helper()
		var data [512]byte
		n, from, err := c.ReadFrom(data[:])
		check(t, err)
		if from.String() != dst.String() || string(data[:n]) != want {
			t.Fatalf("unexpected datagram from %v: %q", from, data[:n])
		}
	}
	if !enabled {
		send(a, ping)
		receive(a, ping)
		return
	}
	send(a, ping)
	send(b, "\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00abcd")
	send(a, "still open")
	receive(a, "still open")
	if s.sockets.Load() != 1 {
		t.Fatal("opened a socket for a blocked datagram")
	}
	send(b, "second")
	receive(b, "second")
}
