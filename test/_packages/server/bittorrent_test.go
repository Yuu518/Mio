package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"mio/include"
	"mio/option"
	"mio/protocol/shadowsocks"
	"mio/test/client"
	"mio/test/testdns"
)

const handshake = "\x13BitTorrent protocol"

func TestBitTorrentInitialPayload(t *testing.T) {
	for _, kind := range []string{"aes-128-gcm", "ss128", "ss256", "trojan"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			base := kind
			switch kind {
			case "aes-128-gcm":
				base = "ss128"
			case "trojan":
				base = "vless"
			}
			cfg, tc := fixture(t, base)
			cfg.Route.BlockBitTorrent = true
			in := &cfg.Inbounds[0]
			u := &in.Users[0]
			password := testPSK
			switch kind {
			case "aes-128-gcm":
				in.Method, in.ServerKeyFile = kind, ""
				check(t, os.WriteFile(u.Password, []byte(password), 0600))
			case "trojan":
				in.Protocol = kind
				u.Password, u.UUID = u.UUID, ""
				cfg.DNS.Servers = []option.DNSServer{{Address: testdns.Serve(t, func(name string, typ uint16) testdns.Reply {
					t.Errorf("unexpected DNS lookup for %s", name)
					return testdns.Reply{}
				})}}
			default:
				server, err := os.ReadFile(in.ServerKeyFile)
				check(t, err)
				user, err := os.ReadFile(u.Password)
				check(t, err)
				password = string(server) + ":" + string(user)
			}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer l.Close()
			dst := l.Addr().(*net.TCPAddr).AddrPort()
			open := func(data string, domain bool) net.Conn {
				t.Helper()
				raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
				check(t, err)
				t.Cleanup(func() { raw.Close() })
				check(t, raw.SetDeadline(time.Now().Add(4*time.Second)))
				if tc != nil {
					c := tls.Client(raw, tc)
					address := "\x01\x7f\x00\x00\x01"
					if domain {
						address = "\x03\x0btarget.test"
					}
					_, err = fmt.Fprintf(c, "%x\r\n\x01%s%s\r\n%s", sha256.Sum224([]byte(testUUID)), address, []byte{byte(dst.Port() >> 8), byte(dst.Port())}, data)
					check(t, err)
					return c
				}
				client, err := (shadowsocks.Adapter{}).Client(option.Proxy{Method: in.Method, Password: password})
				check(t, err)
				c, err := client.EarlyTCP(raw, dst)
				check(t, err)
				_, err = c.Write([]byte(data))
				check(t, err)
				return c
			}
			rejected := func(c net.Conn) {
				t.Helper()
				defer c.Close()
				if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expected rejection, got %d bytes, %v", n, err)
				}
				check(t, l.SetDeadline(time.Now().Add(50*time.Millisecond)))
				if conn, err := l.AcceptTCP(); err == nil {
					conn.Close()
					t.Fatal("dialed before rejecting handshake")
				} else if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			}
			rejected(open(handshake+"payload", false))
			if tc != nil {
				rejected(open(handshake, true))
			}
			const split = 7
			c := open(handshake[:split], false)
			_, err = c.Write([]byte(handshake[split:]))
			check(t, err)
			rejected(c)
			var forwarded uint64
			for _, sample := range []struct {
				initial, suffix string
				late, disabled  bool
			}{
				{initial: "GET " + handshake},
				{initial: handshake[:split], suffix: "X payload that spans the prefix buffer"},
				{initial: handshake[:split], late: true},
				{initial: handshake, disabled: true},
			} {
				if sample.disabled {
					cfg.Route.BlockBitTorrent = false
					s = restartServer(t, s, cfg)
				}
				c = open(sample.initial, false)
				if sample.suffix != "" {
					_, err = c.Write([]byte(sample.suffix))
					check(t, err)
				}
				check(t, l.SetDeadline(time.Now().Add(2*time.Second)))
				target, err := l.AcceptTCP()
				check(t, err)
				defer target.Close()
				check(t, target.SetDeadline(time.Now().Add(2*time.Second)))
				want := sample.initial + sample.suffix
				forwarded += uint64(len(want))
				got := make([]byte, len(want))
				_, err = io.ReadFull(target, got)
				check(t, err)
				if string(got) != want {
					t.Fatalf("got %q, want %q", got, want)
				}
				_, err = target.Write(got)
				check(t, err)
				_, err = io.ReadFull(c, got)
				check(t, err)
				if string(got) != want {
					t.Fatalf("reply %q, want %q", got, want)
				}
				if sample.late {
					_, err = c.Write([]byte(handshake[split:]))
					check(t, err)
					if n, err := target.Read(got); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("late handshake forwarded: %d bytes, %v", n, err)
					}
				}
				c.Close()
			}
			eventually(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.streams == 0
			})
			check(t, s.store.Checkpoint())
			up, down, err := s.store.Usage("test", u.ID)
			check(t, err)
			if up != forwarded || down != forwarded {
				t.Fatalf("accounted %d/%d, forwarded %d in each direction", up, down, forwarded)
			}
		})
	}
}

type splitFrameConn struct {
	net.Conn
	pause func()
}

func (c *splitFrameConn) Write(p []byte) (int, error) {
	if c.pause == nil || len(p) < 2 {
		return c.Conn.Write(p)
	}
	n, err := c.Conn.Write(p[:1])
	if err != nil {
		return n, err
	}
	c.pause()
	c.pause = nil
	m, err := c.Conn.Write(p[1:])
	return n + m, err
}

func TestBitTorrentSplitFrame(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6", "snell6-unshaped", "ss128", "ss256", "aes-128-gcm", "vmess", "naive", "vless"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			base := kind
			switch kind {
			case "snell6-unshaped":
				base = "snell6"
			case "aes-128-gcm":
				base = "ss128"
			case "vmess", "naive":
				base = "vless"
			}
			cfg, tc := fixture(t, base)
			cfg.Route.BlockBitTorrent = true
			in := &cfg.Inbounds[0]
			u := &in.Users[0]
			switch kind {
			case "snell6-unshaped":
				in.Mode = "unshaped"
			case "aes-128-gcm":
				in.Method, in.ServerKeyFile = kind, ""
				check(t, os.WriteFile(u.Password, []byte(testPSK), 0600))
			case "vmess":
				in.Protocol = kind
			case "naive":
				in.Protocol = kind
				u.Password, u.UUID, u.Username = u.UUID, "", u.UUID+".username"
				check(t, os.WriteFile(u.Username, []byte("alice"), 0600))
			}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer l.Close()
			dst := l.Addr().(*net.TCPAddr).AddrPort()
			raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(t, raw.SetDeadline(deadline))
			check(t, l.SetDeadline(deadline))
			if tc != nil {
				raw = tls.Client(raw, tc)
			}
			wire := &splitFrameConn{Conn: raw}
			var c net.Conn
			switch kind {
			case "vmess":
				c, err = testclient.VMess(wire, dst, testUUID)
			case "naive":
				c = wire
				_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nPadding: test\r\n\r\n", dst, dst, base64.StdEncoding.EncodeToString([]byte("alice:"+testUUID)))
				check(t, err)
				resp, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
				check(t, e)
				if resp.StatusCode != 200 {
					t.Fatal(resp.Status)
				}
			case "aes-128-gcm":
				client, e := (shadowsocks.Adapter{}).Client(option.Proxy{Method: kind, Password: testPSK})
				check(t, e)
				c, err = client.TCP(wire, dst)
			case "ss128", "ss256":
				server, e := os.ReadFile(in.ServerKeyFile)
				check(t, e)
				user, e := os.ReadFile(u.Password)
				check(t, e)
				c, err = testclient.Dial(wire, dst, kind, string(server)+":"+string(user), in.Method)
			case "vless":
				c, err = testclient.Dial(wire, dst, kind, testUUID, "")
			default:
				c, err = testclient.Dial(wire, dst, kind, testPSK, "")
			}
			check(t, err)
			defer c.Close()
			send := func(data []byte) {
				t.Helper()
				if kind == "naive" {
					data = append([]byte{0, byte(len(data)), 0}, data...)
				}
				_, err := c.Write(data)
				check(t, err)
			}
			send([]byte{0x13})
			target, err := l.AcceptTCP()
			check(t, err)
			defer target.Close()
			check(t, target.SetReadDeadline(deadline))
			wire.pause = func() {
				var first [1]byte
				_, err := io.ReadFull(target, first[:])
				check(t, err)
				if first[0] != 0x13 {
					t.Fatal("wrong prefix")
				}
			}
			payload := bytes.Repeat([]byte("hello"), 32)
			send(payload)
			if wire.pause != nil {
				t.Fatal("frame was not split")
			}
			got := make([]byte, len(payload))
			_, err = io.ReadFull(target, got)
			check(t, err)
			if !bytes.Equal(got, payload) {
				t.Fatal("corrupt payload after prefix timeout")
			}
		})
	}
}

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
			s, err := Start(cfg, include.Lookup)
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
					client, err = testclient.Connect(s.ports[loopback].Conn.LocalAddr(), tc, testUUID, "")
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
	s, err := Start(cfg, include.Lookup)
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
