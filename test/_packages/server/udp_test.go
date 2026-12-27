package server

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mio/include"
	"mio/option"
	"mio/service/accounting"
	"mio/test/client"
	"mio/test/testutil"
)

const loopback = "127.0.0.1:0"

func udpEcho(t *testing.T) netip.AddrPort {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		data := make([]byte, 65536)
		for {
			n, addr, err := c.ReadFromUDPAddrPort(data)
			if err != nil {
				return
			}
			c.WriteToUDPAddrPort(data[:n], addr)
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestPacketRelay(t *testing.T) {
	for _, kind := range []string{"vless", "snell5", "snell6", "ss128", "ss256"} {
		t.Run(kind, func(t *testing.T) {
			cfg, tc := fixture(t, kind)
			cfg.Timeouts.UDP = 220 * time.Millisecond
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			dst := udpEcho(t)
			key, method, network := testPSK, "", "tcp"
			if kind == "vless" {
				key = testUUID
			}
			if strings.HasPrefix(kind, "ss") {
				in := cfg.Inbounds[0]
				server, e := os.ReadFile(in.ServerKeyFile)
				check(t, e)
				user, e := os.ReadFile(in.Users[0].Password)
				check(t, e)
				key, method, network = string(server)+":"+string(user), in.Method, "udp"
			}
			raw, err := net.DialTimeout(network, s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(3 * time.Second))
			if tc != nil {
				raw = tls.Client(raw, tc)
			}
			c, err := testclient.Packet(raw, dst, kind, key, method)
			check(t, err)
			defer c.Close()
			for range 3 {
				_, err = c.WriteTo([]byte("mio"), net.UDPAddrFromAddrPort(dst))
				check(t, err)
				data := make([]byte, 4096)
				n, from, err := c.ReadFrom(data)
				check(t, err)
				if string(data[:n]) != "mio" || from.String() != dst.String() {
					t.Fatal(n, from)
				}
			}
			eventually(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.udpCount == 0 && s.sockets.Load() == 0 && len(s.perIP) == 0
			})
			check(t, s.store.Checkpoint())
			up, down, err := s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
			check(t, err)
			if up != 9 || down != 9 {
				t.Fatal(up, down)
			}
		})
	}
}

func TestShadowsocksSingleKey(t *testing.T) {
	for _, size := range []int{16, 32} {
		method := fmt.Sprintf("2022-blake3-aes-%d-gcm", size*8)
		t.Run(method, func(t *testing.T) {
			key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", size)))
			raw := fmt.Sprintf(`inbounds:
  - name: personal
    type: shadowsocks
    listen: "127.0.0.1"
    port: 0
    cipher: %s
    password: %q
`, method, key)
			cfg, err := option.Decode([]byte(raw), testutil.Dir(t))
			check(t, err)
			check(t, Check(cfg, include.Lookup))
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			addr := s.listeners[loopback].Addr().String()
			dial := func(network string) net.Conn {
				c, err := net.DialTimeout(network, addr, time.Second)
				check(t, err)
				t.Cleanup(func() { c.Close() })
				check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
				return c
			}
			kind := fmt.Sprintf("ss%d", size*8)
			stream, err := testclient.Dial(dial("tcp"), echo(t), kind, key, method)
			check(t, err)
			exchange(t, stream, []byte("stream"))
			stream.Close()
			dst := udpEcho(t)
			packets, err := testclient.Packet(dial("udp"), dst, kind, key, method)
			check(t, err)
			defer packets.Close()
			_, err = packets.WriteTo([]byte("packet"), net.UDPAddrFromAddrPort(dst))
			check(t, err)
			b := make([]byte, 2048)
			n, from, err := packets.ReadFrom(b)
			check(t, err)
			if string(b[:n]) != "packet" || from.String() != dst.String() {
				t.Fatal(n, from)
			}
			check(t, s.Close())
			store, err := accounting.Open(cfg.State.Path, time.Hour, nil)
			check(t, err)
			defer store.Close()
			up, down, err := store.Usage("personal", 1)
			check(t, err)
			if up != 12 || down != 12 {
				t.Fatal(up, down)
			}
		})
	}
}

func TestShadowsocksUDPRestart(t *testing.T) {
	cfg, _ := fixture(t, "ss128")
	in := cfg.Inbounds[0]
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	server, err := os.ReadFile(in.ServerKeyFile)
	check(t, err)
	old, err := os.ReadFile(in.Users[0].Password)
	check(t, err)
	addr := s.ports[loopback].Conn.LocalAddr().String()
	dst := udpEcho(t)
	probe := func(key string, accepted bool) {
		t.Helper()
		raw, err := net.Dial("udp", addr)
		check(t, err)
		defer raw.Close()
		c, err := testclient.Packet(raw, dst, "ss128", string(server)+":"+key, in.Method)
		check(t, err)
		defer c.Close()
		check(t, raw.SetDeadline(time.Now().Add(time.Second)))
		_, err = c.WriteTo([]byte("probe"), net.UDPAddrFromAddrPort(dst))
		check(t, err)
		data := make([]byte, 2048)
		n, _, err := c.ReadFrom(data)
		if !accepted {
			if !os.IsTimeout(err) {
				t.Fatal("expected revoked key to time out", n, err)
			}
			return
		}
		check(t, err)
		if string(data[:n]) != "probe" {
			t.Fatal("unexpected response")
		}
	}
	probe(string(old), true)
	next := base64.StdEncoding.EncodeToString([]byte("new-test-key-123"))
	check(t, os.WriteFile(in.Users[0].Password, []byte(next), 0600))
	probe(string(old), true)
	s = restartServer(t, s, cfg)
	addr = s.ports[loopback].Conn.LocalAddr().String()
	probe(next, true)
	probe(string(old), false)
}

func TestUDPQueueReclaimed(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("192.0.2.1"), cfg.Inbounds[0].Users[0].ID, "", nil, "udp")
	check(t, err)
	a := newAssociation(f, nil)
	defer a.Close()
	for range cap(a.responses) {
		data := a.pool.Take(1200)
		s.queued.Add(int64(cap(data)))
		a.responses <- datagram{data: data}
	}
	before := s.queued.Load()
	if _, _, err = a.ReadFrom(make([]byte, 1)); err != io.ErrShortBuffer {
		t.Fatal(err)
	}
	if s.queued.Load() != before-before/int64(cap(a.responses)) {
		t.Fatal("short read did not return queue budget")
	}
	check(t, a.Close())
	if s.queued.Load() != 0 || s.sockets.Load() != 0 {
		t.Fatal(s.queued.Load(), s.sockets.Load())
	}
}

func TestRepeatedSessionDrain(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	tcp, udp := echo(t), udpEcho(t)
	const rounds = 8
	for i := range rounds {
		s, err := Start(cfg, include.Lookup)
		check(t, err)
		t.Cleanup(func() { s.Close() })
		stream := connectTest(t, s, "snell6", nil, tcp)
		exchange(t, stream, []byte("tcp"))
		raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
		check(t, err)
		t.Cleanup(func() { raw.Close() })
		raw.SetDeadline(time.Now().Add(3 * time.Second))
		packets, err := testclient.Packet(raw, udp, "snell6", testPSK, "")
		check(t, err)
		_, err = packets.WriteTo([]byte("udp"), net.UDPAddrFromAddrPort(udp))
		check(t, err)
		data := make([]byte, 1024)
		n, _, err := packets.ReadFrom(data)
		check(t, err)
		if string(data[:n]) != "udp" {
			t.Fatal("unexpected payload")
		}
		exchange(t, stream, []byte("ok"))
		check(t, s.Close())
		stream.Close()
		packets.Close()
		if len(s.active) != 0 || s.handshakes != 0 || s.streams != 0 || s.udpCount != 0 || len(s.perIP) != 0 || s.sockets.Load() != 0 || s.queued.Load() != 0 {
			t.Fatalf("resources retained after shutdown %d", i)
		}
	}
	store, err := accounting.Open(cfg.State.Path, time.Hour, nil)
	check(t, err)
	defer store.Close()
	up, down, err := store.Usage("test", cfg.Inbounds[0].Users[0].ID)
	check(t, err)
	if up != rounds*8 || down != rounds*8 {
		t.Fatal("unexpected totals", up, down)
	}
}

func TestSnellQUICProxy(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6"} {
		t.Run(kind, func(t *testing.T) {
			cfg, _ := fixture(t, kind)
			cfg.Timeouts.UDP = 300 * time.Millisecond
			cfg.Inbounds[0].Network = []string{"udp"}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			if s.listeners[loopback] == nil {
				t.Fatal("missing Snell UDP over TCP listener")
			}
			addr := s.listeners[loopback].Addr().String()
			dst := udpEcho(t)
			raw, err := net.Dial("udp", addr)
			check(t, err)
			defer raw.Close()
			check(t, raw.SetDeadline(time.Now().Add(2*time.Second)))
			initial := make([]byte, 1200)
			initial[0], initial[4] = 0xc0, 1
			c, err := testclient.SnellQUIC(raw, dst, testPSK, "", initial)
			check(t, err)
			defer c.Close()
			data := make([]byte, 2048)
			total := 0
			for i, payload := range [][]byte{initial, initial, {0xe0, 1, 2}, {0x40, 3, 4}} {
				if i != 0 {
					_, err = c.WriteTo(payload, nil)
					check(t, err)
				}
				n, _, err := c.ReadFrom(data)
				check(t, err)
				if !bytes.Equal(data[:n], payload) {
					t.Fatalf("unexpected QUIC datagram %d", i)
				}
				total += len(payload)
			}
			tcp, err := net.Dial("tcp", addr)
			check(t, err)
			defer tcp.Close()
			check(t, tcp.SetDeadline(time.Now().Add(2*time.Second)))
			tunnel, err := testclient.Packet(tcp, dst, kind, testPSK, "")
			check(t, err)
			defer tunnel.Close()
			_, err = tunnel.WriteTo([]byte("tunnel"), net.UDPAddrFromAddrPort(dst))
			check(t, err)
			n, _, err := tunnel.ReadFrom(data)
			check(t, err)
			if string(data[:n]) != "tunnel" {
				t.Fatal("unexpected UDP over TCP response")
			}
			total += n
			eventually(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.udpCount == 0 && s.sockets.Load() == 0
			})
			check(t, s.store.Checkpoint())
			up, down, err := s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
			check(t, err)
			if up != uint64(total) || down != up {
				t.Fatal(up, down)
			}
			_, err = c.WriteTo([]byte{0x40, 5}, nil)
			check(t, err)
			check(t, c.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
			if _, _, err = c.ReadFrom(data); !os.IsTimeout(err) {
				t.Fatalf("expired QUIC session accepted a raw packet: %v", err)
			}
			check(t, c.SetDeadline(time.Now().Add(2*time.Second)))
			_, err = c.WriteTo(initial, nil)
			check(t, err)
			n, _, err = c.ReadFrom(data)
			check(t, err)
			if !bytes.Equal(data[:n], initial) {
				t.Fatal("QUIC session did not reopen")
			}
		})
	}
}

func TestSnellTCPOnly(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6"} {
		t.Run(kind, func(t *testing.T) {
			cfg, _ := fixture(t, kind)
			cfg.Inbounds[0].Network = []string{"tcp"}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			if s.ports[loopback] != nil {
				t.Fatal("TCP-only Snell inbound opened a UDP port")
			}
			c := connectTest(t, s, kind, nil, echo(t))
			defer c.Close()
			exchange(t, c, []byte("tcp"))
		})
	}
}

func TestSnellQUICRetarget(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	raw, err := net.Dial("udp", s.listeners[loopback].Addr().String())
	check(t, err)
	defer raw.Close()
	check(t, raw.SetDeadline(time.Now().Add(2*time.Second)))
	next, err := net.ListenPacket("udp", loopback)
	check(t, err)
	defer next.Close()
	dst := next.LocalAddr().(*net.UDPAddr).AddrPort()
	first := []byte{0xc0, 0, 0, 0, 1, 1}
	_, err = testclient.SnellQUIC(raw, udpEcho(t), testPSK, "", first)
	check(t, err)
	data := make([]byte, 64)
	n, err := raw.Read(data)
	check(t, err)
	if !bytes.Equal(data[:n], first) {
		t.Fatal("missing initial response")
	}
	_, err = testclient.SnellQUIC(raw, dst, "wrong-password", "", first)
	check(t, err)
	_, err = raw.Write([]byte("@original"))
	check(t, err)
	n, err = raw.Read(data)
	check(t, err)
	if string(data[:n]) != "@original" {
		t.Fatal("invalid initial changed the active session")
	}
	second := []byte{0xc0, 0, 0, 0, 1, 2}
	_, err = testclient.SnellQUIC(raw, dst, testPSK, "", second)
	check(t, err)
	check(t, next.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, _, err = next.ReadFrom(data)
	check(t, err)
	if !bytes.Equal(data[:n], second) {
		t.Fatal("unexpected packet at new target")
	}
}

func openSnellQUIC(t *testing.T, addr string, dst netip.AddrPort, key, userKey string, valid bool) net.PacketConn {
	t.Helper()
	raw, err := net.Dial("udp", addr)
	check(t, err)
	t.Cleanup(func() { raw.Close() })
	initial := []byte{0xc0, 0, 0, 0, 1, 2}
	proxy, err := testclient.SnellQUIC(raw, dst, key, userKey, initial)
	check(t, err)
	wait := 2 * time.Second
	if !valid {
		wait = 100 * time.Millisecond
	}
	check(t, proxy.SetReadDeadline(time.Now().Add(wait)))
	data := make([]byte, 64)
	n, _, err := proxy.ReadFrom(data)
	if valid {
		check(t, err)
		if !bytes.Equal(data[:n], initial) {
			t.Fatal("unexpected QUIC response")
		}
	} else if !os.IsTimeout(err) {
		t.Fatalf("invalid QUIC credentials: %v", err)
	}
	return proxy
}

func TestSnellCredentials(t *testing.T) {
	for _, kind := range []string{"snell5", "snell6", "snell5-http", "snell5-tls", "snell6-unshaped"} {
		for _, mode := range []string{"single", "psk", "userkey"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				dir := testutil.Dir(t)
				check(t, os.WriteFile(filepath.Join(dir, "psk"), []byte(testPSK), 0600))
				userKey := ""
				opts := "auth: single-psk\n    users: [{name: alice, psk-file: psk}]"
				if mode == "psk" {
					opts = "auth: per-user-psk\n    users: [{name: alice, psk-file: psk}, {name: bob, psk-file: alternate}]"
					check(t, os.WriteFile(filepath.Join(dir, "alternate"), []byte("another-psk-1234"), 0600))
				}
				if mode == "userkey" {
					userKey = "second-secret"
					check(t, os.WriteFile(filepath.Join(dir, "user"), []byte(userKey), 0600))
					opts = "shared-psk-file: psk\n    auth: userkey\n    users: [{name: alice, userkey-file: user}, {name: bob, userkey-file: alternate}]"
					check(t, os.WriteFile(filepath.Join(dir, "alternate"), []byte("other-userkey"), 0600))
				}
				if len(kind) > 6 {
					if kind[5] == '5' {
						opts += "\n    obfs: {type: " + kind[7:] + "}"
					} else {
						opts = "mode: " + kind[7:] + "\n    " + opts
					}
				}
				cfg, err := option.Decode([]byte(fmt.Sprintf(`inbounds:
  - name: test
    listen: 127.0.0.1
    port: 0
    type: snell
    version: %s
    %s
`, kind[5:6], opts)), dir)
				check(t, err)
				s, err := Start(cfg, include.Lookup)
				check(t, err)
				defer s.Close()
				dst := echo(t)
				udp := udpEcho(t)
				for _, id := range []int{7, 8, 0} {
					if id == 8 && mode == "single" {
						continue
					}
					valid := id != 0
					key, nested := testPSK, userKey
					if id == 8 {
						if mode == "psk" {
							key = "another-psk-1234"
						} else {
							nested = "other-userkey"
						}
					}
					if !valid {
						if nested == "" {
							key = "unknown-credential"
						} else {
							nested = "wrong-key"
						}
					}
					addr := s.listeners[loopback].Addr().String()
					openSnellQUIC(t, addr, udp, key, nested, valid)
					raw, err := net.Dial("tcp", addr)
					check(t, err)
					defer raw.Close()
					raw.SetDeadline(time.Now().Add(2 * time.Second))
					c, err := testclient.Dial(raw, dst, kind, key, nested)
					if valid {
						check(t, err)
						exchange(t, c, []byte("valid"))
						c.Close()
					} else if err == nil {
						c.Write([]byte("bad"))
						if n, _ := c.Read(make([]byte, 3)); n != 0 {
							t.Fatal("unauthorized connection")
						}
					}
				}
			})
		}
	}
}

func TestHysteriaCredentialRotation(t *testing.T) {
	cfg, tc := fixture(t, "vless")
	in := &cfg.Inbounds[0]
	in.Protocol = "hysteria2"
	in.Users[0].Password, in.Users[0].UUID = in.Users[0].UUID, ""
	second := filepath.Join(filepath.Dir(in.Users[0].Password), "second")
	check(t, os.WriteFile(second, []byte("other"), 0600))
	in.Users = append(in.Users, option.User{ID: 2, Name: "bob", Password: second})
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	pc := s.ports[loopback].Conn
	addr := pc.LocalAddr()
	dst := echo(t).String()
	first, err := testclient.Connect(addr, tc, testUUID, "")
	check(t, err)
	defer first.Close()
	old, err := testclient.Connect(addr, tc, "other", "")
	check(t, err)
	defer old.Close()
	stream := func(client *testclient.Hysteria) net.Conn {
		t.Helper()
		c, err := client.TCP(dst)
		check(t, err)
		check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
		exchange(t, c, []byte("hello"))
		return c
	}
	a, b := stream(first), stream(old)
	defer a.Close()
	defer b.Close()
	check(t, os.WriteFile(second, []byte("rotated"), 0600))
	adapter, err := include.Lookup(in.Protocol)
	check(t, err)
	cred, err := adapter.Read(*in)
	check(t, err)
	next := *s.current.Load()
	n, err := makeNode(*in, cred, next.nodes[loopback], adapter, nil)
	check(t, err)
	next.nodes = map[string]*node{loopback: n}
	check(t, s.apply(&next))
	if pc != s.ports[loopback].Conn {
		t.Fatal("UDP socket was replaced")
	}
	if bad, err := testclient.Connect(addr, tc, "other", ""); err == nil {
		bad.Close()
		t.Fatal("old credential accepted")
	}
	updated, err := testclient.Connect(addr, tc, "rotated", "")
	check(t, err)
	defer updated.Close()
	stream(updated).Close()
	exchange(t, a, []byte("still active"))
	stream(first).Close()
	check(t, b.SetReadDeadline(time.Now().Add(time.Second)))
	if _, err = b.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("old stream still active", err)
	}
}

func TestHysteriaTCPDisconnect(t *testing.T) {
	cfg, tc := fixture(t, "vless")
	in := &cfg.Inbounds[0]
	in.Protocol = "hysteria2"
	in.Network = []string{"tcp"}
	in.Users[0].Password, in.Users[0].UUID = in.Users[0].UUID, ""
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	addr := s.ports[loopback].Conn.LocalAddr()
	before := runtime.NumGoroutine()
	for range 16 {
		client, err := testclient.Connect(addr, tc, testUUID, "")
		check(t, err)
		if u, err := client.UDP(); err == nil {
			u.Close()
			client.Close()
			t.Fatal("unexpected UDP support")
		}
		check(t, client.Close())
	}
	eventually(t, func() bool { return runtime.NumGoroutine() <= before+4 })
}

func TestHysteria(t *testing.T) {
	for _, obfs := range []string{"", "salamander"} {
		t.Run("hysteria2-"+obfs, func(t *testing.T) {
			cfg, tc := fixture(t, "vless")
			in := &cfg.Inbounds[0]
			in.Protocol = "hysteria2"
			in.Users[0].Password = in.Users[0].UUID
			in.Users[0].UUID = ""
			if obfs != "" {
				in.Obfs = obfs
				in.ObfsPassword = filepath.Join(filepath.Dir(in.Users[0].Password), "obfs")
				check(t, os.WriteFile(in.ObfsPassword, []byte(testUUID), 0600))
				obfs = testUUID
			}
			s, err := Start(cfg, include.Lookup)
			check(t, err)
			defer s.Close()
			addr := s.ports[loopback].Conn.LocalAddr()
			cert := in.TLS
			in.TLS = nil
			if Check(cfg, include.Lookup) == nil {
				t.Fatal("accepted missing TLS")
			}
			in.TLS = cert
			if bad, e := testclient.Connect(addr, tc, "wrong", obfs); e == nil {
				bad.Close()
				t.Fatal("wrong password accepted")
			}
			client, err := testclient.Connect(addr, tc, testUUID, obfs)
			check(t, err)
			defer client.Close()
			tcp := echo(t).String()
			c, err := client.TCP(tcp)
			check(t, err)
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			exchange(t, c, []byte("hysteria"))
			dst := udpEcho(t).String()
			u, err := client.UDP()
			check(t, err)
			defer u.Close()
			timeout := time.AfterFunc(4*time.Second, func() { client.Close() })
			defer timeout.Stop()
			check(t, u.Send([]byte("udp"), dst))
			data, src, err := u.Receive()
			check(t, err)
			if string(data) != "udp" || src != dst {
				t.Fatal(data, src)
			}
			var up, down uint64
			eventually(t, func() bool {
				check(t, s.store.Checkpoint())
				up, down, err = s.store.Usage("test", cfg.Inbounds[0].Users[0].ID)
				check(t, err)
				return up >= 11 && down >= 11
			})
			if up != 11 || down != 11 {
				t.Fatal(up, down)
			}
			check(t, os.WriteFile(in.Users[0].Password, []byte("new-password"), 0600))
			s = restartServer(t, s, cfg)
			addr = s.ports[loopback].Conn.LocalAddr()
			if bad, e := testclient.Connect(addr, tc, testUUID, obfs); e == nil {
				bad.Close()
				t.Fatal("revoked QUIC user accepted")
			}
			updated, err := testclient.Connect(addr, tc, "new-password", obfs)
			check(t, err)
			updated.Close()
		})
	}
}
