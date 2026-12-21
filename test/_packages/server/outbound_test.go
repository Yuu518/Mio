package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"mio/adapter"
	"mio/include"
	"mio/option"
	"mio/service/panel/xboard"
	"mio/test/client"
	"mio/test/testdns"
)

func TestShadowsocksInitialPayload(t *testing.T) {
	cfg, _ := fixture(t, "ss128")
	in := cfg.Inbounds[0]
	user, err := os.ReadFile(in.Users[0].Password)
	check(t, err)
	server, err := os.ReadFile(in.ServerKeyFile)
	check(t, err)
	in.Users[0].ID, in.Users[0].Name = 7, ""
	credentials := adapter.Credentials{ServerKey: string(server), Users: map[int64]adapter.Credential{7: {Key: string(user)}}}
	l, err := net.Listen("tcp4", loopback)
	check(t, err)
	defer l.Close()
	p := option.Proxy{Host: "127.0.0.1", Port: uint16(l.Addr().(*net.TCPAddr).Port), Method: in.Method, Password: string(server) + ":" + string(user)}
	cfg.Inbounds = nil
	cfg.Route.BlockBitTorrent = true
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	snap := &xboard.Snapshot{Inbound: in, Credentials: credentials, Outbounds: []option.Outbound{{Name: "remote", Type: "shadowsocks", Proxy: p}}, Rules: []option.Rule{{Outbound: "remote"}}}
	check(t, s.publish(new(xboard.Client), "test", snap, time.Time{}))
	factory, err := include.Lookup("shadowsocks")
	check(t, err)
	client, err := factory.(adapter.Connector).Client(p)
	check(t, err)
	for _, early := range []bool{true, false} {
		upstream, err := factory.New(in, credentials, adapter.Handle{Stream: func(_ context.Context, _ int64, c net.Conn, _ adapter.Destination) error {
			if c.(interface{ HasInitialPayload() bool }).HasInitialPayload() != early {
				return fmt.Errorf("unexpected initial payload, early=%t", early)
			}
			if !early {
				if _, err := c.Write([]byte("ready")); err != nil {
					return err
				}
			}
			_, err := io.CopyN(c, c, 10)
			return err
		}})
		check(t, err)
		defer upstream.Retire()
		done := make(chan error, 1)
		go func() {
			c, err := l.Accept()
			if err == nil {
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				err = upstream.TCP(t.Context(), c)
			}
			done <- err
		}()
		raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
		check(t, err)
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(4 * time.Second))
		open := client.TCP
		if early {
			open = client.EarlyTCP
		}
		c, err := open(raw, netip.MustParseAddrPort("192.0.2.1:443"))
		check(t, err)
		if !early {
			var banner [5]byte
			_, err = io.ReadFull(c, banner[:])
			check(t, err)
			if string(banner[:]) != "ready" {
				t.Fatal("missing server greeting")
			}
		}
		exchange(t, c, []byte("first"))
		exchange(t, c, []byte("again"))
		c.Close()
		check(t, <-done)
	}
}

func TestOutboundStrategy(t *testing.T) {
	cfg, tc := fixture(t, "vless")
	in := &cfg.Inbounds[0]
	in.Protocol = "hysteria2"
	in.Users[0].Password = in.Users[0].UUID
	in.Users[0].UUID = ""
	cfg.Route.Strategy = option.OnlyIPv4
	cfg.DNS.Servers = []option.DNSServer{{Address: testdns.Serve(t, func(name string, typ uint16) testdns.Reply {
		if typ != testdns.A {
			t.Errorf("unexpected query %s type %d", name, typ)
			return testdns.Reply{}
		}
		return testdns.Reply{Address: "127.0.0.1", TTL: 30}
	})}}
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	client, err := testclient.Connect(s.ports[loopback].Conn.LocalAddr(), tc, testUUID, "")
	check(t, err)
	defer client.Close()
	timeout := time.AfterFunc(4*time.Second, func() { client.Close() })
	defer timeout.Stop()
	c, err := client.TCP(fmt.Sprintf("tcp.example:%d", echo(t).Port()))
	check(t, err)
	defer c.Close()
	exchange(t, c, []byte("tcp"))
	dst := udpEcho(t)
	u, err := client.UDP()
	check(t, err)
	defer u.Close()
	check(t, u.Send([]byte("udp"), fmt.Sprintf("udp.example:%d", dst.Port())))
	data, src, err := u.Receive()
	check(t, err)
	if string(data) != "udp" || src != dst.String() {
		t.Fatal(data, src)
	}
}

func TestProxyOutbounds(t *testing.T) {
	for _, kind := range []string{"http", "socks", "shadowsocks", "vmess", "vless", "trojan"} {
		t.Run(kind, func(t *testing.T) {
			cfg, trust := fixture(t, "vless")
			in := &cfg.Inbounds[0]
			in.Protocol = kind
			p := option.Proxy{Host: "127.0.0.1", Password: testUUID}
			switch kind {
			case "http", "socks", "trojan":
				in.Users[0].Password = in.Users[0].UUID
				in.Users[0].UUID = ""
				if kind != "trojan" {
					p.Username = "local-user"
					in.Users[0].Username = in.Users[0].Password + ".username"
					check(t, os.WriteFile(in.Users[0].Username, []byte(p.Username), 0600))
				}
			case "shadowsocks":
				cfg, _ = fixture(t, "ss128")
				in = &cfg.Inbounds[0]
				user, err := os.ReadFile(in.Users[0].Password)
				check(t, err)
				key, err := os.ReadFile(in.ServerKeyFile)
				check(t, err)
				p.Method, p.Password = in.Method, string(key)+":"+string(user)
			case "vmess":
				p.Method = "aes-128-gcm"
			}
			if kind != "vless" && kind != "trojan" {
				in.TLS = nil
			}
			upstream, err := Start(cfg, include.Lookup)
			check(t, err)
			defer upstream.Close()
			p.Port = uint16(upstream.listeners[loopback].Addr().(*net.TCPAddr).Port)
			if in.TLS != nil {
				p.TLS = true
				p.ServerName = "127.0.0.1"
			}
			local, _ := fixture(t, "snell6")
			local.Inbounds[0].Users[0].ID, local.Inbounds[0].Users[0].Name = 7, ""
			snap := &xboard.Snapshot{Inbound: local.Inbounds[0], Credentials: adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: testPSK}}}, Outbounds: []option.Outbound{{Name: "remote", Type: kind, Proxy: p}}, Rules: []option.Rule{{Outbound: "remote"}}}
			local.Inbounds = nil
			s, err := Start(local, include.Lookup)
			check(t, err)
			defer s.Close()
			check(t, s.publish(new(xboard.Client), "test", snap, time.Time{}))
			dst := echo(t)
			c := connectTest(t, s, "snell6", nil, dst)
			defer c.Close()
			if p.TLS {
				c.Write([]byte("no trust"))
				if _, err = c.Read(make([]byte, 8)); err == nil || os.IsTimeout(err) {
					t.Fatal("accepted untrusted proxy certificate or stalled")
				}
				client := s.current.Load().nodes[loopback].router.Clients["remote"]
				for _, network := range []string{"tcp", "udp"} {
					dst := dst
					open := client.TCP
					if network == "udp" {
						dst = udpEcho(t)
						open = client.UDP
					}
					raw, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", netip.AddrPortFrom(netip.MustParseAddr(p.Host), p.Port).String(), trust)
					check(t, err)
					defer raw.Close()
					raw.SetDeadline(time.Now().Add(3 * time.Second))
					tunnel, err := open(raw, dst)
					check(t, err)
					exchange(t, tunnel, []byte("trusted "+network))
					tunnel.Close()
				}
				return
			}
			exchange(t, c, []byte("proxied"))
			if upstream.current.Load().nodes[loopback].accepted.Load() == 0 {
				t.Fatal("proxy bypassed")
			}
			if kind == "http" || kind == "socks" {
				return
			}
			target := udpEcho(t)
			raw, err := net.DialTimeout("tcp", s.listeners[loopback].Addr().String(), time.Second)
			check(t, err)
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(3 * time.Second))
			pc, err := testclient.Packet(raw, target, "snell6", testPSK, "")
			check(t, err)
			defer pc.Close()
			for range 2 {
				_, err = pc.WriteTo([]byte("udp"), net.UDPAddrFromAddrPort(target))
				check(t, err)
				data := make([]byte, 2048)
				n, from, err := pc.ReadFrom(data)
				check(t, err)
				if string(data[:n]) != "udp" || from.String() != target.String() {
					t.Fatal("invalid UDP response")
				}
			}
		})
	}
}
