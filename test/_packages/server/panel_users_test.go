package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"mio/common/relay"
	"mio/include"
	"mio/service/panel/xboard"
	"mio/test/client"
)

func TestPanelDeviceSlots(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Inbounds = nil
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	add := func(panel string, id int64, kind string, reported int) string {
		t.Helper()
		cfg, _ := fixture(t, kind)
		in := cfg.Inbounds[0]
		in.Listen = fmt.Sprintf("127.0.0.%d:0", id)
		in.Name = fmt.Sprintf("xboard:%s:%d", panel, id)
		in.Users = nil
		snap := &xboard.Snapshot{Member: xboard.Member{ID: id, Type: in.Protocol}, Inbound: in, Counts: map[int64]int{7: reported}}
		if in.ServerKeyFile != "" {
			key, err := os.ReadFile(in.ServerKeyFile)
			check(t, err)
			snap.Credentials.ServerKey = string(key)
		}
		event := xboard.Event{ID: id, Data: []byte(fmt.Sprintf(`{"credential_protocol":"%s","action":"add","users":[{"id":7,"revision":1,"credential":%s,"device_limit":1}]}`, panelCredentialProtocol(in.Protocol), panelCredential(in.Protocol, testUUID)))}
		c := new(xboard.Client)
		c.Panel.Name = panel
		next, err := c.Delta(event, snap, 20)
		check(t, err)
		check(t, s.publish(c, in.Name, next, time.Time{}))
		return in.Listen
	}
	ss := add("main", 1, "ss128", 0)
	snell := add("main", 2, "snell6", 0)
	other := add("other", 3, "snell6", 0)
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	open := func(addr string, ip netip.Addr, network string, allowed bool) func() {
		t.Helper()
		f, err := s.begin(t.Context(), addr, ip, 7, "", nil, network)
		if err != nil {
			if allowed {
				t.Errorf("rejected %s on %s: %v", ip, addr, err)
			}
			return func() {}
		}
		if !allowed {
			t.Errorf("admitted %s on %s", ip, addr)
		}
		return f.end
	}
	closeSS := open(ss, first, "tcp", true)
	open(snell, second, "udp", false)()
	open(other, second, "tcp", true)()
	reported := add("main", 4, "snell6", 1)
	closeSnell := open(reported, first, "udp", true)
	closeSS()
	open(ss, second, "tcp", false)()
	closeSnell()
	open(ss, second, "udp", true)()
	open(reported, first, "tcp", false)()
	if len(s.devices) != 0 {
		t.Fatal("idle device slots retained")
	}
}

func TestSharedRateRebinding(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	in := cfg.Inbounds[0]
	cfg.Inbounds = nil
	in.Users = nil
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	c := new(xboard.Client)
	set := func(id int64, speed int) *user {
		in.Listen = fmt.Sprintf("127.0.0.%d:0", id)
		in.Name = fmt.Sprintf("xboard:main:%d", id)
		snap := &xboard.Snapshot{Member: xboard.Member{ID: id, Type: "snell"}, Inbound: in, Scope: "main"}
		if n := s.current.Load().nodes[in.Listen]; n != nil {
			snap = n.panel
		}
		event := xboard.Event{ID: id, Data: []byte(fmt.Sprintf(`{"credential_protocol":"snell","action":"add","users":[{"id":1,"revision":1,"credential":{"psk":"%s"},"speed_limit":%d}]}`, testUUID, speed))}
		next, err := c.Delta(event, snap, 20)
		check(t, err)
		check(t, s.publish(c, in.Name, next, time.Time{}))
		return s.current.Load().nodes[in.Listen].users.Get(1)
	}
	a, b := set(1, 1), set(2, 1)
	wait := func(u *user) error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		return u.bandwidth.Wait(ctx, true, relay.Large)
	}
	check(t, wait(a))
	if wait(b) == nil {
		t.Fatal("equal rates have separate buckets")
	}
	if set(1, 0) != a {
		t.Fatal("live user replaced")
	}
	check(t, wait(a))
	if wait(b) == nil {
		t.Fatal("unrelated node lost its limit")
	}
	if set(1, 1) != a || wait(a) == nil {
		t.Fatal("restored rate failed to rejoin existing bucket")
	}
}

func TestIncrementalPanelSessions(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	in := cfg.Inbounds[0]
	in.Name = "xboard:main:7"
	in.Users = nil
	cfg.Inbounds = nil
	dst := echo(t)
	s, err := Start(cfg, include.Lookup)
	check(t, err)
	defer s.Close()
	c := new(xboard.Client)
	snap := &xboard.Snapshot{Member: xboard.Member{ID: 7, Type: "snell"}, Inbound: in}
	patch := func(action string, id int64, key string, speed int, valid bool) *node {
		t.Helper()
		revision := snap.User(id).Account.Revision + 1
		entry := fmt.Sprintf(`{"id":%d,"revision":%d}`, id, revision)
		if action == "add" {
			entry = fmt.Sprintf(`{"id":%d,"revision":%d,"credential":{"psk":"%s"},"speed_limit":%d,"device_limit":2}`, id, revision, key, speed)
		}
		event := xboard.Event{ID: 7, Data: []byte(fmt.Sprintf(`{"credential_protocol":"snell","action":"%s","users":[%s]}`, action, entry))}
		next, err := c.Delta(event, snap, 20)
		check(t, err)
		before := s.current.Load()
		err = s.publish(c, in.Name, next, time.Time{})
		if valid {
			check(t, err)
			snap = next
		} else if err == nil || s.current.Load() != before {
			t.Fatal("invalid update activated")
		}
		return s.current.Load().nodes[in.Listen]
	}
	dial := func(key string) net.Conn {
		t.Helper()
		raw, err := net.DialTimeout("tcp", s.listeners[in.Listen].Addr().String(), time.Second)
		check(t, err)
		raw.SetDeadline(time.Now().Add(4 * time.Second))
		t.Cleanup(func() { raw.Close() })
		conn, err := testclient.Dial(raw, dst, "snell6", key, "")
		check(t, err)
		exchange(t, conn, []byte("active"))
		return conn
	}
	closed := func(c net.Conn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatal("invalidated credential kept an active connection")
		}
	}
	second := "bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa"
	third := "cccccccc-aaaa-4aaa-bbbb-aaaaaaaaaaaa"
	patch("add", 1, testUUID, 0, true)
	base := patch("add", 2, second, 0, true)
	a, b := dial(testUUID), dial(second)
	addr, udp := s.listeners[in.Listen].Addr().String(), udpEcho(t)
	qa := openSnellQUIC(t, addr, udp, testUUID, "", true)
	qb := openSnellQUIC(t, addr, udp, second, "", true)
	rate := patch("add", 2, second, 10, true)
	if rate.users != base.users || rate.serve != base.serve || rate.users.Get(2).settings.up != 1250000 || rate.deviceLimit(2) != 2 {
		t.Fatal("rate update replaced runtime or authentication index")
	}
	exchange(t, b, []byte("limited"))
	patch("add", 2, testUUID, 10, false)
	exchange(t, b, []byte("rollback"))
	rotated := patch("add", 2, third, 10, true)
	if rotated.users.Get(1) != base.users.Get(1) || rotated.users.Get(2) == base.users.Get(2) {
		t.Fatal("wrong user replaced")
	}
	closed(b)
	exchange(t, a, []byte("unchanged"))
	_, err = qa.WriteTo([]byte("@active"), nil)
	check(t, err)
	data := make([]byte, 64)
	n, _, err := qa.ReadFrom(data)
	check(t, err)
	if string(data[:n]) != "@active" {
		t.Fatal("unchanged QUIC session interrupted")
	}
	_, err = qb.WriteTo([]byte("@revoked"), nil)
	check(t, err)
	check(t, qb.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	if _, _, err = qb.ReadFrom(data); !os.IsTimeout(err) {
		t.Fatalf("revoked QUIC user received a reply: %v", err)
	}
	openSnellQUIC(t, addr, udp, second, "", false)
	openSnellQUIC(t, addr, udp, third, "", true)
	b = dial(third)
	removed := patch("remove", 2, "", 0, true)
	closed(b)
	if removed.users.Len() != 1 || removed.users.Get(1) != base.users.Get(1) {
		t.Fatal("wrong user removed")
	}
	exchange(t, a, []byte("still active"))
}

func TestPanelKeyChange(t *testing.T) {
	cfg, _ := fixture(t, "vless")
	for _, kind := range []string{"hysteria2", "trojan", "naive"} {
		t.Run(kind, func(t *testing.T) {
			in := cfg.Inbounds[0]
			in.Protocol = kind
			in.Users = nil
			c := new(xboard.Client)
			snap := &xboard.Snapshot{Member: xboard.Member{ID: 7, Type: kind}, Inbound: in}
			adapter, err := include.Lookup(kind)
			check(t, err)
			var current *node
			add := func(id int, key string, allowed bool) *node {
				evt := xboard.Event{ID: 7, Data: []byte(fmt.Sprintf(`{"credential_protocol":"%s","action":"add","users":[{"id":%d,"revision":%d,"credential":%s}]}`, kind, id, snap.User(int64(id)).Account.Revision+1, panelCredential(kind, key)))}
				next, err := c.Delta(evt, snap, 20)
				check(t, err)
				n, err := makeNode(in, next.Credentials, current, adapter, next)
				if !allowed {
					if err == nil {
						t.Fatal("duplicate credential accepted")
					}
					return current
				}
				check(t, err)
				if n.serve.Rekey == nil {
					t.Fatal("no incremental authentication")
				}
				snap, current = next, n
				return n
			}
			old := add(1, testUUID, true)
			second := "bbbbbbbb-aaaa-4aaa-bbbb-aaaaaaaaaaaa"
			third := "cccccccc-aaaa-4aaa-bbbb-aaaaaaaaaaaa"
			add(2, second, true)
			add(2, testUUID, false)
			updated := add(1, third, true)
			if kind == "hysteria2" && (old.serve.Authenticate(testUUID) != 1 || updated.serve.Authenticate(second) != 2 || updated.serve.Authenticate(third) != 1 || updated.serve.Authenticate(testUUID) != 0) {
				t.Fatal("password index not isolated")
			}
		})
	}
}
