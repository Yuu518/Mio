package app

import (
	"net/netip"
	"testing"

	"mio/config"
	"mio/panel/xboard"
)

func TestDeviceLimit(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("2001:db8::1")
	var u deviceSet
	if !u.admit(first, 1, 0) || !u.admit(first, 1, 1) {
		t.Fatal("same IP charged twice")
	}
	if u.admit(other, 1, 0) {
		t.Fatal("new IP above device limit admitted")
	}
	u.leave(first)
	if u.admit(other, 1, 0) {
		t.Fatal("IP forgotten while still connected")
	}
	u.leave(first)
	if u.devices != nil {
		t.Fatal("empty device map retained")
	}
	if u.admit(other, 1, 1) {
		t.Fatal("remote count ignored")
	}
	if !u.admit(other, 1, 0) {
		t.Fatal("device slot not reclaimed")
	}
}

func TestOfflinePresence(t *testing.T) {
	alive, online, present := presence(nil, map[int64]bool{5: true}, true)
	if alive[5] == nil || len(alive[5]) != 0 || len(online) != 1 || online[5] != 0 || len(present) != 0 {
		t.Fatal("missing explicit logout")
	}
}

func TestPanelSessionsByNode(t *testing.T) {
	c := new(xboard.Client)
	ip := netip.MustParseAddr("192.0.2.7")
	s := &Server{active: map[*session]bool{}}
	nodes := map[string]*node{}
	snaps := map[int64]*xboard.Snapshot{}
	for i, addr := range []string{"a", "b", "removed"} {
		id := int64(i + 1)
		snaps[id] = &xboard.Snapshot{Inbound: config.Inbound{Listen: addr}}
		nodes[addr] = &node{name: c.Name(id)}
		for range 2 {
			s.active[&session{addr: addr, id: 77, source: ip, owner: new(user)}] = true
		}
		s.active[&session{addr: addr, id: 88, source: ip, owner: new(user), revoked: true}] = true
	}
	nodes["removed"].name = "replacement"
	s.current.Store(&plan{nodes: nodes})
	all := s.panelSessions(c, snaps)
	if len(all) != 2 {
		t.Fatal("unexpected node count", len(all))
	}
	for _, id := range []int64{1, 2} {
		alive, online, now := presence(all[id], map[int64]bool{88: true}, true)
		if len(now) != 1 || !now[77] || online[77] != 2 || online[88] != 0 || len(alive[77]) != 1 || alive[77][0] != ip.String() || alive[88] == nil {
			t.Fatal(alive, online, now)
		}
	}
}

func TestDeviceLimitAcrossSharedIPs(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	third := netip.MustParseAddr("2001:db8::1")
	n := &node{name: "test"}
	s := new(Server)
	s.current.Store(&plan{nodes: map[string]*node{"a": n}})
	s.remoteDevices("test", "a", map[int64][]netip.Addr{1: {second, first, second}})
	remote := n.remote[1]
	var u deviceSet
	if len(remote) != 2 || !u.admitKnown(first, 2, 0, remote) || !u.admitKnown(second, 2, 0, remote) || u.admitKnown(third, 2, 0, remote) {
		t.Fatal("incorrect shared device count")
	}
	u.leave(first)
	if !u.admit(third, 2, 0) || !u.admit(second, 2, 0) || u.admit(first, 2, 0) {
		t.Fatal("device slots not recycled correctly")
	}
	u.leave(second)
	u.leave(second)
	u.leave(third)
	if u.deviceCount() != 0 || u.devices != nil || u.firstIP.IsValid() {
		t.Fatal("device retained")
	}
}
