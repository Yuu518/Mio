package server

import (
	"net/netip"
	"testing"

	"mio/option"
	"mio/service/panel"
	"mio/service/panel/xboard"
)

func TestPanelSessionsByNode(t *testing.T) {
	c := new(xboard.Client)
	ip := netip.MustParseAddr("192.0.2.7")
	s := &Server{active: map[*session]bool{}}
	nodes := map[string]*node{}
	snaps := map[int64]*xboard.Snapshot{}
	for i, addr := range []string{"a", "b", "removed"} {
		id := int64(i + 1)
		snaps[id] = &xboard.Snapshot{Inbound: option.Inbound{Listen: addr}}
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
		alive, online, now := panel.Presence(all[id], map[int64]bool{88: true}, true)
		if len(now) != 1 || !now[77] || online[77] != 2 || online[88] != 0 || len(alive[77]) != 1 || alive[77][0] != ip.String() || alive[88] == nil {
			t.Fatal(alive, online, now)
		}
	}
}

func TestRemoteDeviceDeduplication(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	n := &node{name: "test"}
	s := new(Server)
	s.current.Store(&plan{nodes: map[string]*node{"a": n}})
	s.remoteDevices("test", "a", map[int64][]netip.Addr{1: {second, first, second}})
	remote := n.remote[1]
	if len(remote) != 2 || remote[0] != first || remote[1] != second {
		t.Fatal("incorrect shared device addresses")
	}
}
