package app

import (
	"net/netip"
	"slices"
	"time"

	"mio/panel/xboard"
)

type deviceKey struct {
	panel string
	user  int64
}

type deviceSet struct {
	key       deviceKey
	firstIP   netip.Addr
	firstRefs int
	devices   map[netip.Addr]int
}

func (a *session) admitDevice(n *node, id int64) bool {
	if n.panelName == "" {
		return true
	}
	s := a.server
	key := deviceKey{n.panelName, id}
	set, exists := s.devices[key]
	if !exists {
		set = &deviceSet{key: key}
	}
	var remote []netip.Addr
	if n.remote != nil && time.Since(n.remoteTime) < 5*time.Minute {
		remote = n.remote[id]
		if remote == nil {
			remote = []netip.Addr{}
		}
	}
	if !set.admitKnown(a.source, n.deviceLimit(id), n.counts[id], remote) {
		return false
	}
	if !exists {
		if s.devices == nil {
			s.devices = make(map[deviceKey]*deviceSet)
		}
		s.devices[key] = set
	}
	a.devices = set
	return true
}

func (a *session) releaseUser() {
	a.owner.count.Add(-1)
	if set := a.devices; set != nil {
		set.leave(a.source)
		if set.deviceCount() == 0 {
			delete(a.server.devices, set.key)
		}
		a.devices = nil
	}
}

func (u *deviceSet) admit(ip netip.Addr, limit, reported int) bool {
	if u.firstRefs != 0 && u.firstIP == ip {
		u.firstRefs++
		return true
	}
	if u.devices[ip] != 0 {
		u.devices[ip]++
		return true
	}
	if limit > 0 && max(u.deviceCount(), reported) >= limit {
		return false
	}
	if u.firstRefs == 0 {
		u.firstIP, u.firstRefs = ip, 1
		return true
	}
	if u.devices == nil {
		u.devices = map[netip.Addr]int{}
	}
	u.devices[ip]++
	return true
}

func (u *deviceSet) deviceCount() int {
	if u.firstRefs > 0 {
		return len(u.devices) + 1
	}
	return len(u.devices)
}

func (u *deviceSet) leave(ip netip.Addr) {
	if u.firstRefs > 0 && u.firstIP == ip {
		u.firstRefs--
		if u.firstRefs == 0 {
			u.firstIP = netip.Addr{}
		}
		return
	}
	u.devices[ip]--
	if u.devices[ip] == 0 {
		delete(u.devices, ip)
	}
	if len(u.devices) == 0 {
		u.devices = nil
	}
}

type device struct {
	user int64
	ip   netip.Addr
}

func (s *Server) panelSessions(c *xboard.Client, snapshots map[int64]*xboard.Snapshot) map[int64][]device {
	if len(snapshots) == 0 {
		return nil
	}
	type target struct {
		name string
		addr string
	}
	targets := make(map[target]int64, len(snapshots))
	for id, snap := range snapshots {
		targets[target{c.Name(id), snap.Inbound.Listen}] = id
	}
	type entry struct {
		node   int64
		device device
	}
	s.mu.Lock()
	current := s.current.Load()
	index := make(map[string]int64, len(targets))
	for key, id := range targets {
		if n := current.nodes[key.addr]; n != nil && n.name == key.name {
			index[key.addr] = id
		}
	}
	list := make([]entry, 0, len(s.active))
	for a := range s.active {
		if id, ok := index[a.addr]; ok && a.owner != nil && !a.revoked {
			list = append(list, entry{id, device{a.id, a.source}})
		}
	}
	s.mu.Unlock()
	groups := make(map[int64][]device, len(index))
	for _, v := range list {
		groups[v.node] = append(groups[v.node], v.device)
	}
	return groups
}

func presence(active []device, previous map[int64]bool, devices bool) (map[int64][]string, map[int64]int, map[int64]bool) {
	online := map[int64]int{}
	seen := map[device]bool{}
	alive := map[int64][]string{}
	present := map[int64]bool{}
	for _, d := range active {
		online[d.user]++
		present[d.user] = true
		if devices && !seen[d] {
			alive[d.user] = append(alive[d.user], d.ip.String())
			seen[d] = true
		}
	}
	for id := range previous {
		if !present[id] {
			alive[id] = []string{}
			online[id] = 0
		}
	}
	return alive, online, present
}

func (u *deviceSet) admitKnown(ip netip.Addr, limit, count int, remote []netip.Addr) bool {
	if limit <= 0 || remote == nil {
		return u.admit(ip, limit, count)
	}
	known := func(v netip.Addr) bool { return u.firstRefs > 0 && u.firstIP == v || u.devices[v] > 0 }
	if !known(ip) && !slices.Contains(remote, ip) {
		total := u.deviceCount()
		for _, v := range remote {
			if !known(v) {
				total++
			}
		}
		if total >= limit {
			return false
		}
	}
	return u.admit(ip, 0, 0)
}
