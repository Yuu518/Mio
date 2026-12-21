package server

import (
	"net/netip"
	"time"

	"mio/service/panel"
	"mio/service/panel/xboard"
)

func (a *session) admitDevice(n *node, id int64) bool {
	if n.panelName == "" {
		return true
	}
	s := a.server
	var remote []netip.Addr
	if n.remote != nil && time.Since(n.remoteTime) < 5*time.Minute {
		remote = n.remote[id]
		if remote == nil {
			remote = []netip.Addr{}
		}
	}
	set := s.devices.Admit(n.panelName, id, a.source, n.deviceLimit(id), n.counts[id], remote)
	if set == nil {
		return false
	}
	a.devices = set
	return true
}

func (a *session) releaseUser() {
	a.owner.count.Add(-1)
	if set := a.devices; set != nil {
		a.server.devices.Release(set, a.source)
		a.devices = nil
	}
}

func (s *Server) panelSessions(c *xboard.Client, snapshots map[int64]*xboard.Snapshot) map[int64][]panel.Device {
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
		device panel.Device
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
			list = append(list, entry{id, panel.Device{User: a.id, IP: a.source}})
		}
	}
	s.mu.Unlock()
	groups := make(map[int64][]panel.Device, len(index))
	for _, v := range list {
		groups[v.node] = append(groups[v.node], v.device)
	}
	return groups
}
