package server

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"mio/adapter"
	"mio/service/panel"
	"mio/service/panel/xboard"
)

func (s *Server) panelService() *panel.Service {
	return &panel.Service{
		Context: s.ctx, Config: &s.cfg, Started: s.started, Store: s.store, Sampler: &s.sampler, Workers: &s.workers,
		Publish: s.publish, Renew: s.renew, RemoteDevices: s.remoteDevices, Sessions: s.panelSessions,
		Active: func(addr string) bool { return s.current.Load().nodes[addr] != nil },
		Sample: func(addr, name string) (total, up, down uint64) {
			if n := s.current.Load().nodes[addr]; n != nil && n.name == name {
				total = n.accepted.Load()
				up, down = n.rate.Sample()
			}
			return
		},
		AllowWarning: s.warnings.Allow,
	}
}

func (s *Server) publish(c *xboard.Client, name string, snapshot *xboard.Snapshot, expires time.Time) error {
	s.control.Lock()
	defer s.control.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	old := s.current.Load()
	var n *node
	var addr string
	if snapshot != nil && (snapshot.Len() != 0 || len(snapshot.Inbound.Users) != 0) {
		addr = snapshot.Inbound.Listen
		if other := old.nodes[addr]; other != nil && other.name != name {
			return fmt.Errorf("address %s already used", addr)
		}
		if prev := old.nodes[addr]; prev != nil && snapshot.SameConfig(prev.panel) && len(snapshot.Inbound.Users) == 0 && snapshot.Credentials.Indexed == prev.panel.Credentials.Indexed && (snapshot.Inbound.TLS == nil || snapshot.Inbound.TLS.CertFile == "" && snapshot.Inbound.TLS.ECHFile == "") {
			updated := *prev
			updated.panel, updated.counts, updated.expires = snapshot, snapshot.Counts, expires
			if err := updated.prepareUsers(snapshot.Inbound, snapshot.Credentials, prev); err != nil {
				return err
			}
			updated.shareRates(old, addr)
			next := *old
			next.nodes = maps.Clone(old.nodes)
			next.nodes[addr] = &updated
			s.mu.Lock()
			updated.applyRates()
			s.current.Store(&next)
			s.mu.Unlock()
			return nil
		}
		factory, err := s.lookup(snapshot.Inbound.Protocol)
		if err != nil {
			return err
		}
		n, err = makeNode(snapshot.Inbound, snapshot.Credentials, old.nodes[addr], factory, snapshot)
		if err != nil {
			return err
		}
		if previous := old.nodes[addr]; previous != nil && previous.name == name {
			n.remote, n.remoteTime = previous.remote, previous.remoteTime
		}
		n.display = panel.NodeLabel(c, snapshot.Member.ID)
		n.router.Clients = map[string]*adapter.Client{}
		for _, o := range snapshot.Outbounds {
			if o.Type == "direct" {
				continue
			}
			factory, err := s.lookup(o.Type)
			if err != nil {
				return err
			}
			connector, ok := factory.(adapter.Connector)
			if !ok {
				return errors.New("unsupported outbound adapter")
			}
			client, err := connector.Client(o.Proxy)
			if err != nil {
				return err
			}
			n.router.Clients[o.Name] = client
		}
		n.expires = expires
		n.scope = snapshot.Scope
		if xboard.Enabled(c.Panel.DeviceLimit) {
			n.panelName = c.Panel.Name
			if c.Panel.Group != "" {
				n.panelName = c.Panel.Group
			}
		}
		if c.Panel.Group != "" && c.Panel.RateScope == "panel-user" {
			n.scope = "nodes:" + c.Panel.Group
		}
		n.shareRates(old, addr)
		n.counts = snapshot.Counts
	}
	prev := s.current.Load()
	next := *prev
	next.nodes = maps.Clone(prev.nodes)
	for k, node := range next.nodes {
		if node.name == name {
			delete(next.nodes, k)
		}
	}
	if n == nil && len(prev.nodes) == len(next.nodes) {
		return nil
	}
	if n != nil {
		if err := n.policy(next.table, snapshot); err != nil {
			return err
		}
		if next.nodes[addr] != nil {
			return fmt.Errorf("address %s already used", addr)
		}
		next.nodes[addr] = n
	}
	return s.apply(&next)
}

func (s *Server) renew(snap *xboard.Snapshot, ttl time.Duration) bool {
	if snap.Len() == 0 {
		return true
	}
	s.control.Lock()
	defer s.control.Unlock()
	if s.closed {
		return false
	}
	current := s.current.Load()
	addr := snap.Inbound.Listen
	n := current.nodes[addr]
	if n == nil || n.name != snap.Inbound.Name {
		return false
	}
	if ttl > 0 {
		next := *current
		updated := *n
		updated.expires = time.Now().Add(ttl)
		next.nodes = maps.Clone(current.nodes)
		next.nodes[addr] = &updated
		s.current.Store(&next)
	}
	return true
}

func (s *Server) watchExpiry() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.control.Lock()
			if s.closed {
				s.control.Unlock()
				return
			}
			current := s.current.Load()
			next := *current
			now := time.Now()
			changed := false
			for addr, n := range current.nodes {
				if n.expires.IsZero() || now.Before(n.expires) {
					continue
				}
				if !changed {
					next.nodes = maps.Clone(current.nodes)
					changed = true
				}
				delete(next.nodes, addr)
			}
			if changed {
				s.fail(s.apply(&next))
			}
			s.control.Unlock()
		}
	}
}

func (s *Server) remoteDevices(name, addr string, devices map[int64][]netip.Addr) {
	for id, ips := range devices {
		if len(ips) > 1 {
			slices.SortFunc(ips, netip.Addr.Compare)
			devices[id] = slices.Compact(ips)
		}
	}
	s.control.Lock()
	defer s.control.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.current.Load().nodes[addr]
	if n != nil && n.name == name {
		n.remote = devices
		n.remoteTime = time.Now()
	}
}
