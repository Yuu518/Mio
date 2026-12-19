package app

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"mio/logging"
	"mio/panel/xboard"
	"mio/protocol"
)

func nodeLabel(c *xboard.Client, id int64) string {
	if id == 0 || c.Panel.Mode == "node" {
		return c.Panel.Name
	}
	return fmt.Sprintf("%s-%d", c.Panel.Name, id)
}

func (s *Server) panelWarning(c *xboard.Client, id int64, stage string, err error) {
	if err == nil || s.ctx.Err() != nil || !slog.Default().Enabled(s.ctx, slog.LevelWarn) {
		return
	}
	name := nodeLabel(c, id)
	reason := logging.Reason(err)
	var status xboard.HTTPError
	switch {
	case errors.As(err, &status):
		reason = fmt.Sprintf("http_%d", int(status))
	case errors.Is(err, xboard.ErrDisabled):
		reason = "node_disabled"
	case errors.Is(err, xboard.ErrUnavailable):
		reason = "machine_unavailable"
	}
	if s.warnings.allow(warningKey{name, stage, reason}) {
		slog.Warn("panel."+stage+"_failed", "name", name, "reason", reason)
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
		adapter, err := s.lookup(snapshot.Inbound.Protocol)
		if err != nil {
			return err
		}
		n, err = makeNode(snapshot.Inbound, snapshot.Credentials, old.nodes[addr], adapter, snapshot)
		if err != nil {
			return err
		}
		if previous := old.nodes[addr]; previous != nil && previous.name == name {
			n.remote, n.remoteTime = previous.remote, previous.remoteTime
		}
		n.display = nodeLabel(c, snapshot.Member.ID)
		n.clients = map[string]*protocol.Client{}
		for _, o := range snapshot.Outbounds {
			if o.Type == "direct" {
				continue
			}
			adapter, err := s.lookup(o.Type)
			if err != nil {
				return err
			}
			connector, ok := adapter.(protocol.Connector)
			if !ok {
				return errors.New("unsupported outbound adapter")
			}
			client, err := connector.Client(o.Proxy)
			if err != nil {
				return err
			}
			n.clients[o.Name] = client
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
	if cert := snap.Inbound.TLS; cert != nil && cert.CertFile != "" {
		return false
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

func (s *Server) pushTraffic(c *xboard.Client, id int64) error {
	name := c.Name(id)
	for range 1 + s.cfg.Limits.Users/512 {
		b, err := s.store.Next(name)
		if err != nil || len(b.Traffic) == 0 {
			return err
		}
		if err = s.sendBatch(c, id, name, b); err != nil {
			return err
		}
		if err = s.store.Confirm(name, b.Stream, b.Seq); err != nil {
			return err
		}
		if len(b.Traffic) < 512 {
			return nil
		}
	}
	return nil
}

func expiresAt(start time.Time, ttl time.Duration) time.Time {
	if ttl == 0 {
		return time.Time{}
	}
	return start.Add(ttl)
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

func (s *Server) restorePanel(c *xboard.Client, archive *xboard.Archive) map[int64]xboard.Saved {
	items, err := archive.Load(c.Panel.MaxStale)
	if err != nil {
		s.panelWarning(c, 0, "cache", err)
		return nil
	}
	for id, item := range items {
		snap := item.Snapshot
		if snap.Inbound.Name != c.Name(id) || snap.Len() > s.cfg.Limits.Users {
			delete(items, id)
			continue
		}
		if err := s.publish(c, c.Name(id), snap, expiresAt(item.Updated, c.Panel.MaxStale)); err != nil {
			s.panelWarning(c, id, "restore", err)
		} else {
			slog.Info("panel.restored", "name", nodeLabel(c, id), "protocol", snap.Inbound.Protocol, "users", snap.Len())
		}
	}
	return items
}

func (s *Server) syncPanel(c *xboard.Client, archive *xboard.Archive, cached map[int64]xboard.Saved) error {
	defer c.Close()
	snapshots := map[int64]*xboard.Snapshot{}
	last := map[int64]time.Time{}
	previous := map[int64]map[int64]bool{}
	failedSince := map[int64]time.Time{}
	syncResult := func(id int64, err error) {
		if err != nil {
			if _, ok := failedSince[id]; !ok {
				failedSince[id] = time.Now()
			}
			s.panelWarning(c, id, "sync", err)
		} else if start, ok := failedSince[id]; ok {
			delete(failedSince, id)
			slog.Info("panel.sync_recovered", "name", nodeLabel(c, id), "duration_ms", time.Since(start).Milliseconds())
		}
	}
	dirty := archive.NeedsMigration() && len(cached) > 0
	save := func() error {
		if archive == nil || !dirty {
			return nil
		}
		if len(snapshots) > 0 {
			current, err := c.RefreshArchive(archive)
			if err != nil {
				return err
			}
			if current != archive {
				return archive.Save(nil)
			}
		}
		saved := make(map[int64]xboard.Saved, len(snapshots))
		for id, snap := range snapshots {
			saved[id] = xboard.Saved{Snapshot: snap, Updated: last[id]}
		}
		return archive.Save(saved)
	}
	store := func() {
		err := save()
		dirty = err != nil
		s.panelWarning(c, 0, "snapshot", err)
	}
	revoke := func(id int64) {
		dirty = true
		err := s.publish(c, c.Name(id), nil, time.Time{})
		s.panelWarning(c, id, "revoke", err)
		if err == nil && snapshots[id] != nil {
			slog.Info("panel.removed", "name", nodeLabel(c, id))
		}
		delete(snapshots, id)
		delete(last, id)
		delete(previous, id)
	}
	for id, item := range cached {
		snapshots[id], last[id] = item.Snapshot, item.Updated
	}
	cached = nil
	if dirty {
		store()
	}
	events := make(chan xboard.Event, 8)
	if c.Panel.Version == 2 && c.Panel.Sync != "" && c.Panel.Sync != "poll" {
		s.workers.Go(func() { c.Watch(s.ctx, events) })
	}
	refresh := time.NewTicker(c.Panel.Pull)
	report := time.NewTicker(c.Panel.Push)
	expiry := time.NewTicker(time.Second)
	defer refresh.Stop()
	defer report.Stop()
	defer expiry.Stop()
	interval, period := c.Panel.Pull, c.Panel.Push
	pull := func() {
		candidate, err := c.RefreshArchive(archive)
		if err != nil {
			syncResult(0, err)
			return
		}
		rotated := candidate != archive
		complete := true
		members, err := c.Members(s.ctx)
		if err != nil {
			if errors.Is(err, xboard.ErrUnavailable) {
				for id := range snapshots {
					revoke(id)
				}
				store()
			}
			syncResult(0, err)
			return
		}
		syncResult(0, nil)
		current := make(map[int64]xboard.Member, len(members))
		for _, m := range members {
			current[m.ID] = m
		}
		for id, snap := range snapshots {
			if member, ok := current[id]; !ok || member != snap.Member {
				revoke(id)
			}
		}
		for _, m := range members {
			if s.ctx.Err() != nil {
				store()
				return
			}
			started := time.Now()
			previousSnap := snapshots[m.ID]
			base := previousSnap
			if rotated {
				base = nil
			}
			snap, err := c.Fetch(s.ctx, m, base, s.cfg.Limits.Users)
			changed := err == nil && !snap.Same(previousSnap)
			if err == nil && (changed || !s.renew(snap, c.Panel.MaxStale)) {
				err = s.publish(c, c.Name(m.ID), snap, expiresAt(time.Now(), c.Panel.MaxStale))
			}
			if err != nil {
				if errors.Is(err, xboard.ErrUnavailable) {
					for id := range snapshots {
						revoke(id)
					}
					store()
					syncResult(0, err)
					return
				}
				if !errors.Is(err, xboard.ErrDisabled) {
					complete = false
				}
				if errors.Is(err, xboard.ErrDisabled) {
					revoke(m.ID)
				} else if previousSnap != nil && previousSnap.Inbound.Name == c.Name(m.ID) && s.current.Load().nodes[previousSnap.Inbound.Listen] == nil && (c.Panel.MaxStale == 0 || time.Since(last[m.ID]) < c.Panel.MaxStale) {
					s.panelWarning(c, m.ID, "restore", s.publish(c, c.Name(m.ID), previousSnap, expiresAt(last[m.ID], c.Panel.MaxStale)))
				}
				syncResult(m.ID, err)
				continue
			}
			syncResult(m.ID, nil)
			if changed {
				event := "panel.updated"
				if previousSnap == nil {
					event = "panel.loaded"
				}
				slog.Info(event, "name", nodeLabel(c, m.ID), "protocol", snap.Inbound.Protocol, "users", snap.Len())
			} else if logging.DebugEnabled() {
				slog.Debug("panel.sync_completed", "name", nodeLabel(c, m.ID), "users", snap.Len(), "changed", false, "duration_ms", time.Since(started).Milliseconds())
			}
			dirty = dirty || changed || c.Panel.MaxStale > 0
			snapshots[m.ID] = snap
			last[m.ID] = time.Now()
		}
		if rotated && complete {
			if current, e := c.RefreshArchive(candidate); e == nil && current == candidate {
				archive = candidate
				dirty = true
			}
		}
		store()
		nextPull, nextPush := c.Intervals()
		if interval != nextPull {
			interval = nextPull
			refresh.Reset(interval)
		}
		if period != nextPush {
			period = nextPush
			report.Reset(period)
		}
	}
	pull()
	var pending, reconcile <-chan time.Time
	for {
		select {
		case <-s.ctx.Done():
			return save()
		case event := <-events:
			if !c.Current(event) {
				continue
			}
			id := event.ID
			snap := snapshots[id]
			if event.Kind == "sync.devices" && snap != nil {
				devices, err := event.Devices()
				if err == nil {
					s.remoteDevices(c.Name(id), snap.Inbound.Listen, devices)
				}
				continue
			}
			if event.Kind == "disconnected" {
				for id, snap := range snapshots {
					s.remoteDevices(c.Name(id), snap.Inbound.Listen, nil)
				}
			}
			if event.Kind == "auth.success" {
				var sessions map[int64][]device
				if xboard.Enabled(c.Panel.Report.Devices) {
					sessions = s.panelSessions(c, snapshots)
				}
				for id := range snapshots {
					if xboard.Enabled(c.Panel.Report.Devices) {
						alive, _, _ := presence(sessions[id], nil, true)
						c.Send(id, "report.devices", map[string]any{"devices": alive})
					}
					if xboard.Enabled(c.Panel.DeviceLimit) {
						c.Send(id, "request.devices", nil)
					}
				}
			}
			if event.Kind == "sync.user.delta" && c.Panel.Sync == "delta" && snap != nil {
				changed, err := c.Delta(event, snap, s.cfg.Limits.Users)
				if err == nil && s.publish(c, c.Name(id), changed, expiresAt(last[id], c.Panel.MaxStale)) == nil {
					if !changed.Same(snap) {
						slog.Info("panel.updated", "name", nodeLabel(c, id), "protocol", changed.Inbound.Protocol, "users", changed.Len())
					}
					snapshots[id] = changed
					dirty = true
					if reconcile == nil {
						reconcile = time.After(17 * time.Second)
					}
					store()
					continue
				}
			}
			if pending == nil {
				pending = time.After(75 * time.Millisecond)
			}
		case <-reconcile:
			reconcile = nil
			pull()
			for _, snap := range snapshots {
				if snap.Pending() {
					reconcile = time.After(17 * time.Second)
					break
				}
			}
		case <-pending:
			pending = nil
			pull()
		case <-refresh.C:
			pending = nil
			pull()
		case <-report.C:
			if s.reportPanel(c, snapshots, previous, revoke) {
				pull()
			}
			store()
		case <-expiry.C:
			for id, at := range last {
				if c.Panel.MaxStale > 0 && time.Since(at) >= c.Panel.MaxStale {
					revoke(id)
				}
			}
			store()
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
