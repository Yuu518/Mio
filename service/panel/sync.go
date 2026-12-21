package panel

import (
	"errors"
	"log/slog"
	"time"

	logging "mio/log"
	"mio/service/panel/xboard"
)

func (s *Service) Restore(c *xboard.Client, archive *xboard.Archive) map[int64]xboard.Saved {
	items, err := archive.Load(c.Panel.MaxStale)
	if err != nil {
		s.panelWarning(c, 0, "cache", err)
		return nil
	}
	for id, item := range items {
		snap := item.Snapshot
		if snap.Inbound.Name != c.Name(id) || snap.Len() > s.Config.Limits.Users {
			delete(items, id)
			continue
		}
		if err := s.Publish(c, c.Name(id), snap, expiresAt(item.Updated, c.Panel.MaxStale)); err != nil {
			s.panelWarning(c, id, "restore", err)
		} else {
			slog.Info("panel.restored", "name", NodeLabel(c, id), "protocol", snap.Inbound.Protocol, "users", snap.Len())
		}
	}
	return items
}

func (s *Service) Sync(c *xboard.Client, archive *xboard.Archive, cached map[int64]xboard.Saved) error {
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
			slog.Info("panel.sync_recovered", "name", NodeLabel(c, id), "duration_ms", time.Since(start).Milliseconds())
		}
	}
	dirty := false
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
		err := s.Publish(c, c.Name(id), nil, time.Time{})
		s.panelWarning(c, id, "revoke", err)
		if err == nil && snapshots[id] != nil {
			slog.Info("panel.removed", "name", NodeLabel(c, id))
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
	slog.Info("panel.sync_mode", "name", c.Panel.Name, "mode", "poll")
	if c.Panel.Version == 2 {
		s.Workers.Go(func() { c.Watch(s.Context, events) })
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
		members, err := c.Members(s.Context)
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
			if s.Context.Err() != nil {
				store()
				return
			}
			started := time.Now()
			previousSnap := snapshots[m.ID]
			base := previousSnap
			if rotated {
				base = nil
			}
			snap, err := c.Fetch(s.Context, m, base, s.Config.Limits.Users)
			changed := err == nil && !snap.Same(previousSnap)
			if err == nil && (changed || !s.Renew(snap, c.Panel.MaxStale)) {
				err = s.Publish(c, c.Name(m.ID), snap, expiresAt(time.Now(), c.Panel.MaxStale))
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
				} else if previousSnap != nil && previousSnap.Inbound.Name == c.Name(m.ID) && !s.Active(previousSnap.Inbound.Listen) && (c.Panel.MaxStale == 0 || time.Since(last[m.ID]) < c.Panel.MaxStale) {
					s.panelWarning(c, m.ID, "restore", s.Publish(c, c.Name(m.ID), previousSnap, expiresAt(last[m.ID], c.Panel.MaxStale)))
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
				slog.Info(event, "name", NodeLabel(c, m.ID), "protocol", snap.Inbound.Protocol, "users", snap.Len())
			} else if logging.DebugEnabled() {
				slog.Debug("panel.sync_completed", "name", NodeLabel(c, m.ID), "users", snap.Len(), "changed", false, "duration_ms", time.Since(started).Milliseconds())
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
		case <-s.Context.Done():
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
					s.RemoteDevices(c.Name(id), snap.Inbound.Listen, devices)
				}
				continue
			}
			if event.Kind == "disconnected" {
				slog.Info("panel.sync_mode", "name", c.Panel.Name, "mode", "poll")
				for id, snap := range snapshots {
					s.RemoteDevices(c.Name(id), snap.Inbound.Listen, nil)
				}
			}
			if event.Kind == "auth.success" {
				slog.Info("panel.sync_mode", "name", c.Panel.Name, "mode", event.Mode)
				var sessions map[int64][]Device
				if xboard.Enabled(c.Panel.Report.Devices) {
					sessions = s.Sessions(c, snapshots)
				}
				for id := range snapshots {
					if xboard.Enabled(c.Panel.Report.Devices) {
						alive, _, _ := Presence(sessions[id], nil, true)
						c.Send(id, "report.devices", map[string]any{"devices": alive})
					}
					if xboard.Enabled(c.Panel.DeviceLimit) {
						c.Send(id, "request.devices", nil)
					}
				}
			}
			if event.Kind == "sync.user.delta" && event.Mode == "delta" && snap != nil {
				changed, err := c.Delta(event, snap, s.Config.Limits.Users)
				if err == nil && s.Publish(c, c.Name(id), changed, expiresAt(last[id], c.Panel.MaxStale)) == nil {
					if !changed.Same(snap) {
						slog.Info("panel.updated", "name", NodeLabel(c, id), "protocol", changed.Inbound.Protocol, "users", changed.Len())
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
			if s.Report(c, snapshots, previous, revoke) {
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
