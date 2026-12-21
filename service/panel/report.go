package panel

import (
	"errors"
	"runtime"
	stats "runtime/metrics"
	"time"

	"mio/common/metrics"
	"mio/service/accounting"
	"mio/service/panel/xboard"
)

func (s *Service) PushTraffic(c *xboard.Client, id int64, legacy bool) error {
	name := c.Name(id)
	for range 1 + s.Config.Limits.Users/512 {
		b, err := s.Store.Next(name)
		if err != nil || len(b.Traffic) == 0 {
			return err
		}
		if err = s.sendBatch(c, id, name, b, legacy); err != nil {
			return err
		}
		if err = s.Store.Confirm(name, b.Stream, b.Seq); err != nil {
			return err
		}
		if len(b.Traffic) < 512 {
			return nil
		}
	}
	return nil
}

func (s *Service) Report(c *xboard.Client, snapshots map[int64]*xboard.Snapshot, previous map[int64]map[int64]bool, revoke func(int64)) bool {
	cfg := c.Panel.Report
	batch := c.MachineBatch
	logErr := func(id int64, err error) {
		s.panelWarning(c, id, "report", err)
	}
	failed := func(id int64, err error) bool {
		logErr(id, err)
		if errors.Is(err, xboard.ErrUnavailable) {
			for node := range snapshots {
				revoke(node)
			}
			return true
		}
		if id != 0 && errors.Is(err, xboard.ErrDisabled) {
			revoke(id)
			return true
		}
		return false
	}
	if batch {
		if len(snapshots) == 0 && c.LegacyMachine {
			batch = false
		}
		for _, snap := range snapshots {
			if snap.LegacyReport {
				batch = false
				break
			}
		}
	}
	if batch {
		for id := range snapshots {
			var err error
			batch, err = c.VerifyBatch(s.Context, id)
			if failed(0, err) {
				return false
			}
			break
		}
	}
	var status *metrics.Status
	legacyMachine := c.LegacyMachine && xboard.Enabled(cfg.Machine)
	if xboard.Enabled(cfg.Status) || batch && xboard.Enabled(cfg.Machine) || legacyMachine {
		status = s.Sampler.Read(s.Context, s.Config.State.Path)
	}
	if legacyMachine && status != nil && failed(0, c.MachineStatus(s.Context, status)) {
		return false
	}
	gc := []stats.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/gc/cycles/total:gc-cycles"}}
	var cores, load []float64
	if xboard.Enabled(cfg.Metrics) && len(snapshots) > 0 {
		stats.Read(gc)
		cores, load = metrics.Cores(s.Context)
	}
	pending := map[int64]xboard.Payload{}
	present := map[int64]map[int64]bool{}
	var sessions map[int64][]Device
	if xboard.Enabled(cfg.Devices) || xboard.Enabled(cfg.Online) || xboard.Enabled(cfg.Metrics) {
		sessions = s.Sessions(c, snapshots)
	}
	for id, snap := range snapshots {
		if s.Context.Err() != nil {
			return false
		}
		if !c.CanReport(snap) {
			continue
		}
		name := c.Name(id)
		alive, online, now := Presence(sessions[id], previous[id], xboard.Enabled(cfg.Devices))
		present[id] = now
		var p xboard.Payload
		if xboard.Enabled(cfg.Devices) {
			p.Alive = alive
			c.Send(id, "report.devices", map[string]any{"devices": alive})
		}
		if xboard.Enabled(c.Panel.DeviceLimit) {
			c.Send(id, "request.devices", nil)
		}
		if xboard.Enabled(cfg.Online) {
			p.Online = online
		}
		if xboard.Enabled(cfg.Status) {
			p.Status = status
		}
		if xboard.Enabled(cfg.Metrics) {
			active := 0
			for _, count := range online {
				active += count
			}
			total, up, down := s.Sample(snap.Inbound.Listen, name)
			limited := snap.Limited()
			successes, failures, connected := c.Metrics()
			p.Metrics = map[string]any{
				"inbound_speed": up, "outbound_speed": down,
				"speed_limiter": map[string]int{"users": limited},
				"ws":            map[string]bool{"connected": connected},
				"api":           map[string]uint64{"success": successes, "failure": failures},
				"kernel_status": true, "uptime": int64(time.Since(s.Started).Seconds()), "goroutines": runtime.NumGoroutine(),
				"active_connections": active, "total_connections": total,
				"total_users": snap.Len(), "active_users": len(now),
				"gc":     map[string]any{"heap_alloc": gc[0].Value.Uint64(), "num_gc": gc[1].Value.Uint64()},
				"limits": map[string]int{"connections": s.Config.Limits.Connections, "udp_sessions": s.Config.Limits.UDP},
			}
			if len(cores) > 0 {
				p.Metrics["cpu_per_core"] = cores
			}
			if len(load) > 0 {
				p.Metrics["load"] = load
			}
			c.Send(id, "node.status", p.Metrics)
		}
		legacy := c.Panel.Version == 1 || snap.LegacyReport
		if !batch && xboard.Enabled(cfg.Traffic) && failed(id, s.PushTraffic(c, id, legacy)) {
			continue
		}
		if legacy {
			if err := c.LegacyStatus(s.Context, id, p); err == nil {
				previous[id] = now
			} else {
				failed(id, err)
			}
			continue
		}
		if !batch {
			receipt, err := c.Submit(s.Context, id, p)
			if err == nil && receipt.Status.OK {
				previous[id] = now
			}
			failed(id, err)
			continue
		}
		if xboard.Enabled(cfg.Traffic) {
			b, err := s.Store.Next(name)
			if err != nil {
				logErr(id, err)
			} else if len(b.Traffic) > 0 {
				p.Stream, p.Seq, p.Traffic = b.Stream, b.Seq, b.Traffic
			}
		}
		if xboard.Enabled(cfg.Machine) && xboard.Enabled(cfg.Status) {
			p.Status = nil
		}
		pending[id] = p
	}
	if !batch {
		return false
	}
	if !xboard.Enabled(cfg.Machine) {
		status = nil
	}
	retry := false
	for round := 0; round <= s.Config.Limits.Users/512; round++ {
		if s.Context.Err() != nil {
			break
		}
		receipts, err := c.Batch(s.Context, status, pending)
		if failed(0, err) || receipts == nil {
			break
		}
		more := map[int64]xboard.Payload{}
		for id, p := range pending {
			ack := receipts[id]
			if ack.Status.OK && round == 0 {
				previous[id] = present[id]
			}
			if ack.Status.Code == 404 || ack.Traffic.Code == 404 {
				retry = true
			}
			if !p.Confirmed(ack) {
				continue
			}
			name := c.Name(id)
			if err := s.Store.Confirm(name, p.Stream, p.Seq); err != nil {
				logErr(id, err)
				continue
			}
			if len(p.Traffic) == 512 {
				b, err := s.Store.Next(name)
				if err != nil {
					logErr(id, err)
				} else if len(b.Traffic) > 0 {
					more[id] = xboard.Payload{Traffic: b.Traffic, Stream: b.Stream, Seq: b.Seq}
				}
			}
		}
		if len(more) == 0 {
			break
		}
		status, pending = nil, more
	}
	return retry
}

func (s *Service) sendBatch(c *xboard.Client, id int64, name string, b accounting.Batch, legacy bool) error {
	if legacy {
		if err := s.Store.MarkAttempt(name, b); err != nil {
			return err
		}
		return c.LegacyTraffic(s.Context, id, b)
	}
	return c.Report(s.Context, id, b)
}
