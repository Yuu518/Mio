package panel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"mio/common/metrics"
	logging "mio/log"
	"mio/option"
	"mio/service/accounting"
	"mio/service/panel/xboard"
)

type Service struct {
	Context       context.Context
	Config        *option.Options
	Started       time.Time
	Store         *accounting.Store
	Sampler       *metrics.Sampler
	Workers       *sync.WaitGroup
	Publish       func(*xboard.Client, string, *xboard.Snapshot, time.Time) error
	Renew         func(*xboard.Snapshot, time.Duration) bool
	Active        func(string) bool
	RemoteDevices func(string, string, map[int64][]netip.Addr)
	Sessions      func(*xboard.Client, map[int64]*xboard.Snapshot) map[int64][]Device
	Sample        func(string, string) (uint64, uint64, uint64)
	AllowWarning  func(string, string, string) bool
}

func NodeLabel(c *xboard.Client, id int64) string {
	if id == 0 || c.Panel.Mode == "node" {
		return c.Panel.Name
	}
	return fmt.Sprintf("%s-%d", c.Panel.Name, id)
}

func (s *Service) panelWarning(c *xboard.Client, id int64, stage string, err error) {
	if err == nil || s.Context.Err() != nil || !slog.Default().Enabled(s.Context, slog.LevelWarn) {
		return
	}
	name := NodeLabel(c, id)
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
	if s.AllowWarning(name, stage, reason) {
		slog.Warn("panel."+stage+"_failed", "name", name, "reason", reason)
	}
}

func expiresAt(start time.Time, ttl time.Duration) time.Time {
	if ttl == 0 {
		return time.Time{}
	}
	return start.Add(ttl)
}
