package metrics

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	network "github.com/shirou/gopsutil/v4/net"
)

type Usage struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}
type Status struct {
	CPU     float64 `json:"cpu"`
	Memory  Usage   `json:"mem"`
	Swap    Usage   `json:"swap"`
	Disk    Usage   `json:"disk"`
	Network struct {
		In  float64 `json:"in_speed"`
		Out float64 `json:"out_speed"`
	} `json:"net"`
}
type Sampler struct {
	mu     sync.Mutex
	last   time.Time
	rx, tx uint64
}

func (s *Sampler) Read(ctx context.Context, path string) *Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	var status Status
	perc, err := cpu.PercentWithContext(ctx, 0, false)
	if err != nil || len(perc) == 0 {
		return nil
	}
	status.CPU = min(100, max(0, perc[0]))
	virtual, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return nil
	}
	status.Memory = Usage{virtual.Total, virtual.Used}
	if swap, err := mem.SwapMemoryWithContext(ctx); err == nil {
		status.Swap = Usage{swap.Total, swap.Used}
	}
	if path == "" {
		path, _ = os.Getwd()
	}
	if drive, err := disk.UsageWithContext(ctx, filepath.Dir(path)); err == nil {
		status.Disk = Usage{drive.Total, drive.Used}
	}
	if net, err := network.IOCountersWithContext(ctx, false); err == nil && len(net) > 0 {
		now := time.Now()
		if !s.last.IsZero() && net[0].BytesRecv >= s.rx && net[0].BytesSent >= s.tx {
			seconds := now.Sub(s.last).Seconds()
			if seconds > 0 {
				status.Network.In = float64(net[0].BytesRecv-s.rx) / seconds
				status.Network.Out = float64(net[0].BytesSent-s.tx) / seconds
			}
		}
		s.last, s.rx, s.tx = now, net[0].BytesRecv, net[0].BytesSent
	}
	return &status
}

func Cores(ctx context.Context) ([]float64, []float64) {
	usage, _ := cpu.PercentWithContext(ctx, 0, true)
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		return usage, []float64{avg.Load1, avg.Load5, avg.Load15}
	}
	return usage, nil
}
