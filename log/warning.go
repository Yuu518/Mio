package log

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

type warningKey struct{ name, stage, reason string }
type WarningLimiter struct {
	mu     sync.Mutex
	counts map[warningKey]int
}

func (l *WarningLimiter) Allow(name, stage, reason string) bool {
	key := warningKey{name, stage, reason}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = make(map[warningKey]int)
	}
	l.counts[key]++
	return l.counts[key] == 1
}

func (l *WarningLimiter) Flush() {
	l.mu.Lock()
	counts := l.counts
	l.counts = nil
	l.mu.Unlock()
	for key, count := range counts {
		if count > 1 {
			slog.Warn("repeated failures", "name", key.name, "stage", key.stage, "reason", key.reason, "suppressed", count-1)
		}
	}
}

func (l *WarningLimiter) Report(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.Flush()
		}
	}
}
