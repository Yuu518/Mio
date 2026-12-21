package accounting

import (
	"sync"
	"time"
)

type Rate struct {
	mu       sync.Mutex
	last     time.Time
	up, down uint64
}

func NewRate() *Rate { return &Rate{last: time.Now()} }

func (r *Rate) record(up, down uint64) {
	r.mu.Lock()
	r.up += up
	r.down += down
	r.mu.Unlock()
}

func (r *Rate) Sample() (uint64, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(r.last).Seconds()
	if elapsed <= 0 {
		return 0, 0
	}
	up, down := uint64(float64(r.up)/elapsed), uint64(float64(r.down)/elapsed)
	r.up, r.down, r.last = 0, 0, now
	return up, down
}
