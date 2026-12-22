package snell

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"mio/adapter"
)

type activityKey struct{}

type activity struct {
	mu     sync.Mutex
	users  adapter.Credentials
	hits   map[int64]uint64
	events int
}

func recordActivity(ctx context.Context, id int64) {
	if a, ok := ctx.Value(activityKey{}).(*activity); ok {
		a.record(id)
	}
}

func (a *activity) record(id int64) {
	a.mu.Lock()
	a.events++
	if a.events >= max(1024, len(a.hits)) {
		a.events = 0
		for user, hits := range a.hits {
			if hits < 2 {
				delete(a.hits, user)
			} else {
				a.hits[user] = hits / 2
			}
		}
	}
	a.hits[id]++
	a.mu.Unlock()
}

func (a *activity) update(users adapter.Credentials, ids []int64, keys []string) *activity {
	next := &activity{users: users, hits: make(map[int64]uint64)}
	if a == nil {
		return next
	}
	a.mu.Lock()
	next.events = a.events
	for id, count := range a.hits {
		if key := users.Key(id); key != "" && key == a.users.Key(id) {
			next.hits[id] = count
		}
	}
	a.mu.Unlock()
	if len(next.hits) != 0 {
		slices.SortStableFunc(ids, func(i, j int64) int {
			return cmp.Compare(next.hits[j], next.hits[i])
		})
		for i, id := range ids {
			keys[i] = users.Key(id)
		}
	}
	return next
}
