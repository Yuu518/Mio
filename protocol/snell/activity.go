package snell

import (
	"cmp"
	"slices"
	"sync"

	"mio/protocol"
)

type activity struct {
	mu    sync.Mutex
	users protocol.Credentials
	hits  map[int64]uint64
}

func (a *activity) record(id int64) {
	a.mu.Lock()
	a.hits[id]++
	a.mu.Unlock()
}

func (a *activity) update(users protocol.Credentials, ids []int64, keys []string) *activity {
	next := &activity{users: users, hits: make(map[int64]uint64)}
	if a == nil {
		return next
	}
	a.mu.Lock()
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
