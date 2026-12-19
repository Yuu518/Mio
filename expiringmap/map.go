package expiringmap

import (
	"container/heap"
	"sync"
	"time"
)

type entry[K comparable, V any] struct {
	key   K
	value V
	until time.Time
	index int
}

type queue[K comparable, V any] []*entry[K, V]

func (q queue[K, V]) Len() int           { return len(q) }
func (q queue[K, V]) Less(i, j int) bool { return q[i].until.Before(q[j].until) }
func (q queue[K, V]) Swap(i, j int)      { q[i], q[j] = q[j], q[i]; q[i].index = i; q[j].index = j }
func (q *queue[K, V]) Push(x any)        { e := x.(*entry[K, V]); e.index = len(*q); *q = append(*q, e) }
func (q *queue[K, V]) Pop() any {
	i := len(*q) - 1
	e := (*q)[i]
	(*q)[i] = nil
	*q = (*q)[:i]
	return e
}

type Map[K comparable, V any] struct {
	mu    sync.Mutex
	items map[K]*entry[K, V]
	order queue[K, V]
	wake  chan struct{}
	done  chan struct{}
	stop  chan struct{}
	once  sync.Once
}

func New[K comparable, V any]() *Map[K, V] {
	m := &Map[K, V]{items: make(map[K]*entry[K, V]), wake: make(chan struct{}, 1), done: make(chan struct{}), stop: make(chan struct{})}
	go m.run()
	return m
}

func (m *Map[K, V]) Close() {
	m.once.Do(func() { close(m.stop); <-m.done })
}

func (m *Map[K, V]) Set(k K, v V, until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		return
	}
	e := m.items[k]
	if e == nil {
		e = &entry[K, V]{key: k, value: v, until: until}
		m.items[k] = e
		heap.Push(&m.order, e)
	} else {
		e.value = v
		e.until = until
		heap.Fix(&m.order, e.index)
	}
	if e.index == 0 {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

func (m *Map[K, V]) Delete(k K) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.items[k]; e != nil {
		first := e.index == 0
		heap.Remove(&m.order, e.index)
		delete(m.items, k)
		if first || m.shouldShrink() {
			select {
			case m.wake <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Map[K, V]) shouldShrink() bool {
	return len(m.order)*4 < cap(m.order) && cap(m.order) > 256
}

func (m *Map[K, V]) Get(k K) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.items[k]; e != nil && time.Now().Before(e.until) {
		return e.value, true
	}
	var v V
	return v, false
}

func (m *Map[K, V]) run() {
	defer close(m.done)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		m.mu.Lock()
		now := time.Now()
		for n := 0; n < 512 && len(m.order) > 0 && !now.Before(m.order[0].until); n++ {
			delete(m.items, heap.Pop(&m.order).(*entry[K, V]).key)
		}
		if m.shouldShrink() {
			m.order = append(queue[K, V](nil), m.order...)
			m.items = make(map[K]*entry[K, V], len(m.order))
			for _, e := range m.order {
				m.items[e.key] = e
			}
		}
		wait := time.Hour
		if len(m.order) > 0 {
			wait = time.Until(m.order[0].until)
		}
		m.mu.Unlock()
		timer.Reset(wait)
		select {
		case <-m.wake:
		case <-timer.C:
		case <-m.stop:
			m.mu.Lock()
			m.items = nil
			m.order = nil
			m.mu.Unlock()
			return
		}
	}
}
