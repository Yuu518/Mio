package dns

import (
	"container/heap"
	"container/list"
	"log/slog"
	"sync"
	"time"

	"mio/dns/transport"
	logging "mio/log"
	"mio/option"
)

type cacheItem struct {
	key                     transport.Question
	value                   *record
	next                    time.Time
	size                    int64
	index                   int
	recent, negative, stale *list.Element
}

type deadlines []*cacheItem

func (d deadlines) Len() int           { return len(d) }
func (d deadlines) Less(i, j int) bool { return d[i].next.Before(d[j].next) }
func (d deadlines) Swap(i, j int)      { d[i], d[j] = d[j], d[i]; d[i].index = i; d[j].index = j }
func (d *deadlines) Push(v any)        { e := v.(*cacheItem); e.index = len(*d); *d = append(*d, e) }
func (d *deadlines) Pop() any {
	i := len(*d) - 1
	e := (*d)[i]
	(*d)[i] = nil
	*d = (*d)[:i]
	return e
}

type memoryCache struct {
	mu                          sync.Mutex
	items                       map[transport.Question]*cacheItem
	order                       deadlines
	recent, negative, stale     list.List
	limit                       int
	used, budget, negativeBytes int64
	timer                       *time.Timer
	disk                        *persistence
}

func newMemoryCache(cfg option.DNS) *memoryCache {
	return &memoryCache{items: make(map[transport.Question]*cacheItem), limit: cfg.Cache.MaxEntries, budget: int64(cfg.Cache.MaxMemory)}
}

func (c *memoryCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.items = nil
	c.order = nil
	c.recent.Init()
	c.negative.Init()
	c.stale.Init()
}

func (c *memoryCache) remove(e *cacheItem) {
	delete(c.items, e.key)
	heap.Remove(&c.order, e.index)
	c.recent.Remove(e.recent)
	c.used -= e.size
	if e.negative != nil {
		c.negative.Remove(e.negative)
		c.negativeBytes -= e.size
	}
	if e.stale != nil {
		c.stale.Remove(e.stale)
	}
}

func (c *memoryCache) expire(now time.Time) {
	for len(c.order) > 0 && !now.Before(c.order[0].next) {
		e := c.order[0]
		if !now.Before(e.value.until) {
			c.remove(e)
		} else {
			e.next = e.value.until
			e.stale = c.stale.PushBack(e)
			heap.Fix(&c.order, 0)
		}
	}
}

func (c *memoryCache) schedule() {
	if len(c.order) == 0 {
		return
	}
	delay := time.Until(c.order[0].next)
	if c.timer != nil {
		c.timer.Reset(delay)
		return
	}
	c.timer = time.AfterFunc(delay, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.expire(time.Now())
		c.schedule()
	})
}

func (c *memoryCache) Get(key transport.Question) (*record, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.items[key]
	if e == nil || !time.Now().Before(e.value.until) {
		return nil, false
	}
	c.recent.MoveToBack(e.recent)
	if e.negative != nil {
		c.negative.MoveToBack(e.negative)
	}
	if e.stale != nil {
		c.stale.MoveToBack(e.stale)
	}
	return e.value, true
}

func (c *memoryCache) Delete(key transport.Question) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[key]; e != nil {
		c.remove(e)
	}
}

func (c *memoryCache) Set(key transport.Question, v *record, until time.Time) bool {
	size := int64(512 + len(key.Name) + v.reply.Size() + v.reply.Answers()*64 + cap(v.extra)*48)
	negative := !v.reply.Positive()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		return false
	}
	if old := c.items[key]; old != nil {
		c.remove(old)
	}
	now := time.Now()
	if !now.Before(until) || c.budget > 0 && size > c.budget {
		return false
	}
	c.expire(now)
	e := &cacheItem{key: key, value: v, next: v.expires, size: size}
	if !now.Before(v.expires) {
		e.next = until
		e.stale = c.stale.PushBack(e)
	}
	e.recent = c.recent.PushBack(e)
	if negative {
		e.negative = c.negative.PushBack(e)
		c.negativeBytes += size
	}
	c.items[key] = e
	c.used += size
	heap.Push(&c.order, e)
	for {
		var victim *list.Element
		reason := "capacity"
		switch {
		case c.limit > 0 && c.negative.Len() > max(1, c.limit/5), c.budget > 0 && c.negativeBytes > c.budget/5:
			victim = c.negative.Front()
			reason = "negative"
		case c.limit > 0 && len(c.items) > c.limit, c.budget > 0 && c.used > c.budget:
			if c.budget > 0 && c.used > c.budget {
				reason = "memory"
			}
			victim = c.stale.Front()
			if victim == nil {
				victim = c.recent.Front()
			}
		default:
			c.schedule()
			return c.items[key] == e
		}
		item := victim.Value.(*cacheItem)
		c.remove(item)
		if c.disk != nil {
			c.disk.enqueue(item.key, nil)
		}
		if logging.DebugEnabled() {
			slog.Debug("dns.evicted", "reason", reason, "entries", len(c.items), "bytes", c.used)
		}
	}
}
