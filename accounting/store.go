package accounting

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"mio/adapter/kv"
)

type Counter struct {
	Upload, Download atomic.Uint64
	refs             atomic.Int64
	id               identity
	key              []byte
	rate             *Rate
	release          func()
}

type identity struct {
	node string
	user int64
}

func (id identity) bytes() []byte {
	buf := make([]byte, 0, len(id.node)+21)
	buf = append(buf, id.node...)
	return strconv.AppendInt(append(buf, '/'), id.user, 10)
}

type counterShard struct {
	mu   sync.Mutex
	live map[identity]*Counter
}

type change struct {
	c        *Counter
	rate     *Rate
	up, down uint64
}

type Store struct {
	db         *kv.DB
	owns       bool
	shards     [64]counterShard
	flush      sync.Mutex
	pending    []change
	stop, done chan struct{}
	failed     atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeErr   error
}

var totals = []byte("traffic-v1")

func Open(path string, interval time.Duration, onError func(error)) (*Store, error) {
	db, err := kv.Open(path)
	if err != nil {
		return nil, err
	}
	s, err := New(db, interval, onError)
	if err != nil {
		db.Close()
		return nil, err
	}
	s.owns = true
	return s, nil
}

func New(db *kv.DB, interval time.Duration, onError func(error)) (*Store, error) {
	err := db.Update(func(tx *kv.Tx) error { _, err := tx.Ensure(totals); return err })
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := s.Checkpoint(); err != nil && onError != nil {
					onError(err)
				}
			case <-s.stop:
				return
			}
		}
	}()
	return s, nil
}

func (s *Store) Acquire(node string, id int64) (*Counter, func(), error) {
	return s.AcquireWithRate(node, id, nil)
}

func (s *Store) shard(id int64) *counterShard {
	return &s.shards[uint64(id)%uint64(len(s.shards))]
}

func (s *Store) AcquireWithRate(node string, id int64, rate *Rate) (*Counter, func(), error) {
	if s.failed.Load() {
		return nil, nil, errors.New("checkpoint unavailable")
	}
	key := identity{node, id}
	shard := s.shard(id)
	shard.mu.Lock()
	if s.closed.Load() {
		shard.mu.Unlock()
		return nil, nil, errors.New("accounting store closed")
	}
	c := shard.live[key]
	if c == nil {
		if shard.live == nil {
			shard.live = make(map[identity]*Counter)
		}
		c = &Counter{id: key, key: key.bytes()}
		c.release = func() { c.refs.Add(-1) }
		shard.live[key] = c
	}
	c.rate = rate
	c.refs.Add(1)
	shard.mu.Unlock()
	return c, c.release, nil
}

func (s *Store) Checkpoint() error {
	s.flush.Lock()
	defer s.flush.Unlock()
	pending := s.pending[:0]
	for i := range s.shards {
		shard := &s.shards[i]
		shard.mu.Lock()
		for key, c := range shard.live {
			inactive := c.refs.Load() == 0
			up, down := c.Upload.Swap(0), c.Download.Swap(0)
			if up != 0 || down != 0 {
				pending = append(pending, change{c, c.rate, up, down})
			} else if inactive {
				delete(shard.live, key)
			}
		}
		if len(shard.live) == 0 {
			shard.live = nil
		}
		shard.mu.Unlock()
	}
	defer func(all []change) {
		clear(all)
		if cap(all) > 8192 {
			s.pending = nil
		} else {
			s.pending = all[:0]
		}
	}(pending)
	slices.SortFunc(pending, func(a, b change) int { return bytes.Compare(a.c.key, b.c.key) })
	for len(pending) > 0 {
		batch := pending[:min(512, len(pending))]
		err := s.db.Update(func(tx *kv.Tx) error {
			b := tx.Bucket(totals)
			values := make([][16]byte, len(batch))
			for i, v := range batch {
				key := v.c.key
				data := b.Get(key)
				up, down := v.up, v.down
				if data != nil {
					if len(data) != 16 {
						return errors.New("invalid accounting record")
					}
					up += binary.BigEndian.Uint64(data)
					down += binary.BigEndian.Uint64(data[8:])
					if up < v.up || down < v.down {
						return errors.New("traffic counter overflow")
					}
				}
				next := values[i][:]
				binary.BigEndian.PutUint64(next, up)
				binary.BigEndian.PutUint64(next[8:], down)
				if err := b.Put(key, next); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			for _, v := range pending {
				v.c.Upload.Add(v.up)
				v.c.Download.Add(v.down)
			}
			s.failed.Store(true)
			return err
		}
		var rate *Rate
		var up, down uint64
		for _, v := range batch {
			if rate != v.rate {
				if rate != nil {
					rate.record(up, down)
				}
				rate, up, down = v.rate, 0, 0
			}
			up += v.up
			down += v.down
			if v.c.refs.Load() == 0 {
				shard := s.shard(v.c.id.user)
				shard.mu.Lock()
				if v.c.refs.Load() == 0 && v.c.Upload.Load() == 0 && v.c.Download.Load() == 0 {
					delete(shard.live, v.c.id)
					if len(shard.live) == 0 {
						shard.live = nil
					}
				}
				shard.mu.Unlock()
			}
		}
		if rate != nil {
			rate.record(up, down)
		}
		pending = pending[len(batch):]
	}
	s.failed.Store(false)
	return nil
}

func (s *Store) Usage(node string, id int64) (up, down uint64, err error) {
	err = s.db.View(func(tx *kv.Tx) error {
		raw := tx.Bucket(totals).Get(identity{node, id}.bytes())
		if raw == nil {
			return nil
		}
		if len(raw) != 16 {
			return errors.New("invalid traffic record")
		}
		up, down = binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:])
		return nil
	})
	return
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.stop)
		<-s.done
		s.closeErr = s.Checkpoint()
		if s.owns {
			s.closeErr = errors.Join(s.closeErr, s.db.Close())
		}
	})
	return s.closeErr
}
