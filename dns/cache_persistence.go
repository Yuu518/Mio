package dns

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"strings"
	"sync"
	"time"

	"mio/common/kv"
	"mio/dns/transport"
	logging "mio/log"
	"mio/option"
)

var records = []byte("dns-v1")
var expiry = []byte("dns-expiry-v1")

type change struct {
	key    transport.Question
	record *record
	size   int64
}

type persistence struct {
	cache       *memoryCache
	sweep       bool
	db          *kv.DB
	scope       [32]byte
	mu          sync.Mutex
	pending     map[transport.Question]*change
	used, limit int64
}

func newPersistence(db *kv.DB, servers []option.DNSServer, limit int64) *persistence {
	keys := make([]string, len(servers))
	for i, s := range servers {
		keys[i] = s.Address
		if len(s.Resolvers) > 0 {
			keys[i] += "\n" + strings.Join(s.Resolvers, "\n")
		}
	}
	return &persistence{db: db, scope: sha256.Sum256([]byte(strings.Join(keys, "\x00"))), pending: make(map[transport.Question]*change), limit: limit}
}

func keyBytes(key transport.Question) []byte {
	buf := binary.BigEndian.AppendUint16(nil, key.Type)
	buf = binary.BigEndian.AppendUint16(buf, key.Class)
	return append(buf, key.Name...)
}

func (d *persistence) enqueue(key transport.Question, v *record) {
	size := int64(128 + len(key.Name))
	if v != nil {
		size += int64(v.reply.Size() + cap(v.extra)*48)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if prev := d.pending[key]; prev != nil {
		d.used -= prev.size
		delete(d.pending, key)
	}
	if size > d.limit-d.used {
		d.sweep = true
		return
	}
	d.used += size
	d.pending[key] = &change{key: key, record: v, size: size}
}

func (d *persistence) restore(r *Resolver) error {
	return d.db.View(func(tx *kv.Tx) error {
		b := tx.Bucket(records)
		if b == nil {
			return nil
		}
		now := time.Now()
		for key, data := range b.Prefix(nil) {
			if len(data) < 56 || !bytes.Equal(data[24:56], d.scope[:]) {
				continue
			}
			until := time.Unix(0, int64(binary.BigEndian.Uint64(data)))
			at := time.Unix(0, int64(binary.BigEndian.Uint64(data[8:])))
			expires := time.Unix(0, int64(binary.BigEndian.Uint64(data[16:])))
			if now.Before(at) || !now.Before(until) || expires.Before(at) || expires.After(until) {
				continue
			}
			m, err := transport.Unpack(data[56:])
			if err != nil || !bytes.Equal(key, keyBytes(m.Key())) {
				continue
			}
			v := r.entry(m, at)
			if v == nil {
				continue
			}
			if expires.Before(v.expires) {
				v.expires = expires
			}
			if until.Before(v.until) {
				v.until = until
			}
			if now.Before(v.until) {
				if !r.cache.Set(m.Key(), v, v.until) {
					d.enqueue(m.Key(), nil)
				}
			}
		}
		return nil
	})
}

func (d *persistence) batch() []*change {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pending) == 0 {
		return nil
	}
	batch := make([]*change, 0, min(len(d.pending), 128))
	for _, item := range d.pending {
		batch = append(batch, item)
		if len(batch) >= 128 {
			break
		}
	}
	return batch
}

func (d *persistence) encode(v *record) []byte {
	if v == nil || !time.Now().Before(v.until) {
		return nil
	}
	raw, err := v.reply.Pack()
	if err != nil {
		return nil
	}
	data := binary.BigEndian.AppendUint64(make([]byte, 0, 56+len(raw)), uint64(v.until.UnixNano()))
	data = binary.BigEndian.AppendUint64(data, uint64(v.at.UnixNano()))
	data = binary.BigEndian.AppendUint64(data, uint64(v.expires.UnixNano()))
	data = append(data, d.scope[:]...)
	return append(data, raw...)
}

func (d *persistence) write(batch []*change) error {
	values := make([][]byte, len(batch))
	for i, item := range batch {
		values[i] = d.encode(item.record)
	}
	err := d.db.Update(func(tx *kv.Tx) error {
		b, err := tx.Ensure(records)
		if err != nil {
			return err
		}
		index, err := tx.Ensure(expiry)
		if err != nil {
			return err
		}
		for i, item := range batch {
			key := keyBytes(item.key)
			if old := b.Get(key); len(old) >= 8 {
				if err = index.Delete(append(bytes.Clone(old[:8]), key...)); err != nil {
					return err
				}
			}
			data := values[i]
			if data == nil {
				if err = b.Delete(key); err != nil {
					return err
				}
				continue
			}
			if err = b.Put(key, data); err != nil {
				return err
			}
			if err = index.Put(append(bytes.Clone(data[:8]), key...), nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	d.mu.Lock()
	for _, item := range batch {
		if d.pending[item.key] == item {
			delete(d.pending, item.key)
			d.used -= item.size
		}
	}
	if len(d.pending) == 0 {
		d.pending = make(map[transport.Question]*change)
	}
	d.mu.Unlock()
	return nil
}

func (d *persistence) flush() error {
	d.mu.Lock()
	n := len(d.pending)
	d.mu.Unlock()
	for n > 0 {
		batch := d.batch()
		if len(batch) == 0 {
			break
		}
		if err := d.write(batch); err != nil {
			return err
		}
		n -= len(batch)
	}
	d.mu.Lock()
	sweep := d.sweep
	d.sweep = false
	d.mu.Unlock()
	if sweep && d.cache != nil {
		if err := d.reconcile(); err != nil {
			d.mu.Lock()
			d.sweep = true
			d.mu.Unlock()
			return err
		}
	}
	return nil
}

func (d *persistence) prune(ctx context.Context) error {
	now := time.Now().UnixNano()
	for ctx.Err() == nil {
		var keys [][]byte
		err := d.db.View(func(tx *kv.Tx) error {
			b := tx.Bucket(expiry)
			if b == nil {
				return nil
			}
			for k := range b.Prefix(nil) {
				if len(k) >= 8 && int64(binary.BigEndian.Uint64(k)) > now {
					break
				}
				keys = append(keys, bytes.Clone(k))
				if len(keys) == 256 {
					break
				}
			}
			return nil
		})
		if err != nil || len(keys) == 0 {
			return err
		}
		err = d.db.Update(func(tx *kv.Tx) error {
			index, b := tx.Bucket(expiry), tx.Bucket(records)
			for _, k := range keys {
				if b != nil && len(k) > 8 {
					if v := b.Get(k[8:]); len(v) >= 8 && bytes.Equal(k[:8], v[:8]) {
						if err := b.Delete(k[8:]); err != nil {
							return err
						}
					}
				}
				if err := index.Delete(k); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *persistence) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.flush(); err != nil {
				slog.Warn("DNS cache flush failed", "reason", logging.Reason(err))
			}
			if err := d.prune(ctx); err != nil {
				slog.Warn("DNS cache cleanup failed", "reason", logging.Reason(err))
			}
		}
	}
}

func clearCache(ctx context.Context, db *kv.DB) {
	for _, name := range [][]byte{records, expiry} {
		for ctx.Err() == nil {
			var keys [][]byte
			err := db.View(func(tx *kv.Tx) error {
				if b := tx.Bucket(name); b != nil {
					for k := range b.Prefix(nil) {
						keys = append(keys, bytes.Clone(k))
						if len(keys) == 256 {
							break
						}
					}
				}
				return nil
			})
			if err == nil && len(keys) > 0 {
				err = db.Update(func(tx *kv.Tx) error {
					b := tx.Bucket(name)
					for _, key := range keys {
						if err := b.Delete(key); err != nil {
							return err
						}
					}
					return nil
				})
			}
			if err != nil {
				slog.Warn("DNS cache cleanup failed", "reason", logging.Reason(err))
				return
			}
			if len(keys) < 256 {
				break
			}
		}
	}
}

func (d *persistence) reconcile() error {
	var start []byte
	for {
		var stale [][]byte
		n := 0
		err := d.db.View(func(tx *kv.Tx) error {
			b := tx.Bucket(records)
			if b == nil {
				return nil
			}
			for k, v := range b.From(start) {
				n++
				if len(k) >= 4 && len(v) >= 56 {
					key := transport.Question{Type: binary.BigEndian.Uint16(k), Class: binary.BigEndian.Uint16(k[2:]), Name: string(k[4:])}
					d.cache.mu.Lock()
					e := d.cache.items[key]
					keep := e != nil && uint64(e.value.at.UnixNano()) == binary.BigEndian.Uint64(v[8:]) && bytes.Equal(v[24:56], d.scope[:])
					d.cache.mu.Unlock()
					if !keep {
						stale = append(stale, bytes.Clone(k))
					}
				}
				if n == 256 {
					start = append(bytes.Clone(k), 0)
					break
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(stale) > 0 {
			err = d.db.Update(func(tx *kv.Tx) error {
				b, index := tx.Bucket(records), tx.Bucket(expiry)
				for _, key := range stale {
					if v := b.Get(key); len(v) >= 8 && index != nil {
						if err := index.Delete(append(bytes.Clone(v[:8]), key...)); err != nil {
							return err
						}
					}
					if err := b.Delete(key); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if n < 256 {
			return nil
		}
	}
}
