package xboard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"mio/common/kv"
	"mio/common/userindex"
)

type stamp struct {
	users   userindex.Index[int64, User]
	recent  userindex.Index[int64, userChange]
	removed userindex.Index[int64, int64]
	digest  [32]byte
	updated time.Time
	expired bool
}

type record struct {
	Saved
	Digest [32]byte
}

type manifest struct {
	Version int
	Nodes   map[int64]record
}

type write struct {
	key, data []byte
}

func (a *Archive) nodeKey(id int64) []byte {
	return binary.BigEndian.AppendUint64(a.key[:], uint64(id))
}
func (a *Archive) userKey(node, id int64) []byte {
	return binary.BigEndian.AppendUint64(a.nodeKey(node), uint64(id))
}
func (a *Archive) info(key []byte) []byte {
	return append(a.aad[:], key[32:]...)
}

func (a *Archive) mix(sum *[32]byte, key, plain []byte) {
	hash := hmac.New(sha256.New, a.integrity)
	hash.Write(key)
	hash.Write(plain)
	var value [32]byte
	hash.Sum(value[:0])
	for i := range sum {
		sum[i] ^= value[i]
	}
}

func deltaRows[V comparable](a *Archive, node int64, marker byte, old, next userindex.Index[int64, V], digest *[32]byte, writes *[]write) error {
	var zero V
	return next.Diff(old, func(id int64, before, after V) error {
		key := a.userKey(node, id)
		if marker != 0 {
			key = append(key, marker)
		}
		if before != zero {
			raw, err := json.Marshal(before)
			if err != nil {
				return err
			}
			a.mix(digest, key, raw)
		}
		var data []byte
		if after != zero {
			raw, err := json.Marshal(after)
			if err != nil {
				return err
			}
			a.mix(digest, key, raw)
			data = a.aead.Seal(nil, nil, raw, a.info(key))
		}
		*writes = append(*writes, write{key, data})
		return nil
	})
}

func deletePrefix(b *kv.Bucket, prefix []byte) error {
	var keys [][]byte
	for key := range b.Prefix(prefix) {
		keys = append(keys, bytes.Clone(key))
	}
	for _, key := range keys {
		if err := b.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

func (a *Archive) Save(items map[int64]Saved) error {
	if a == nil {
		return nil
	}
	next := manifest{Version: 5, Nodes: make(map[int64]record, len(items))}
	versions := make(map[int64]stamp, len(items))
	var writes []write
	for id, item := range items {
		if id <= 0 || item.Snapshot == nil || item.Snapshot.Member.ID != id {
			return errors.New("invalid cached node identity")
		}
		s := *item.Snapshot
		if s.LegacyReport {
			next.Version = 7
		} else if s.Legacy {
			next.Version = max(next.Version, 6)
		}
		prev := a.versions[id]
		digest := prev.digest
		if err := deltaRows(a, id, 0, prev.users, s.users, &digest, &writes); err != nil {
			return err
		}
		if err := deltaRows(a, id, 1, prev.recent, s.recent, &digest, &writes); err != nil {
			return err
		}
		if err := deltaRows(a, id, 2, prev.removed, s.removed, &digest, &writes); err != nil {
			return err
		}
		if !a.tracked && !prev.updated.IsZero() && digest == prev.digest {
			item.Updated = prev.updated
		}
		versions[id] = stamp{users: s.users, recent: s.recent, removed: s.removed, digest: digest, updated: item.Updated}
		s.Counts = nil
		item.Snapshot = &s
		next.Nodes[id] = record{item, digest}
	}
	var index [32]byte
	var data []byte
	if len(items) > 0 {
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		index = sha256.Sum256(raw)
		if a.index == index && len(writes) == 0 {
			a.versions = versions
			return nil
		}
		data = a.aead.Seal(nil, nil, raw, a.aad[:])
	}
	slices.SortFunc(writes, func(a, b write) int { return bytes.Compare(a.key, b.key) })
	err := a.db.Update(func(tx *kv.Tx) error {
		b := tx.Bucket(archiveBucket)
		if b == nil {
			if data == nil {
				return nil
			}
			var err error
			b, err = tx.Ensure(archiveBucket)
			if err != nil {
				return err
			}
		}
		if data == nil || a.versions == nil {
			if err := deletePrefix(b, a.key[:]); err != nil {
				return err
			}
			if data == nil {
				return nil
			}
		} else {
			for id, prev := range a.versions {
				if _, ok := items[id]; !ok || prev.expired {
					if err := deletePrefix(b, a.nodeKey(id)); err != nil {
						return err
					}
				}
			}
		}
		for _, w := range writes {
			if w.data == nil {
				if err := b.Delete(w.key); err != nil {
					return err
				}
			} else if err := b.Put(w.key, w.data); err != nil {
				return err
			}
		}
		return b.Put(a.key[:], data)
	})
	if err == nil {
		a.index, a.versions = index, versions
	}
	return err
}

func (a *Archive) readRows(b *kv.Bucket, id int64, node record) error {
	e := node.Snapshot.edit()
	var digest [32]byte
	for key, data := range b.Prefix(a.nodeKey(id)) {
		if len(key) != 48 && (len(key) != 49 || key[48] != 1 && key[48] != 2) {
			return errors.New("invalid user cache key")
		}
		uid := int64(binary.BigEndian.Uint64(key[40:48]))
		if uid <= 0 {
			return errors.New("invalid cached user identity")
		}
		raw, err := a.aead.Open(nil, nil, data, a.info(key))
		if err != nil {
			return err
		}
		a.mix(&digest, key, raw)
		if len(key) == 49 && key[48] == 2 {
			var revision int64
			if json.Unmarshal(raw, &revision) != nil || revision <= 1 {
				return errors.New("invalid removed user revision")
			}
			e.removed.Set(uid, revision)
			continue
		}
		if len(key) == 49 {
			var change userChange
			if err := json.Unmarshal(raw, &change); err != nil {
				return err
			}
			e.recent.Set(uid, change)
			continue
		}
		var u User
		if err := json.Unmarshal(raw, &u); err != nil {
			return err
		}
		if u.Account.ID != uid || u.Auth.Key == "" || u.Account.Revision < 1 {
			return errors.New("invalid cached user")
		}
		e.set(uid, u)
	}
	if digest != node.Digest {
		return errors.New("incomplete user cache")
	}
	e.finish(node.Snapshot)
	return nil
}

func (a *Archive) Load(maxAge time.Duration) (map[int64]Saved, error) {
	if a == nil {
		return nil, nil
	}
	var index [32]byte
	versions := map[int64]stamp{}
	items := map[int64]Saved{}
	legacy := false
	reader := *a
	var modern, acknowledged []int64
	err := a.db.View(func(tx *kv.Tx) error {
		b := tx.Bucket(archiveBucket)
		if b == nil {
			return nil
		}
		data := b.Get(a.key[:])
		if data == nil {
			return nil
		}
		raw, err := a.aead.Open(nil, nil, data, reader.aad[:])
		for _, previous := range a.previous {
			if err == nil {
				break
			}
			reader.aad = previous
			raw, err = a.aead.Open(nil, nil, data, reader.aad[:])
		}
		if err != nil {
			return err
		}
		var saved manifest
		if err = json.Unmarshal(raw, &saved); err != nil {
			return err
		}
		if saved.Version == 0 || saved.Version >= 2 && saved.Version <= 4 {
			legacy = true
			return nil
		}
		if (saved.Version < 5 || saved.Version > 7) || saved.Nodes == nil {
			return errors.New("unknown XBoard cache format")
		}
		index = sha256.Sum256(raw)
		for id, node := range saved.Nodes {
			s := node.Snapshot
			if s == nil || s.Member.ID != id {
				return errors.New("invalid cached node")
			}
			if !s.Legacy {
				modern = append(modern, id)
			}
			if !s.LegacyReport && a.receipts.db != nil {
				acknowledged = append(acknowledged, id)
			}
			if s.Legacy && (saved.Version == 5 || a.pins.modern(id)) || s.LegacyReport && (saved.Version < 7 || a.receipts.modern(id)) || expired(node.Updated, maxAge) {
				versions[id] = stamp{expired: true}
				continue
			}
			if err := reader.readRows(b, id, node); err != nil {
				return err
			}
			versions[id] = stamp{users: s.users, recent: s.recent, removed: s.removed, digest: node.Digest, updated: node.Updated}
			items[id] = node.Saved
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range modern {
		if err := a.pins.confirm(id); err != nil {
			return nil, err
		}
	}
	for _, id := range acknowledged {
		if err := a.receipts.confirm(id); err != nil {
			return nil, err
		}
	}
	a.index, a.versions = index, versions
	if legacy {
		a.versions = nil
		return nil, a.Save(nil)
	}
	if reader.aad != a.aad {
		a.index, a.versions = [32]byte{}, nil
	}
	return items, nil
}

func expired(at time.Time, maxAge time.Duration) bool {
	age := time.Since(at)
	return age < 0 || maxAge > 0 && age >= maxAge
}
