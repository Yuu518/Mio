package route

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"mio/adapter/kv"
)

const chunkSize = 256 << 10

var ruleBucket = []byte("rule-sets-v1")

type snapshot struct {
	Updated        time.Time
	ETag, Modified string
	Digest         [32]byte
	Size           int
}

func (s *source) chunkKey(meta snapshot, offset int) []byte {
	key := make([]byte, 0, 65)
	key = append(key, s.id[:]...)
	key = append(key, meta.Digest[:]...)
	return append(key, byte(offset/chunkSize))
}

func (s *source) restore(db *kv.DB) bool {
	var saved snapshot
	var data []byte
	err := db.View(func(tx *kv.Tx) error {
		b := tx.Bucket(ruleBucket)
		if b == nil {
			return nil
		}
		if json.Unmarshal(b.Get(s.id[:]), &saved) != nil || saved.Size < 1 || saved.Size > maxRuleBytes {
			return errors.New("invalid snapshot metadata")
		}
		data = make([]byte, 0, saved.Size)
		for offset := 0; offset < saved.Size; offset += chunkSize {
			part := b.Get(s.chunkKey(saved, offset))
			if len(part) != min(chunkSize, saved.Size-offset) {
				return errors.New("incomplete snapshot")
			}
			data = append(data, part...)
		}
		return nil
	})
	if err != nil || len(data) == 0 || saved.Digest != sha256.Sum256(data) {
		return false
	}
	next, err := parseSet(s.cfg.Format, data)
	if err != nil {
		return false
	}
	if saved.Updated.After(time.Now()) {
		saved.Updated = time.Time{}
	}
	s.last = saved
	s.current.Store(next)
	return true
}

func (s *source) save(ctx context.Context, db *kv.DB, saved snapshot, data []byte) error {
	header, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	if saved.Digest != s.last.Digest {
		for offset := 0; offset < len(data); offset += chunkSize {
			err = db.Update(func(tx *kv.Tx) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				b, err := tx.Ensure(ruleBucket)
				if err != nil {
					return err
				}
				return b.Put(s.chunkKey(saved, offset), data[offset:min(len(data), offset+chunkSize)])
			})
			if err != nil {
				return err
			}
		}
	}
	return db.Update(func(tx *kv.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := tx.Ensure(ruleBucket)
		if err != nil {
			return err
		}
		var obsolete [][]byte
		for k := range b.Prefix(s.id[:]) {
			if len(k) == 65 && !bytes.Equal(k[32:64], saved.Digest[:]) {
				obsolete = append(obsolete, bytes.Clone(k))
			}
		}
		for _, key := range obsolete {
			if err := b.Delete(key); err != nil {
				return err
			}
		}
		return b.Put(s.id[:], header)
	})
}
