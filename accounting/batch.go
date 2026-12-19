package accounting

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"mio/adapter/identifier"
	"mio/adapter/kv"
)

var reports = []byte("reports-v1")

type Batch struct {
	Attempted bool
	Stream    string
	Seq       uint64
	Created   time.Time
	Traffic   map[int64][2]uint64
}

func (s *Store) Next(node string) (Batch, error) {
	key, prefix := []byte(node), []byte(node+"/")
	var out Batch
	var need bool
	err := s.db.View(func(tx *kv.Tx) error {
		if b := tx.Bucket(reports); b != nil {
			if raw := b.Get(key); raw != nil {
				if err := json.Unmarshal(raw, &out); err != nil {
					return err
				}
				if len(out.Traffic) > 0 {
					if out.Attempted {
						return errors.New("unconfirmed legacy traffic quarantined")
					}
					if time.Since(out.Created) >= 29*24*time.Hour {
						return errors.New("report outside safe retry window")
					}
					return nil
				}
			}
		}
		for range tx.Bucket(totals).Prefix(prefix) {
			need = true
			break
		}
		return nil
	})
	if err != nil || !need {
		return out, err
	}
	err = s.db.Update(func(tx *kv.Tx) error {
		b, err := tx.Ensure(reports)
		if err != nil {
			return err
		}
		var previous Batch
		if raw := b.Get(key); raw != nil {
			if err = json.Unmarshal(raw, &previous); err != nil {
				return err
			}
			if len(previous.Traffic) > 0 {
				out = previous
				return nil
			}
		} else {
			id, e := identifier.New()
			if e != nil {
				return e
			}
			previous.Stream = id
		}
		out = Batch{Stream: previous.Stream, Seq: previous.Seq + 1, Created: time.Now().UTC(), Traffic: make(map[int64][2]uint64)}
		totalsBucket := tx.Bucket(totals)
		var keys [][]byte
		for k, v := range totalsBucket.Prefix(prefix) {
			if len(keys) == 512 {
				break
			}
			user, e := strconv.ParseInt(string(k[len(prefix):]), 10, 64)
			if e != nil || user < 1 || len(v) != 16 {
				return errors.New("invalid traffic entry")
			}
			out.Traffic[user] = [2]uint64{binary.BigEndian.Uint64(v), binary.BigEndian.Uint64(v[8:])}
			keys = append(keys, bytes.Clone(k))
		}
		if len(keys) == 0 {
			return nil
		}
		for _, k := range keys {
			if err = totalsBucket.Delete(k); err != nil {
				return err
			}
		}
		data, err := json.Marshal(out)
		if err != nil {
			return err
		}
		return b.Put(key, data)
	})
	return out, err
}

func (s *Store) Confirm(node, stream string, seq uint64) error {
	return s.db.Update(func(tx *kv.Tx) error {
		b := tx.Bucket(reports)
		var current Batch
		if b == nil || json.Unmarshal(b.Get([]byte(node)), &current) != nil || current.Stream != stream || current.Seq != seq || len(current.Traffic) == 0 {
			return errors.New("traffic receipt does not match pending batch")
		}
		data, err := json.Marshal(Batch{Stream: stream, Seq: seq})
		if err != nil {
			return err
		}
		return b.Put([]byte(node), data)
	})
}

func (s *Store) MarkAttempt(node string, b Batch) error {
	return s.db.Update(func(tx *kv.Tx) error {
		bucket := tx.Bucket(reports)
		var current Batch
		if bucket == nil || json.Unmarshal(bucket.Get([]byte(node)), &current) != nil || current.Attempted || current.Stream != b.Stream || current.Seq != b.Seq || len(current.Traffic) == 0 {
			return errors.New("invalid legacy traffic attempt")
		}
		current.Attempted = true
		data, err := json.Marshal(current)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(node), data)
	})
}
