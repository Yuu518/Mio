package xboard

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"mio/adapter/kv"
	"mio/config"
)

type legacyUsers struct {
	Accounts  []account
	Users     []config.User
	Passwords map[int64]string
	Limits    map[int64]int
}

type legacyNode struct {
	Snapshot *struct {
		Snapshot
		Accounts []account
		Limits   map[int64]int
		Recent   map[int64]time.Time
	}
	Digest  [32]byte
	Updated time.Time
}

func (a *Archive) readLegacy(b *kv.Bucket, raw []byte, items map[int64]Saved, ttl time.Duration) error {
	var old struct{ Nodes map[int64]legacyNode }
	if err := json.Unmarshal(raw, &old); err != nil {
		return err
	}
	split := old.Nodes != nil
	if !split {
		if err := json.Unmarshal(raw, &old.Nodes); err != nil {
			return err
		}
	}
	for id, node := range old.Nodes {
		if expired(node.Updated, ttl) {
			continue
		}
		if node.Snapshot == nil || node.Snapshot.Member.ID != id {
			return errors.New("invalid legacy snapshot")
		}
		s := &node.Snapshot.Snapshot
		list := legacyUsers{node.Snapshot.Accounts, s.Inbound.Users, s.Credentials.Users, node.Snapshot.Limits}
		if split {
			aad := append(binary.BigEndian.AppendUint64(a.aad[:], uint64(id)), node.Digest[:]...)
			plain, err := a.aead.Open(nil, nil, b.Get(a.nodeKey(id)), aad)
			if err != nil {
				return err
			}
			if err = json.Unmarshal(plain, &list); err != nil {
				return err
			}
		}
		s.Inbound.Users, s.Credentials.Users, s.Counts = nil, nil, nil
		e := s.edit()
		for _, v := range list.Accounts {
			key := list.Passwords[v.ID]
			if key == "" || v.ID <= 0 || e.users.Get(v.ID).Account.ID != 0 {
				return errors.New("invalid legacy cached user")
			}
			e.set(v.ID, User{Account: v, Password: key, Limit: list.Limits[v.ID]})
		}
		if len(list.Accounts) == 0 {
			for uid, key := range list.Passwords {
				if uid <= 0 || key == "" {
					return errors.New("invalid legacy credential")
				}
				e.set(uid, User{Account: account{ID: uid, UUID: key}, Password: key, Limit: list.Limits[uid]})
			}
		}
		for uid, until := range node.Snapshot.Recent {
			if time.Now().Before(until) {
				e.recent.Set(uid, until.UnixNano())
			}
		}
		e.finish(s)
		if s.Len() != len(list.Passwords) {
			return errors.New("incomplete legacy user list")
		}
		items[id] = Saved{s, node.Updated}
	}
	return nil
}

func (a *Archive) NeedsMigration() bool { return a != nil && a.versions == nil }
