package xboard

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"mio/adapter/identifier"
	"mio/config"
	"mio/protocol"
	"mio/userindex"
)

type User struct {
	Account account
	Auth    protocol.Credential
	Limit   int
}

func (u User) Config() config.User {
	v := config.User{ID: u.Account.ID}
	if u.Account.Speed > 0 {
		v.Rate.Upload = fmt.Sprintf("%dMbps", u.Account.Speed)
		v.Rate.Download = v.Rate.Upload
	}
	return v
}

func (s *Snapshot) User(id int64) User            { return s.users.Get(id) }
func (s *Snapshot) Users() iter.Seq2[int64, User] { return s.users.All() }
func (s *Snapshot) Len() int                      { return s.users.Len() }
func (s *Snapshot) Limited() int                  { return s.limited }

type userChange struct {
	Until           int64
	RemovedRevision int64
}

func (s *Snapshot) Pending() bool {
	for _, change := range s.recent.All() {
		if change.Until != 0 {
			return true
		}
	}
	return false
}

func (s *Snapshot) limitChanges(maxUsers int, now int64) error {
	if s.recent.Len() <= 2*maxUsers {
		return nil
	}
	pending := s.recent.Edit()
	removed := s.removed.Edit()
	for id, change := range s.recent.All() {
		if change.Until <= now {
			if change.RemovedRevision > 1 {
				removed.Set(id, change.RemovedRevision)
			} else if change.RemovedRevision == 1 {
				s.RequireFullAdd = true
			}
			pending.Set(id, userChange{})
		}
	}
	s.recent = pending.Finish()
	s.removed = removed.Finish()
	if s.recent.Len() > 2*maxUsers {
		return errors.New("excessive user changes")
	}
	return nil
}

func credentialProtocol(in *config.Inbound) string {
	if in.Protocol == "shadowsocks" {
		if name, _ := protocol.SS2022Method(in.Method); name != "" {
			return name
		}
	}
	return in.Protocol
}

func (s *Snapshot) Changes(prev *Snapshot, fn func(int64, User, User) error) error {
	return s.users.Diff(prev.users, fn)
}

type changes struct {
	users            userindex.Editor[int64, User]
	credentials      userindex.Editor[int64, protocol.Credential]
	recent           userindex.Editor[int64, userChange]
	removed          userindex.Editor[int64, int64]
	devices, limited int
}

func (s *Snapshot) edit() changes {
	return changes{users: s.users.Edit(), credentials: s.Credentials.Indexed.Edit(), recent: s.recent.Edit(), removed: s.removed.Edit(), devices: s.devices, limited: s.limited}
}

func (e *changes) finish(s *Snapshot) {
	s.users = e.users.Finish()
	s.Credentials.Indexed = e.credentials.Finish()
	s.recent = e.recent.Finish()
	s.removed = e.removed.Finish()
	s.devices, s.limited = e.devices, e.limited
}

func (e *changes) set(id int64, u User) {
	prev := e.users.Get(id)
	if prev == u {
		return
	}
	if prev.Limit > 0 {
		e.devices--
	}
	if u.Limit > 0 {
		e.devices++
	}
	if prev.Account.Speed > 0 {
		e.limited--
	}
	if u.Account.Speed > 0 {
		e.limited++
	}
	e.users.Set(id, u)
	e.credentials.Set(id, u.Auth)
}

func (c *Client) convert(in *config.Inbound, a account) (User, error) {
	if a.ID <= 0 || a.Speed < 0 || a.Devices < 0 {
		return User{}, errors.New("invalid panel user")
	}
	if a.Revision < 1 {
		return User{}, errors.New("missing panel credential revision")
	}
	v := a.Credential
	if in.Protocol == "shadowsocks" && strings.HasPrefix(in.Method, "2022-") {
		_, size := protocol.SS2022Method(in.Method)
		raw, err := base64.StdEncoding.Strict().DecodeString(v.Key)
		if size == 0 || err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != v.Key || v.Password != "" {
			return User{}, errors.New("invalid SS2022 user key")
		}
		v.Password = v.Key
	} else if v.Key != "" {
		return User{}, errors.New("unexpected panel key")
	}
	var fields config.User
	fields.Inline.UUID, fields.Inline.PSK = v.UUID, v.PSK
	fields.Inline.Username, fields.Inline.Password = v.Username, v.Password
	key, secret, err := fields.Credentials(in.Protocol, in.Authentication)
	if err != nil {
		return User{}, errors.New("invalid panel credential")
	}
	if v.UUID != "" {
		if _, err := identifier.Normalize(v.UUID); err != nil {
			return User{}, errors.New("invalid protocol UUID")
		}
	}
	u := User{Account: a, Auth: protocol.Credential{Key: key.Value, Secret: secret.Value}}
	if Enabled(c.Panel.DeviceLimit) {
		u.Limit = a.Devices
	}
	return u, nil
}

func (a account) conflicts(old account) bool {
	return a.Revision < old.Revision || a.Revision == old.Revision && a.Credential != old.Credential
}

func (c *Client) reconcile(out, prev *Snapshot, list []account, maxUsers int) error {
	return reconcileList(c, out, prev, list, maxUsers, func(u account) account { return u })
}

func reconcileList[T any](c *Client, out, prev *Snapshot, list []T, maxUsers int, read func(T) account) error {
	e := out.edit()
	sameProtocol := prev != nil && prev.Legacy == out.Legacy && credentialProtocol(&prev.Inbound) == credentialProtocol(&out.Inbound)
	now := time.Now().UnixNano()
	if !sameProtocol {
		out.RequireFullAdd = false
		e.removed = userindex.Index[int64, int64]{}.Edit()
	}
	for id, change := range out.recent.All() {
		if !sameProtocol {
			e.recent.Set(id, userChange{})
		} else if change.Until != 0 && change.Until <= now {
			change.Until = 0
			e.recent.Set(id, change)
		}
	}
	slices.SortFunc(list, func(a, b T) int { return cmp.Compare(read(a).ID, read(b).ID) })
	matched := 0
	for i, item := range list {
		a := read(item)
		if a.ID <= 0 || i > 0 && read(list[i-1]).ID == a.ID {
			return errors.New("invalid or duplicate panel user")
		}
		old := out.users.Get(a.ID)
		if old.Account.ID != 0 {
			matched++
		}
		change := e.recent.Get(a.ID)
		if out.Legacy {
			if change.Until != 0 {
				if old.Account.ID == 0 {
					continue
				}
				a = old.Account
			}
		} else if old.Account.ID == 0 {
			floor := max(change.RemovedRevision, e.removed.Get(a.ID))
			if a.Revision < floor || change.Until != 0 && a.Revision == floor {
				continue
			}
			e.recent.Set(a.ID, userChange{})
			e.removed.Set(a.ID, 0)
		} else if change.Until != 0 && a.Revision > 0 && a.Revision < old.Account.Revision {
			a = old.Account
		}
		if sameProtocol && !out.Legacy && old.Account.ID != 0 && a.conflicts(old.Account) {
			return errors.New("stale credential revision")
		}
		if sameProtocol && old.Account == a {
			continue
		}
		u, err := c.convert(&out.Inbound, a)
		if err != nil {
			return err
		}
		e.set(a.ID, u)
	}
	if matched != out.Len() {
		for id, old := range out.users.All() {
			_, ok := slices.BinarySearchFunc(list, id, func(a T, id int64) int { return cmp.Compare(read(a).ID, id) })
			if ok {
				continue
			}
			if out.Legacy && e.recent.Get(id).Until != 0 {
				continue
			}
			e.set(id, User{})
			if sameProtocol && !out.Legacy {
				e.recent.Set(id, userChange{RemovedRevision: old.Account.Revision})
			}
		}
	}
	e.finish(out)
	if out.Len() > maxUsers {
		return errors.New("user limit after delta")
	}
	return out.limitChanges(maxUsers, now)
}

func (c *Client) Delta(event Event, base *Snapshot, maxUsers int) (*Snapshot, error) {
	if base == nil || event.ID != base.Member.ID || base.Inbound.Protocol == "" {
		return nil, errors.New("missing delta baseline")
	}
	var data userBatch
	if json.Unmarshal(event.Data, &data) != nil || len(data.Users) == 0 || len(data.Users) > maxUsers || data.Action != "add" && data.Action != "remove" {
		return nil, errors.New("invalid user delta")
	}
	if (data.Protocol == "") != base.Legacy || base.Legacy && c.pins.modern(event.ID) {
		return nil, errors.New("credential mode change requires a full sync")
	}
	if err := data.prepare(&base.Inbound, data.Action == "remove"); err != nil {
		return nil, err
	}
	e := base.edit()
	now := time.Now()
	until := now.Add(16 * time.Second).UnixNano()
	seen := make(map[int64]bool, len(data.Users))
	for _, row := range data.Users {
		a := row.account()
		if a.ID <= 0 || seen[a.ID] {
			return nil, errors.New("invalid user delta identity")
		}
		seen[a.ID] = true
		var u User
		previous := base.User(a.ID).Account
		last := base.recent.Get(a.ID)
		floor := max(last.RemovedRevision, base.removed.Get(a.ID))
		change := userChange{Until: until}
		if data.Action == "add" {
			if !base.Legacy && previous.ID != 0 && a.conflicts(previous) {
				return nil, errors.New("stale user delta")
			}
			if previous.ID == 0 && (floor > 0 || base.RequireFullAdd) {
				return nil, errors.New("user delta requires a full sync")
			}
			var err error
			u, err = c.convert(&base.Inbound, a)
			if err != nil {
				return nil, err
			}
		} else if !base.Legacy {
			if a.Revision < 1 || a.Revision < max(previous.Revision, floor) {
				return nil, errors.New("missing or stale user removal revision")
			}
			change.RemovedRevision = a.Revision
		}
		e.set(a.ID, u)
		e.recent.Set(a.ID, change)
		e.removed.Set(a.ID, 0)
	}
	out := *base
	out.usersTag = ""
	e.finish(&out)
	if out.Len() > maxUsers {
		return nil, errors.New("too many users in delta")
	}
	if err := out.limitChanges(maxUsers, now.UnixNano()); err != nil {
		return nil, err
	}
	return &out, nil
}
