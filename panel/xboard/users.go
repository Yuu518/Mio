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
	"mio/userindex"
)

type User struct {
	Account  account
	Password string
	Limit    int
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
func (s *Snapshot) Pending() bool                 { return s.recent.Len() > 0 }

func (s *Snapshot) Changes(prev *Snapshot, fn func(int64, User, User) error) error {
	return s.users.Diff(prev.users, fn)
}

type changes struct {
	users            userindex.Editor[int64, User]
	passwords        userindex.Editor[int64, string]
	recent           userindex.Editor[int64, int64]
	devices, limited int
}

func (s *Snapshot) edit() changes {
	return changes{users: s.users.Edit(), passwords: s.Credentials.Indexed.Edit(), recent: s.recent.Edit(), devices: s.devices, limited: s.limited}
}

func (e *changes) finish(s *Snapshot) {
	s.users = e.users.Finish()
	s.Credentials.Indexed = e.passwords.Finish()
	s.recent = e.recent.Finish()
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
	e.passwords.Set(id, u.Password)
}

func (c *Client) convert(in *config.Inbound, a account) (User, error) {
	if a.ID <= 0 || a.Speed < 0 || a.Devices < 0 {
		return User{}, errors.New("invalid panel user")
	}
	if _, err := identifier.Normalize(a.UUID); err != nil {
		return User{}, errors.New("invalid panel user UUID")
	}
	u := User{Account: a, Password: a.UUID}
	if Enabled(c.Panel.DeviceLimit) {
		u.Limit = a.Devices
	}
	if in.Protocol == "shadowsocks" && strings.HasPrefix(in.Method, "2022-") {
		length := 32
		if in.Method == "2022-blake3-aes-128-gcm" {
			length = 16
		}
		if len(a.UUID) < length {
			return User{}, errors.New("short Shadowsocks credential")
		}
		u.Password = base64.StdEncoding.EncodeToString([]byte(a.UUID[:length]))
	}
	return u, nil
}

func (c *Client) reconcile(out, prev *Snapshot, list []account, maxUsers int) error {
	return reconcileList(c, out, prev, list, maxUsers, func(u account) account { return u })
}

func reconcileList[T any](c *Client, out, prev *Snapshot, list []T, maxUsers int, read func(T) account) error {
	e := out.edit()
	now := time.Now().UnixNano()
	for id, until := range out.recent.All() {
		if until <= now {
			e.recent.Set(id, 0)
		}
	}
	sameMethod := prev != nil && prev.Inbound.Method == out.Inbound.Method && prev.Inbound.Protocol == out.Inbound.Protocol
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
		if e.recent.Get(a.ID) > 0 {
			if old.Account.ID == 0 {
				continue
			}
			a = old.Account
		}
		if sameMethod && old.Account == a {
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
			if e.recent.Get(id) == 0 {
				e.set(id, User{})
			} else if !sameMethod {
				u, err := c.convert(&out.Inbound, old.Account)
				if err != nil {
					return err
				}
				e.set(id, u)
			}
		}
	}
	e.finish(out)
	if out.Len() > maxUsers {
		return errors.New("user limit after delta")
	}
	return nil
}

func (c *Client) Delta(event Event, base *Snapshot, maxUsers int) (*Snapshot, error) {
	if base == nil || event.ID != base.Member.ID || base.Inbound.Protocol == "" {
		return nil, errors.New("missing delta baseline")
	}
	var data struct {
		Action string
		Users  []account
	}
	if json.Unmarshal(event.Data, &data) != nil || len(data.Users) == 0 || len(data.Users) > maxUsers || data.Action != "add" && data.Action != "remove" {
		return nil, errors.New("invalid user delta")
	}
	e := base.edit()
	now := time.Now()
	until := now.Add(16 * time.Second).UnixNano()
	seen := make(map[int64]bool, len(data.Users))
	for _, a := range data.Users {
		if a.ID <= 0 || seen[a.ID] {
			return nil, errors.New("invalid user delta identity")
		}
		seen[a.ID] = true
		var u User
		if data.Action == "add" {
			var err error
			u, err = c.convert(&base.Inbound, a)
			if err != nil {
				return nil, err
			}
		}
		e.set(a.ID, u)
		e.recent.Set(a.ID, until)
	}
	out := *base
	out.usersTag = ""
	e.finish(&out)
	if out.Len() > maxUsers {
		return nil, errors.New("too many users in delta")
	}
	if out.recent.Len() > 2*maxUsers {
		pending := out.recent.Edit()
		for id, expiry := range out.recent.All() {
			if expiry <= now.UnixNano() {
				pending.Set(id, 0)
			}
		}
		out.recent = pending.Finish()
		if out.recent.Len() > 2*maxUsers {
			return nil, errors.New("excessive user changes")
		}
	}
	return &out, nil
}
