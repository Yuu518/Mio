package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sync/atomic"

	"mio/adapter"
	"mio/common/relay"
	"mio/common/userindex"
	"mio/option"
	"mio/service/panel/xboard"
)

type user struct {
	ref       option.UserRef
	token     string
	udp       int
	digest    [32]byte
	count     atomic.Int64
	settings  userSettings
	bandwidth *relay.Bandwidth
}

type userSettings struct{ max, up, down, maxUDP int64 }

type adjustment struct {
	id       int64
	user     *user
	settings userSettings
	shared   *relay.Bandwidth
}

func resolveMixedUsers(in *option.Inbound) error {
	if in.Protocol != "mixed" {
		return nil
	}
	cloned := false
	for i, u := range in.Users {
		if u.Username == "" {
			continue
		}
		name, err := adapter.ReadSecret(u.Username)
		if err == nil {
			err = u.SetLocalName(name)
		}
		if err != nil {
			return fmt.Errorf("users[%d].username-file: %w", i, err)
		}
		if !cloned {
			in.Users = slices.Clone(in.Users)
			cloned = true
		}
		u.Inline.Username, u.Username = name, ""
		in.Users[i] = u
	}
	return nil
}

func (n *node) prepareUsers(in option.Inbound, cred adapter.Credentials, old *node) error {
	var previous userindex.Index[int64, *user]
	compatible := old != nil && old.protocol == n.protocol && old.name == n.name
	if compatible {
		previous = old.users
	}
	incremental := compatible && n.panel != nil && old.panel != nil && n.panel.Credentials.ServerKey == old.panel.Credentials.ServerKey && len(in.Users) == 0 && len(old.panel.Inbound.Users) == 0
	var table userindex.Index[int64, *user]
	if incremental {
		table = previous
	}
	edit := table.Edit()
	put := func(v option.User) error {
		up, err := option.Rate(v.Rate.Upload)
		if err != nil {
			return err
		}
		down, err := option.Rate(v.Rate.Download)
		if err != nil {
			return err
		}
		data, err := json.Marshal([]any{cred.Entry(v.ID), cred.ServerKey})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		opts := userSettings{int64(v.MaxConnections), up, down, int64(v.MaxUDP)}
		u := previous.Get(v.ID)
		if u != nil && u.ref != v.Ref() {
			return fmt.Errorf("user %s: user identifier collision", v.Ref())
		}
		if u != nil && u.digest == digest {
			if u.settings != opts {
				n.updates = append(n.updates, adjustment{id: v.ID, user: u, settings: opts})
			}
		} else {
			u = &user{ref: v.Ref(), digest: digest, settings: opts, bandwidth: &relay.Bandwidth{}}
			if n.protocol == "hysteria2" {
				u.token = rand.Text()
			}
			u.bandwidth.Update(up, down)
		}
		edit.Set(v.ID, u)
		return nil
	}
	switch {
	case incremental:
		err := n.panel.Changes(old.panel, func(id int64, before, after xboard.User) error {
			if after.Account.ID == 0 {
				edit.Set(id, nil)
				return nil
			}
			if before.Auth == after.Auth && before.Account.Speed == after.Account.Speed {
				return nil
			}
			return put(after.Config())
		})
		if err != nil {
			return err
		}
	case n.panel != nil && n.panel.Len() > 0:
		for _, u := range n.panel.Users() {
			if err := put(u.Config()); err != nil {
				return err
			}
		}
	default:
		for _, v := range in.Users {
			if err := put(v); err != nil {
				return err
			}
		}
	}
	n.users = edit.Finish()
	return nil
}

func (n *node) shareRates(plan *plan, addr string) {
	if n.scope == "" {
		return
	}
	var before userindex.Index[int64, *user]
	if old := plan.nodes[addr]; old != nil {
		before = old.users
	}
	match := func(id int64, opts userSettings) *relay.Bandwidth {
		for _, other := range plan.nodes {
			if other.scope != n.scope || other.name == n.name {
				continue
			}
			if prior := other.users.Get(id); prior != nil && prior.settings.up == opts.up && prior.settings.down == opts.down {
				return prior.bandwidth
			}
		}
		return nil
	}
	for i := range n.updates {
		a := &n.updates[i]
		a.shared = match(a.id, a.settings)
	}
	n.users.Diff(before, func(id int64, _, u *user) error {
		if u != nil {
			if shared := match(id, u.settings); shared != nil {
				u.bandwidth.Share(shared)
			}
		}
		return nil
	})
}

func (n *node) applyRates() {
	if len(n.updates) == 0 {
		return
	}
	for _, a := range n.updates {
		if a.shared != nil {
			a.user.bandwidth.Share(a.shared)
		} else if a.user.settings.up != a.settings.up || a.user.settings.down != a.settings.down {
			a.user.bandwidth.Update(a.settings.up, a.settings.down)
		}
		a.user.settings = a.settings
	}
	n.updates = nil
}

func (n *node) deviceLimit(id int64) int {
	if n.panel == nil {
		return 0
	}
	return n.panel.User(id).Limit
}
