package protocol

import (
	"errors"

	"mio/userindex"
)

type passwordIndex struct {
	users  userindex.Index[int64, string]
	keys   userindex.Index[string, int64]
	encode func(string) string
	build  func(func(string) int64) *Server
}

func Passwords(c Credentials, encode func(string) string, build func(func(string) int64) *Server) (*Server, error) {
	return passwordIndex{encode: encode, build: build}.update(c)
}

func (p passwordIndex) update(c Credentials) (*Server, error) {
	edit := p.keys.Edit()
	if c.Users == nil {
		c.Indexed.Diff(p.users, func(_ int64, old, _ string) error {
			if old != "" {
				edit.Set(p.encode(old), 0)
			}
			return nil
		})
	}
	add := func(id int64, value string) error {
		if value == "" || id <= 0 {
			return errors.New("invalid user credential")
		}
		key := p.encode(value)
		if edit.Get(key) != 0 {
			return errors.New("duplicate user credential")
		}
		edit.Set(key, id)
		return nil
	}
	if c.Users != nil {
		for id, value := range c.Users {
			if err := add(id, value); err != nil {
				return nil, err
			}
		}
	} else if err := c.Indexed.Diff(p.users, func(id int64, _, value string) error {
		if value == "" {
			return nil
		}
		return add(id, value)
	}); err != nil {
		return nil, err
	}
	p.keys = edit.Finish()
	if p.keys.Len() == 0 {
		return nil, errors.New("missing users")
	}
	p.users = c.Indexed
	server := p.build(p.keys.Get)
	if c.Users == nil {
		server.Rekey = p.update
	}
	return server, nil
}
