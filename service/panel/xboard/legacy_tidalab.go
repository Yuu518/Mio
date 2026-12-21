package xboard

import (
	"context"
	"errors"
	"net/netip"
)

func (c *Client) tidalab(ctx context.Context, m Member, prev *Snapshot, maxUsers int) (*Snapshot, error) {
	type item struct {
		ID       int64        `json:"id"`
		Revision wireRevision `json:"revision"`
		Port     uint16       `json:"port"`
		Cipher   string       `json:"cipher"`
		Secret   string       `json:"secret"`
		Trojan   struct {
			Password string `json:"password"`
		} `json:"trojan_user"`
	}
	var reply struct {
		Data []item `json:"data"`
	}
	n := nodeConfig{Listen: netip.IPv4Unspecified(), Protocol: m.Type}
	if m.Type == "trojan" {
		var response struct {
			Port   uint16     `json:"local_port"`
			Listen netip.Addr `json:"local_addr"`
		}
		if _, _, err := c.request(ctx, m.ID, "config", nil, &response, ""); err != nil {
			return nil, err
		}
		n.Listen, n.Port, n.TLS = response.Listen, response.Port, 1
	}
	tag := ""
	if prev != nil && prev.Member == m && m.Type == "shadowsocks" {
		tag = prev.usersTag
	}
	tag, changed, err := c.request(ctx, m.ID, "user", nil, &reply, tag)
	if err != nil {
		return nil, err
	}
	if !changed {
		return prev, nil
	}
	if reply.Data == nil || len(reply.Data) > maxUsers {
		return nil, errors.New("invalid Tidalab users")
	}
	out := &Snapshot{Member: m}
	if prev != nil && prev.Member == m {
		*out = *prev
	}
	out.usersTag = tag
	if len(reply.Data) == 0 {
		out.Legacy = !c.pins.modern(m.ID) && (prev == nil || prev.Legacy)
		if err := c.reconcile(out, prev, nil, maxUsers); err != nil {
			return nil, err
		}
		return out, nil
	}
	if m.Type == "shadowsocks" {
		n.Port = reply.Data[0].Port
		n.Cipher = reply.Data[0].Cipher
	}
	in, err := c.inbound(m, n)
	if err != nil {
		return nil, err
	}
	if m.Type == "shadowsocks" {
		for _, u := range reply.Data {
			if u.Port != n.Port || u.Cipher != n.Cipher {
				return nil, errors.New("inconsistent Tidalab node options")
			}
		}
	}
	out.Inbound = in
	out.Legacy = reply.Data[0].Revision == 0
	for _, u := range reply.Data {
		if (u.Revision == 0) != out.Legacy {
			return nil, errors.New("mixed Tidalab credentials")
		}
		if out.Legacy {
			password := u.Trojan.Password
			if m.Type == "shadowsocks" {
				password = u.Secret
			}
			if _, err := legacyCredential(&in, password); err != nil {
				return nil, err
			}
		}
	}
	if err = reconcileList(c, out, prev, reply.Data, maxUsers, func(u item) account {
		key := u.Trojan.Password
		if m.Type == "shadowsocks" {
			key = u.Secret
		}
		return account{ID: u.ID, Credential: credential{Password: key}, Revision: max(1, int64(u.Revision))}
	}); err != nil {
		return nil, err
	}
	return out, nil
}
