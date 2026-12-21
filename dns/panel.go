package dns

import (
	"time"

	"mio/option"
)

type panelResolver struct {
	client *Resolver
	users  int
	idle   *time.Timer
}

func (r *Resolver) Panel(server string) (*Resolver, func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return nil, nil, err
	}
	p := r.panel[server]
	if p == nil {
		cfg := r.cfg
		cfg.Servers = []option.DNSServer{{Address: server}}
		cfg.Cache.Enabled = false
		client, err := New(cfg)
		if err != nil {
			return nil, nil, err
		}
		p = &panelResolver{client: client}
		if r.panel == nil {
			r.panel = make(map[string]*panelResolver)
		}
		r.panel[server] = p
	}
	if p.idle != nil {
		p.idle.Stop()
		p.idle = nil
	}
	p.users++
	return p.client, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		p.users--
		if p.users != 0 || r.ctx.Err() != nil {
			return
		}
		var timer *time.Timer
		timer = time.AfterFunc(time.Minute, func() {
			r.mu.Lock()
			if p.idle != timer || r.panel[server] != p {
				r.mu.Unlock()
				return
			}
			delete(r.panel, server)
			r.mu.Unlock()
			p.client.Close()
		})
		p.idle = timer
	}, nil
}

func (r *Resolver) closePanel() {
	r.mu.Lock()
	panel := r.panel
	r.panel = nil
	for _, p := range panel {
		if p.idle != nil {
			p.idle.Stop()
		}
	}
	r.mu.Unlock()
	for _, p := range panel {
		p.client.Close()
	}
}
