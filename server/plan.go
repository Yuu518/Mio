package server

import (
	"errors"
	"fmt"

	"mio/adapter"
	"mio/option"
	"mio/route/rule"
)

func (s *Server) apply(next *plan) error {
	added, udp, err := s.bind(next)
	if err != nil {
		return err
	}
	if err = s.replaceManaged(next); err != nil {
		for _, ln := range added {
			ln.Close()
		}
		for _, p := range udp {
			p.Close()
		}
		return err
	}
	s.mu.Lock()
	for _, n := range next.nodes {
		n.applyRates()
	}
	prev := s.current.Swap(next)
	var revoked []*session
	for a := range s.active {
		n := next.nodes[a.addr]
		if n == nil || prev.nodes[a.addr] == nil || n.name != prev.nodes[a.addr].name || n.protocol != prev.nodes[a.addr].protocol ||
			(a.owner == nil && prev.nodes[a.addr].serve != n.serve) || (a.owner != nil && a.owner != n.users.Get(a.id)) {
			a.revoked = true
			revoked = append(revoked, a)
		}
	}
	s.mu.Unlock()
	for _, n := range next.nodes {
		n.transportLayer.Activate()
	}
	for addr, before := range prev.nodes {
		if after := next.nodes[addr]; (after == nil || after.serve != before.serve) && before.serve.Retire != nil {
			before.serve.Retire()
		}
	}
	for _, a := range revoked {
		a.cancel()
		if a.raw != nil {
			a.raw.Close()
		}
	}
	for addr, p := range s.ports {
		if !next.nodes[addr].needsUDP() {
			p.Close()
			delete(s.ports, addr)
		}
	}
	for addr, p := range udp {
		s.ports[addr] = p
		s.workers.Go(func() { s.packets(addr, p) })
	}
	for addr, l := range s.listeners {
		if next.sockets[addr] == "" && !next.nodes[addr].needsTCP() {
			l.Close()
			delete(s.listeners, addr)
		}
	}
	for addr, l := range added {
		s.listeners[addr] = l
		s.workers.Go(func() { s.accept(addr, l) })
	}
	return nil
}

type plan struct {
	nodes   map[string]*node
	sockets map[string]string
	table   *rule.Table
}

func (p *plan) routes(addr string) *rule.Table {
	if n := p.nodes[addr]; n != nil && n.router.Table != nil {
		return n.router.Table
	}
	return p.table
}

func build(c option.Options, lookup adapter.Lookup) (*plan, error) {
	if lookup == nil && (len(c.Inbounds) > 0 || len(c.Panels) > 0) {
		return nil, errors.New("missing protocol registry")
	}
	for _, panel := range c.Panels {
		if panel.Enabled != nil && !*panel.Enabled {
			continue
		}
		for _, name := range panel.Protocols {
			if _, err := lookup(name); err != nil {
				return nil, fmt.Errorf("panel %s permissions.protocols: %w", panel.Name, err)
			}
		}
	}
	table, err := rule.New(c)
	if err != nil {
		return nil, err
	}
	p := &plan{nodes: make(map[string]*node), table: table}
	for _, in := range c.Inbounds {
		if !in.Active() {
			continue
		}
		factory, err := lookup(in.Protocol)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		if err := resolveMixedUsers(&in); err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		cred, err := factory.Read(in)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		n, err := makeNode(in, cred, nil, factory, nil)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		p.nodes[in.Listen] = n
	}
	return p, nil
}
