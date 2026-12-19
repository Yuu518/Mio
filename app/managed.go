package app

import (
	"errors"
)

func (s *Server) startManaged(addr string, n *node) (*port, error) {
	l, err := n.serve.Managed(s.host(addr, n.serve))
	if err != nil {
		return nil, err
	}
	return &port{listener: l, done: make(chan struct{})}, nil
}

func (s *Server) installManaged(addr string, p *port) {
	s.managed[addr] = p
	s.workers.Go(func() { s.packets(addr, p) })
}

func (s *Server) replaceManaged(next *plan) error {
	old := s.current.Load()
	opened := map[string]*port{}
	stopped := map[string]*node{}
	for addr, n := range next.nodes {
		if n.serve.Managed == nil {
			continue
		}
		if prev := s.managed[addr]; prev != nil {
			before := old.nodes[addr]
			if before.serve == n.serve {
				continue
			}
			prev.close()
			delete(s.managed, addr)
			stopped[addr] = before
		}
		p, err := s.startManaged(addr, n)
		if err != nil {
			for _, l := range opened {
				l.close()
			}
			for key, before := range stopped {
				restored, e := s.startManaged(key, before)
				if e != nil {
					s.fail(errors.Join(err, e))
					continue
				}
				s.installManaged(key, restored)
			}
			return err
		}
		opened[addr] = p
	}
	for addr, p := range s.managed {
		if n := next.nodes[addr]; n == nil || n.serve.Managed == nil {
			p.close()
			delete(s.managed, addr)
		}
	}
	for addr, p := range opened {
		s.installManaged(addr, p)
	}
	return nil
}
