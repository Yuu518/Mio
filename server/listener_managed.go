package server

import (
	"errors"

	"mio/common/listener"
)

func (s *Server) installManaged(addr string, p *listener.Port) {
	s.managed[addr] = p
	s.workers.Go(func() { s.packets(addr, p) })
}

func (s *Server) replaceManaged(next *plan) error {
	old := s.current.Load()
	opened := map[string]*listener.Port{}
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
			prev.Close()
			delete(s.managed, addr)
			stopped[addr] = before
		}
		p, err := listener.ListenManaged(n.serve, s.host(addr, n.serve))
		if err != nil {
			for _, l := range opened {
				l.Close()
			}
			for key, before := range stopped {
				restored, e := listener.ListenManaged(before.serve, s.host(key, before.serve))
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
			p.Close()
			delete(s.managed, addr)
		}
	}
	for addr, p := range opened {
		s.installManaged(addr, p)
	}
	return nil
}
