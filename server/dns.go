package server

import (
	"mio/dns/transport"
	"mio/route/rule"
)

func (s *Server) startDNS() error {
	cfg := s.cfg.DNS.Listener
	if !cfg.Enabled {
		return nil
	}
	h := s.resolver.Handler(func() *rule.Table { return s.current.Load().table })
	slots := make(chan struct{}, s.cfg.Limits.Handshakes)
	for _, network := range cfg.Network {
		srv, err := transport.Listen(s.ctx, network, cfg.Listen, slots, h)
		if err != nil {
			return err
		}
		s.dns = append(s.dns, srv)
		s.workers.Go(func() { s.fail(srv.Wait()) })
	}
	return nil
}
