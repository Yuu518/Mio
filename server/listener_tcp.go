package server

import (
	"context"
	"net"
	"net/netip"
	"time"

	logging "mio/log"
	"mio/option"
)

func (s *Server) accept(listen string, ln net.Listener) {
	_, unix := ln.(*net.UnixListener)
	for {
		raw, err := ln.Accept()
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Temporary() {
				select {
				case <-s.ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			s.fail(err)
			return
		}
		s.mu.Lock()
		current := s.current.Load()
		addr := listen
		if unix {
			addr = current.sockets[listen]
		}
		n := current.nodes[addr]
		if !n.needsTCP() || s.ctx.Err() != nil || len(s.active) >= s.cfg.Limits.Connections || s.handshakes >= s.cfg.Limits.Handshakes {
			s.mu.Unlock()
			raw.Close()
			continue
		}
		ctx, cancel := context.WithCancel(s.ctx)
		a := &session{server: s, raw: raw, addr: addr, cancel: cancel, logID: logging.NextID(), accepted: time.Now()}
		if unix {
			a.source = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else {
			a.source = option.Host(raw.RemoteAddr())
		}
		s.active[a] = true
		s.handshakes++
		s.mu.Unlock()
		s.workers.Go(func() { a.process(context.WithValue(ctx, sessionKey{}, a), n) })
	}
}
