package server

import (
	"errors"
	"net"
	"os"
	"time"

	"mio/common/dialer"
	"mio/common/relay"
	logging "mio/log"
	"mio/route"
	"mio/route/rule"
)

func (a *association) allowed(p *peer) bool {
	table := a.a.server.current.Load().routes(a.a.addr)
	return p.Allowed(table)
}

func (a *association) enqueue(address string, data []byte) error {
	queue := a.pending[address]
	if len(queue) >= maxPendingPackets {
		return logging.NewError("udp_limit", "UDP request queue full")
	}
	s := a.a.server
	size := int64(relay.PacketSize(len(data)))
	if s.queued.Add(size) > int64(s.cfg.Limits.Buffers.Queue) {
		s.queued.Add(-size)
		return logging.NewError("udp_limit", "UDP queue budget exhausted")
	}
	b := a.pool.Take(len(data))
	copy(b, data)
	a.pending[address] = append(queue, b)
	return nil
}

func (a *association) open(address string, data []byte, async bool) (*peer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if async && len(a.pending) > 0 {
		if _, waiting := a.pending[address]; waiting {
			return nil, a.enqueue(address, data)
		}
	}
	p := a.lastPeer
	if p == nil || address != a.lastAddr {
		p = a.peers[address]
	}
	if p != nil {
		if a.allowed(p) {
			a.lastAddr, a.lastPeer = address, p
			a.workers.Add(1)
			p.refs.Add(1)
			return p, nil
		}
		if a.lastPeer == p {
			a.lastAddr, a.lastPeer = "", nil
		}
		p.conn.Close()
		delete(a.peers, address)
	}
	s := a.a.server
	dst, err := route.Target(address)
	if err != nil {
		return nil, err
	}
	log := connectionLog{inbound: a.log.inbound, session: a.log.id, id: logging.NextID(), started: time.Now()}
	query := a.destination(dst)
	if len(a.peers)+a.opening >= maxPeers || async && len(a.pending) >= maxPendingPeers {
		err := logging.NewError("udp_limit", "too many UDP peers")
		log.result(s, query, dialer.Outcome{Stage: "admission"}, err)
		return nil, err
	}
	if async {
		if err := a.enqueue(address, data); err != nil {
			return nil, err
		}
		a.opening++
		a.workers.Go(func() { a.openPending(address, query, log) })
		return nil, nil
	}
	a.workers.Add(1)
	p, err = a.dialPeer(query, log)
	if err != nil {
		a.workers.Done()
		return nil, err
	}
	a.addPeer(address, p)
	return p, nil
}

func (a *association) openPending(address string, query rule.Query, log connectionLog) {
	p, err := a.dialPeer(query, log)
	a.mu.Lock()
	a.opening--
	if err == nil {
		if a.ctx.Err() != nil {
			p.conn.Close()
			err = net.ErrClosed
		} else {
			a.addPeer(address, p)
			defer p.release()
		}
	}
	for {
		queue := a.pending[address]
		if err != nil || len(queue) == 0 {
			delete(a.pending, address)
			a.mu.Unlock()
			for _, data := range queue {
				a.recycle(data)
			}
			return
		}
		data := queue[0]
		queue[0] = nil
		a.pending[address] = queue[1:]
		a.mu.Unlock()
		_, err = a.send(p, data)
		a.recycle(data)
		a.mu.Lock()
	}
}

func (a *association) dialPeer(query rule.Query, log connectionLog) (*peer, error) {
	s := a.a.server
	c, out, err := a.connect(query, log)
	if err != nil {
		log.result(s, query, out, err)
		return nil, err
	}
	q := query
	q.IP = c.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	table := s.current.Load().routes(a.a.addr)
	path, err := route.ValidateUDP(a.ctx, table, q, c, &out)
	if err != nil {
		if err == dialer.ErrRejected {
			log.result(s, query, out, err)
		}
		return nil, err
	}
	log.result(s, query, out, nil)
	p := &peer{log: log, conn: c, PacketRoute: path}
	return p, nil
}

func (a *association) addPeer(address string, p *peer) {
	p.refs.Store(2)
	a.peers[address] = p
	a.lastAddr, a.lastPeer = address, p
	a.workers.Go(func() { a.receive(address, p) })
}

func (a *association) touch(p *peer) {
	now := time.Now()
	if p != nil && p.Proxy.Name == "" {
		p.active.Store(int64(now.Sub(p.log.started)))
	}
	a.active.Store(int64(now.Sub(a.started)))
}

func (a *association) receive(key string, p *peer) {
	defer p.release()
	s := a.a.server
	defer func() {
		p.conn.Close()
		a.mu.Lock()
		if a.peers[key] == p {
			delete(a.peers, key)
		}
		if a.lastPeer == p {
			a.lastAddr, a.lastPeer = "", nil
		}
		a.mu.Unlock()
	}()
	buf := make([]byte, 65536)
	from := p.conn.RemoteAddr().String()
	p.conn.SetReadDeadline(time.Now().Add(a.idle))
	for {
		n, err := p.conn.Read(buf)
		if err != nil && p.Proxy.Name == "" && errors.Is(err, os.ErrDeadlineExceeded) {
			deadline := p.log.started.Add(time.Duration(p.active.Load()) + a.idle)
			if a.ctx.Err() == nil && time.Now().Before(deadline) && p.conn.SetReadDeadline(deadline) == nil {
				continue
			}
		}
		if err != nil || a.ctx.Err() != nil || !a.allowed(p) {
			switch {
			case a.ctx.Err() != nil:
				p.reason = "cancelled"
			case err != nil:
				p.reason = logging.Reason(err)
			default:
				p.reason = "route_changed"
			}
			return
		}
		a.touch(p)
		if p.Proxy.Name != "" {
			p.conn.SetReadDeadline(time.Now().Add(a.idle))
		}
		if a.responses != nil && len(a.responses) == cap(a.responses) {
			continue
		}
		size := int64(relay.PacketSize(n))
		if s.queued.Add(size) > int64(s.cfg.Limits.Buffers.Queue) {
			s.queued.Add(-size)
			continue
		}
		if a.local != nil {
			err = a.writeResponse(p, from, buf[:n:n])
			s.queued.Add(-size)
			if err == dialer.ErrRejected {
				p.reason = "route_changed"
				return
			}
			if err != nil {
				a.cancel()
				return
			}
			continue
		}
		data := a.pool.Take(n)
		copy(data, buf[:n])
		p.refs.Add(1)
		select {
		case a.responses <- datagram{peer: p, from: from, data: data}:
		default:
			p.release()
			a.recycle(data)
		}
	}
}
