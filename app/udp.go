package app

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/bittorrent"
	"mio/config"
	"mio/dialer"
	"mio/logging"
	"mio/protocol"
	"mio/relay"
	"mio/route"
)

type datagram struct {
	peer *peer
	from string
	data []byte
}
type peer struct {
	log              connectionLog
	refs             atomic.Int64
	upload, download atomic.Uint64
	reason           string
	conn             net.Conn
	query            route.Query
	bind             netip.Addr
	proxy            config.Outbound
}

func (p *peer) release() {
	if p != nil && p.refs.Add(-1) == 0 && logging.DebugEnabled() {
		p.log.closed("udp", p.upload.Load(), p.download.Load(), p.reason)
	}
}

type association struct {
	*flow
	mu        sync.Mutex
	peers     map[string]*peer
	responses chan datagram
	pool      *relay.PacketPool
	once      sync.Once
	workers   sync.WaitGroup
	idle      time.Duration
	timer     *time.Timer
}

func newAssociation(f *flow) *association {
	a := &association{flow: f, peers: map[string]*peer{}, responses: make(chan datagram, 8), idle: f.a.server.cfg.Timeouts.UDP}
	a.pool = f.a.server.buffers.Packets()
	a.timer = time.AfterFunc(a.idle, f.cancel)
	context.AfterFunc(f.ctx, func() { a.Close() })
	return a
}

func (a *association) Close() error {
	a.once.Do(func() {
		a.cancel()
		a.mu.Lock()
		for _, p := range a.peers {
			p.conn.Close()
		}
		a.mu.Unlock()
		a.workers.Wait()
		a.timer.Stop()
		close(a.responses)
		for pkt := range a.responses {
			a.recycle(pkt.data)
			pkt.peer.release()
		}
		a.end()
	})
	return nil
}

func (a *association) recycle(data []byte) {
	a.a.server.queued.Add(-int64(cap(data)))
	a.pool.Put(data)
}

func (a *association) enter() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return false
	}
	a.workers.Add(1)
	return true
}

func (a *association) nextResponse(size int) (datagram, error) {
	select {
	case <-a.ctx.Done():
		return datagram{}, net.ErrClosed
	case pkt, ok := <-a.responses:
		if !ok {
			return datagram{}, net.ErrClosed
		}
		if len(pkt.data) > size {
			a.recycle(pkt.data)
			pkt.peer.release()
			return datagram{}, io.ErrShortBuffer
		}
		if err := a.a.owner.bandwidth.Wait(a.ctx, false, len(pkt.data)); err != nil {
			a.recycle(pkt.data)
			pkt.peer.release()
			return datagram{}, err
		}
		a.counter.Download.Add(uint64(len(pkt.data)))
		return pkt, nil
	}
}

func (a *association) ReadFrom(buf []byte) (int, string, error) {
	if !a.enter() {
		return 0, "", net.ErrClosed
	}
	defer a.workers.Done()
	pkt, err := a.nextResponse(len(buf))
	if err != nil {
		return 0, "", err
	}
	defer a.recycle(pkt.data)
	defer pkt.peer.release()
	n := copy(buf, pkt.data)
	if pkt.peer != nil {
		pkt.peer.download.Add(uint64(n))
	}
	return n, pkt.from, nil
}

func (a *association) forwardResponses(dst protocol.Datagrams) {
	if !a.enter() {
		return
	}
	defer a.workers.Done()
	for a.ctx.Err() == nil {
		pkt, err := a.nextResponse(65536)
		if err != nil {
			return
		}
		size := len(pkt.data)
		n, err := dst.WriteTo(pkt.data[:size:size], pkt.from)
		if pkt.peer != nil && n > 0 {
			pkt.peer.download.Add(uint64(n))
		}
		a.recycle(pkt.data)
		pkt.peer.release()
		if err != nil || n != size {
			return
		}
	}
}

func (a *association) forwardRequests(src protocol.Datagrams) {
	if reader, ok := src.(protocol.DatagramReader); ok {
		for a.ctx.Err() == nil {
			b, addr, err := reader.ReadDatagram()
			if err != nil {
				return
			}
			if a.ctx.Err() == nil {
				a.WriteTo(b.Bytes(), addr)
			}
			b.Release()
		}
		return
	}
	data := make([]byte, 65536)
	for a.ctx.Err() == nil {
		n, addr, err := src.ReadFrom(data)
		if err != nil || a.ctx.Err() != nil {
			return
		}
		a.WriteTo(data[:n], addr)
	}
}

func (a *association) allowed(p *peer) bool {
	plan := a.a.server.current.Load()
	table := plan.routes(a.a.addr)
	decision := table.Decide(p.query)
	return decision != "reject" && table.Bind(decision) == p.bind && table.Proxy(decision) == p.proxy
}

func (a *association) open(address string) (*peer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if p := a.peers[address]; p != nil {
		if a.allowed(p) {
			p.refs.Add(1)
			return p, nil
		}
		p.conn.Close()
		delete(a.peers, address)
	}
	s := a.a.server
	dst, err := target(address)
	if err != nil {
		return nil, err
	}
	log := connectionLog{inbound: a.log.inbound, session: a.log.id, id: logging.NextID(), started: time.Now()}
	query := a.destination(dst)
	if len(a.peers) >= 32 {
		err := logging.NewError("udp_limit", "too many UDP peers")
		log.result(s, query, dialer.Outcome{Stage: "admission"}, err)
		return nil, err
	}
	c, out, err := a.connect(query, log)
	if err != nil {
		log.result(s, query, out, err)
		return nil, err
	}
	q := query
	q.IP = c.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	table := s.current.Load().routes(a.a.addr)
	out.Decision = table.Decision(q)
	decision := out.Action
	bind := table.Bind(decision)
	var proxy config.Outbound
	if packet, ok := c.(*dialer.ProxyPacket); ok {
		proxy = packet.Outbound
	}
	if a.ctx.Err() != nil || decision == "reject" || table.Proxy(decision) != proxy || bind.IsValid() && bind != config.Host(c.LocalAddr()) {
		c.Close()
		if a.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		out.Stage = "route"
		out.Action = "reject"
		log.result(s, query, out, dialer.ErrRejected)
		return nil, dialer.ErrRejected
	}
	log.result(s, query, out, nil)
	p := &peer{log: log, conn: c, query: q, bind: bind, proxy: proxy}
	p.refs.Store(2)
	a.peers[address] = p
	a.workers.Go(func() { a.receive(address, p) })
	return p, nil
}

func (a *association) WriteTo(buf []byte, address string) (int, error) {
	if !a.enter() {
		return 0, net.ErrClosed
	}
	defer a.workers.Done()
	if len(buf) > 65507 {
		return 0, io.ErrShortBuffer
	}
	if a.a.server.current.Load().blockBitTorrent && bittorrent.Packet(buf) {
		return 0, dialer.ErrRejected
	}
	p, err := a.open(address)
	if err != nil {
		return 0, err
	}
	defer p.release()
	if err = a.a.owner.bandwidth.Wait(a.ctx, true, len(buf)); err != nil {
		return 0, err
	}
	if !a.allowed(p) {
		return 0, dialer.ErrRejected
	}
	p.conn.SetDeadline(time.Now().Add(a.idle))
	n, err := p.conn.Write(buf)
	if err == nil {
		a.timer.Reset(a.idle)
		a.counter.Upload.Add(uint64(n))
		p.upload.Add(uint64(n))
	}
	return n, err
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
		a.mu.Unlock()
	}()
	buf := make([]byte, 65536)
	from := p.conn.RemoteAddr().String()
	for {
		p.conn.SetReadDeadline(time.Now().Add(a.idle))
		n, err := p.conn.Read(buf)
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
		a.timer.Reset(a.idle)
		if len(a.responses) == cap(a.responses) {
			continue
		}
		size := int64(relay.PacketSize(n))
		if s.queued.Add(size) > int64(s.cfg.Limits.Buffers.Queue) {
			s.queued.Add(-size)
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

func handlePacket(ctx context.Context, id int64, ip netip.Addr, local protocol.Datagrams) error {
	var origin packetOrigin
	if a, ok := ctx.Value(sessionKey{}).(*session); ok {
		origin = packetOrigin{server: a.server, address: a.addr}
		ip = a.source
	} else {
		var ok bool
		origin, ok = ctx.Value(packetKey{}).(packetOrigin)
		if !ok {
			return net.ErrClosed
		}
	}
	f, err := origin.server.begin(ctx, origin.address, ip, id, "", origin.service, "udp")
	if err != nil {
		return err
	}
	remote := newAssociation(f)
	closeLocal := sync.OnceFunc(func() { local.Close() })
	stop := context.AfterFunc(f.ctx, closeLocal)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer f.cancel()
		remote.forwardResponses(local)
	}()
	remote.forwardRequests(local)
	f.cancel()
	closeLocal()
	<-done
	return remote.Close()
}
