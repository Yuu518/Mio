package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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
	table            *route.Table
	bind             netip.Addr
	proxy            config.Outbound
	active           atomic.Int64
}

func (p *peer) release() {
	if p != nil && p.refs.Add(-1) == 0 && logging.DebugEnabled() {
		p.log.closed("udp", p.upload.Load(), p.download.Load(), p.reason)
	}
}

const (
	maxPeers          = 32
	maxPendingPeers   = 8
	maxPendingPackets = 64
)

type association struct {
	*flow
	mu        sync.Mutex
	peers     map[string]*peer
	lastAddr  string
	lastPeer  *peer
	pending   map[string][][]byte
	opening   int
	writeMu   sync.Mutex
	local     protocol.Datagrams
	responses chan datagram
	pool      *relay.PacketPool
	once      sync.Once
	workers   sync.WaitGroup
	idle      time.Duration
	started   time.Time
	active    atomic.Int64
	timer     *time.Timer
}

func newAssociation(f *flow, local protocol.Datagrams) *association {
	a := &association{flow: f, peers: map[string]*peer{}, local: local, idle: f.a.server.cfg.Timeouts.UDP, started: time.Now()}
	if local == nil {
		a.responses = make(chan datagram, 64)
	} else if f.query.Protocol == "snell" {
		a.pending = make(map[string][][]byte)
	}
	if local == nil || a.pending != nil {
		a.pool = f.a.server.buffers.Packets()
	}
	a.mu.Lock()
	a.timer = time.AfterFunc(a.idle, a.expire)
	a.mu.Unlock()
	context.AfterFunc(f.ctx, func() { a.Close() })
	return a
}

func (a *association) expire() {
	if a.ctx.Err() != nil {
		return
	}
	remaining := time.Duration(a.active.Load()) + a.idle - time.Since(a.started)
	if remaining <= 0 {
		a.cancel()
		return
	}
	a.mu.Lock()
	if a.ctx.Err() == nil {
		a.timer.Reset(remaining)
	}
	a.mu.Unlock()
}

func (a *association) Close() error {
	a.once.Do(func() {
		a.cancel()
		if a.local != nil {
			a.local.Close()
		}
		a.mu.Lock()
		a.lastAddr, a.lastPeer = "", nil
		for _, p := range a.peers {
			p.conn.Close()
		}
		a.mu.Unlock()
		a.workers.Wait()
		a.timer.Stop()
		if a.responses != nil {
			close(a.responses)
			for pkt := range a.responses {
				a.recycle(pkt.data)
				pkt.peer.release()
			}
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

func (a *association) acceptResponse(p *peer, size int) error {
	if err := a.a.owner.bandwidth.Wait(a.ctx, false, size); err != nil {
		return err
	}
	if a.ctx.Err() != nil {
		return net.ErrClosed
	}
	if p != nil && !a.allowed(p) {
		return dialer.ErrRejected
	}
	a.counter.Download.Add(uint64(size))
	return nil
}

func (a *association) ReadFrom(buf []byte) (int, string, error) {
	if !a.enter() {
		return 0, "", net.ErrClosed
	}
	defer a.workers.Done()
	for {
		select {
		case <-a.ctx.Done():
			return 0, "", net.ErrClosed
		case pkt := <-a.responses:
			n, from, err := a.readResponse(pkt, buf)
			if err != dialer.ErrRejected {
				return n, from, err
			}
		}
	}
}

func (a *association) readResponse(pkt datagram, buf []byte) (int, string, error) {
	defer a.recycle(pkt.data)
	defer pkt.peer.release()
	if len(pkt.data) > len(buf) {
		return 0, "", io.ErrShortBuffer
	}
	if err := a.acceptResponse(pkt.peer, len(pkt.data)); err != nil {
		return 0, "", err
	}
	n := copy(buf, pkt.data)
	if pkt.peer != nil {
		pkt.peer.download.Add(uint64(n))
	}
	return n, pkt.from, nil
}

func (a *association) writeResponse(p *peer, from string, data []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if err := a.acceptResponse(p, len(data)); err != nil {
		return err
	}
	n, err := a.local.WriteTo(data, from)
	if n > 0 {
		p.download.Add(uint64(n))
	}
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (a *association) forwardRequests() {
	if reader, ok := a.local.(protocol.DatagramReader); ok {
		for a.ctx.Err() == nil {
			b, addr, err := reader.ReadDatagram()
			if err != nil {
				return
			}
			if a.ctx.Err() == nil {
				a.writeTo(b.Bytes(), addr, a.pending != nil)
			}
			b.Release()
		}
		return
	}
	data := make([]byte, 65536)
	for a.ctx.Err() == nil {
		n, addr, err := a.local.ReadFrom(data)
		if err != nil || a.ctx.Err() != nil {
			return
		}
		a.writeTo(data[:n], addr, a.pending != nil)
	}
}

func (a *association) allowed(p *peer) bool {
	table := a.a.server.current.Load().routes(a.a.addr)
	if p.table != nil && p.table == table {
		return true
	}
	decision := table.Decide(p.query)
	return decision != "reject" && table.Bind(decision) == p.bind && table.Proxy(decision) == p.proxy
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
	dst, err := target(address)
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

func (a *association) openPending(address string, query route.Query, log connectionLog) {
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

func (a *association) dialPeer(query route.Query, log connectionLog) (*peer, error) {
	s := a.a.server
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
	if !table.Dynamic() {
		p.table = table
	}
	return p, nil
}

func (a *association) addPeer(address string, p *peer) {
	p.refs.Store(2)
	a.peers[address] = p
	a.lastAddr, a.lastPeer = address, p
	a.workers.Go(func() { a.receive(address, p) })
}

func (a *association) WriteTo(buf []byte, address string) (int, error) {
	return a.writeTo(buf, address, false)
}

func (a *association) writeTo(buf []byte, address string, async bool) (int, error) {
	if a.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if len(buf) > 65507 {
		return 0, io.ErrShortBuffer
	}
	if a.a.server.cfg.Route.BlockBitTorrent && bittorrent.Packet(buf) {
		return 0, dialer.ErrRejected
	}
	p, err := a.open(address, buf, async)
	if err != nil {
		return 0, err
	}
	if p == nil {
		return len(buf), nil
	}
	defer a.workers.Done()
	defer p.release()
	return a.send(p, buf)
}

func (a *association) send(p *peer, buf []byte) (int, error) {
	if err := a.a.owner.bandwidth.Wait(a.ctx, true, len(buf)); err != nil {
		return 0, err
	}
	if a.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if !a.allowed(p) {
		return 0, dialer.ErrRejected
	}
	now := time.Now()
	if p.proxy.Name == "" {
		p.conn.SetWriteDeadline(now.Add(a.idle))
	} else {
		p.conn.SetDeadline(now.Add(a.idle))
	}
	n, err := p.conn.Write(buf)
	if err == nil {
		a.touch(p)
		a.counter.Upload.Add(uint64(n))
		p.upload.Add(uint64(n))
	}
	return n, err
}

func (a *association) touch(p *peer) {
	now := time.Now()
	if p != nil && p.proxy.Name == "" {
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
		if err != nil && p.proxy.Name == "" && errors.Is(err, os.ErrDeadlineExceeded) {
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
		if p.proxy.Name != "" {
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
	remote := newAssociation(f, local)
	remote.forwardRequests()
	return remote.Close()
}
