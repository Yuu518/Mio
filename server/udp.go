package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/adapter"
	"mio/common/bittorrent"
	"mio/common/dialer"
	"mio/common/relay"
	logging "mio/log"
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
	route.PacketRoute
	active atomic.Int64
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
	local     adapter.Datagrams
	responses chan datagram
	pool      *relay.PacketPool
	once      sync.Once
	workers   sync.WaitGroup
	idle      time.Duration
	started   time.Time
	active    atomic.Int64
	timer     *time.Timer
}

func newAssociation(f *flow, local adapter.Datagrams) *association {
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
	if reader, ok := a.local.(adapter.DatagramReader); ok {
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
	if p.Proxy.Name == "" {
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

func handlePacket(ctx context.Context, id int64, ip netip.Addr, local adapter.Datagrams) error {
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
