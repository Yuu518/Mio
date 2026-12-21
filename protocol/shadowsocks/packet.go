package shadowsocks

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
	"mio/protocol/singbridge"
)

type packetBuffer interface {
	protocol.Buffer
	RawCap() int
}

type input struct {
	data   packetBuffer
	target string
}

type inbox struct {
	packets chan input
	queued  atomic.Int64
}

func newInbox() inbox {
	return inbox{packets: make(chan input, 128)}
}

func (q *inbox) reserve(size int) bool {
	if len(q.packets) == cap(q.packets) || q.queued.Load()+int64(size) > 256<<10 {
		return false
	}
	q.queued.Add(int64(size))
	return true
}

type queue struct {
	inbox
	Datagrams  protocol.Datagrams
	close      func()
	writeMu    sync.Mutex
	reply      *buf.Buffer
	head, tail int
	address    string
	dst        M.Socksaddr
}

func (q *queue) Close() error { q.close(); return nil }
func (q *queue) WriteTo(data []byte, address string) (int, error) {
	c := singbridge.PacketConnection(q.Datagrams)
	if c == nil {
		return q.Datagrams.WriteTo(data, address)
	}
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	if q.reply == nil {
		q.head = N.CalculateFrontHeadroom(c)
		q.tail = N.CalculateRearHeadroom(c)
		q.reply = buf.With(make([]byte, 4096))
	}
	b := q.reply
	b.Reset()
	if len(data)+q.head+q.tail > b.Cap() {
		return q.Datagrams.WriteTo(data, address)
	}
	if address != q.address || address == "" {
		q.address, q.dst = address, M.ParseSocksaddr(address)
	}
	if q.dst.Port == 53 {
		clear(b.To(q.head))
	}
	b.Resize(q.head, 0)
	b.Write(data)
	if err := c.WritePacket(b, q.dst); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (q *inbox) ReadDatagram() (protocol.DatagramBuffer, string, error) {
	v, ok := <-q.packets
	if !ok {
		return nil, "", net.ErrClosed
	}
	q.queued.Add(-int64(v.data.RawCap()))
	return v.data, v.target, nil
}
func (q *inbox) ReadFrom(p []byte) (int, string, error) {
	b, target, err := q.ReadDatagram()
	if err != nil {
		return 0, "", err
	}
	defer b.Release()
	if len(b.Bytes()) > len(p) {
		return 0, "", io.ErrShortBuffer
	}
	return copy(p, b.Bytes()), target, nil
}

func (q *inbox) drain() {
	for pkt := range q.packets {
		q.queued.Add(-int64(pkt.data.RawCap()))
		pkt.data.Release()
	}
}

func (q *queue) read() {
	defer close(q.packets)
	if w := singbridge.PacketWaiter(q.Datagrams); w != nil {
		q.readPackets(w)
		return
	}
	data := make([]byte, 65536)
	for {
		n, addr, err := q.Datagrams.ReadFrom(data)
		if err != nil {
			return
		}
		if q.reserve(n) {
			b := buf.NewSize(n)
			b.Write(data[:n])
			q.packets <- input{b, addr}
		}
	}
}

func (q *queue) readPackets(w N.PacketReadWaiter) {
	var previous M.Socksaddr
	var target string
	for {
		b, addr, err := w.WaitReadPacket()
		if err != nil {
			return
		}
		if !q.reserve(b.RawCap()) {
			b.Release()
			continue
		}
		if addr != previous || target == "" {
			previous, target = addr, addr.String()
		}
		q.packets <- input{b, target}
	}
}

type dispatcher struct {
	gate    sync.Mutex
	service N.UDPHandler
	single  int64
}
type parentKey struct{}

func (d *dispatcher) handler(h protocol.Handle) singbridge.Handler {
	handle := h.Packet
	h.Packet = func(ctx context.Context, id int64, src netip.Addr, local protocol.Datagrams) error {
		parent, ok := ctx.Value(parentKey{}).(context.Context)
		if !ok {
			return handle(ctx, id, src, local)
		}
		q := &queue{Datagrams: local, inbox: newInbox()}
		q.close = sync.OnceFunc(func() {
			d.gate.Lock()
			local.Close()
			d.gate.Unlock()
		})
		go q.read()
		defer func() {
			q.Close()
			q.drain()
		}()
		return handle(parent, id, src, q)
	}
	return singbridge.Handler{Handle: h}
}

func (d *dispatcher) packet(ctx context.Context, pc net.PacketConn) protocol.PacketHandler {
	parent := context.WithValue(context.WithoutCancel(ctx), parentKey{}, ctx)
	if d.single != 0 {
		parent = auth.ContextWithUser(parent, d.single)
	}
	conn := bufio.NewPacketConn(pc)
	return func(src netip.AddrPort, data []byte) error {
		b := buf.NewSize(len(data))
		b.Write(data)
		d.gate.Lock()
		if ctx.Err() != nil {
			d.gate.Unlock()
			b.Release()
			return net.ErrClosed
		}
		err := d.service.NewPacket(parent, conn, b, M.Metadata{Source: M.SocksaddrFromNetIP(src)})
		d.gate.Unlock()
		if err != nil {
			b.Release()
		}
		return err
	}
}
