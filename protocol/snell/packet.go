package snell

import (
	"sync"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
	"mio/protocol/singbridge"
)

type packets struct {
	protocol.Datagrams
	cached     *bufio.CachedPacketConn
	reader     N.PacketReadWaiter
	last       M.Socksaddr
	target     string
	writeMu    sync.Mutex
	address    string
	dst        M.Socksaddr
	head, tail int
	reply      *buf.Buffer
}

func packetStream(local protocol.Datagrams) protocol.Datagrams {
	c, ok := singbridge.PacketConnection(local).(*bufio.CachedPacketConn)
	if !ok {
		return local
	}
	w, ok := c.PacketConn.(N.PacketReadWaiter)
	if !ok || w.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return local
	}
	return &packets{Datagrams: local, cached: c, reader: w, head: N.CalculateFrontHeadroom(c.PacketConn), tail: N.CalculateRearHeadroom(c.PacketConn)}
}

func (p *packets) ReadDatagram() (protocol.DatagramBuffer, string, error) {
	var b *buf.Buffer
	var dst M.Socksaddr
	if initial := p.cached.ReadCachedPacket(); initial != nil {
		b, dst = initial.Buffer, initial.Destination
		N.PutPacketBuffer(initial)
	} else {
		var err error
		b, dst, err = p.reader.WaitReadPacket()
		if err != nil {
			return nil, "", err
		}
	}
	if dst != p.last || p.target == "" {
		p.last, p.target = dst, dst.String()
	}
	return b, p.target, nil
}

func (p *packets) WriteTo(data []byte, address string) (int, error) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if len(data) > 2048 {
		return p.Datagrams.WriteTo(data, address)
	}
	if p.reply == nil {
		p.reply = buf.With(make([]byte, p.head+2048+p.tail))
	}
	if address != p.address || address == "" {
		p.address, p.dst = address, M.ParseSocksaddr(address)
	}
	b := p.reply
	b.Reset()
	b.Resize(p.head, 0)
	b.Write(data)
	if err := p.cached.WritePacket(b, p.dst); err != nil {
		return 0, err
	}
	return len(data), nil
}
