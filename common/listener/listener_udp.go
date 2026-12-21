package listener

import (
	"context"
	"net"
	"net/netip"

	"mio/adapter"
)

func ListenUDP(bind string) (*Port, error) {
	local, err := net.ResolveUDPAddr("udp", bind)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp", local)
	if err != nil {
		return nil, err
	}
	return &Port{Conn: pc, done: make(chan struct{})}, nil
}

func (p *Port) Serve(current func() *adapter.Server, parent func(*adapter.Server) context.Context, fail func(error)) {
	var err error
	if p.Listener != nil {
		err = p.Listener.Serve()
	} else {
		data := make([]byte, 65536)
		var service *adapter.Server
		var handle adapter.PacketHandler
		for {
			var count int
			var src netip.AddrPort
			count, src, err = p.Conn.ReadFromUDPAddrPort(data)
			if err != nil {
				break
			}
			next := current()
			if next == nil || next.Packet == nil {
				break
			}
			if next != service {
				service = next
				ctx := parent(service)
				handle = service.Packet(ctx, p.Conn)
			}
			handle(src, data[:count])
		}
	}
	select {
	case <-p.done:
		return
	default:
		fail(err)
	}
}
