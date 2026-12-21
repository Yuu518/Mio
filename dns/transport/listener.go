package transport

import (
	"context"
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

type Listener struct {
	server *dns.Server
	done   chan error
	Addr   net.Addr
}

type Handler func(context.Context, *Message, netip.Addr) (*Message, error)

func Listen(ctx context.Context, network, addr string, slots chan struct{}, handle Handler) (*Listener, error) {
	ready := make(chan struct{})
	server := &dns.Server{Net: network, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		fail := func(code int) { w.WriteMsg(new(dns.Msg).SetRcode(q, code)) }
		if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
			fail(dns.RcodeFormatError)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			fail(dns.RcodeServerFailure)
			return
		}
		source, _ := netip.ParseAddrPort(w.RemoteAddr().String())
		answer, err := handle(ctx, &Message{q}, source.Addr().Unmap())
		if err != nil {
			fail(dns.RcodeServerFailure)
			return
		}
		if answer == nil {
			fail(dns.RcodeNameError)
			return
		}
		reply := answer.msg
		if network == "udp" {
			size := 512
			if edns := q.IsEdns0(); edns != nil {
				size = min(max(512, int(edns.UDPSize())), 4096)
			}
			reply.Truncate(size)
		}
		w.WriteMsg(reply)
	})}
	l := &Listener{server: server, done: make(chan error, 1)}
	if network == "udp" {
		c, err := net.ListenPacket(network, addr)
		if err != nil {
			return nil, err
		}
		server.PacketConn = c
		l.Addr = c.LocalAddr()
	} else {
		c, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		server.Listener = c
		l.Addr = c.Addr()
	}
	go func() { l.done <- server.ActivateAndServe() }()
	select {
	case <-ready:
		return l, nil
	case err := <-l.done:
		if server.Listener != nil {
			server.Listener.Close()
		}
		if server.PacketConn != nil {
			server.PacketConn.Close()
		}
		if err == nil {
			err = net.ErrClosed
		}
		return nil, err
	}
}
func (l *Listener) Wait() error                               { return <-l.done }
func (l *Listener) ShutdownContext(ctx context.Context) error { return l.server.ShutdownContext(ctx) }
