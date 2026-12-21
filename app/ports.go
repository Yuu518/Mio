package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"time"

	"mio/adapter/sip003"
	"mio/bittorrent"
	"mio/logging"
	"mio/protocol"
	"mio/relay"
)

type port struct {
	pc       *net.UDPConn
	listener protocol.Listener
	done     chan struct{}
	once     sync.Once
}

func (p *port) close() {
	p.once.Do(func() {
		close(p.done)
		if p.listener != nil {
			p.listener.Close()
		} else {
			p.pc.Close()
		}
	})
}

func (s *Server) certificate(addr string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		n := s.current.Load().nodes[addr]
		if n == nil || n.tls == nil {
			return nil, net.ErrClosed
		}
		return &n.tls.Certificates[0], nil
	}
}

func (s *Server) host(addr string, service *protocol.Server) protocol.Host {
	parent := context.WithValue(s.ctx, packetKey{}, packetOrigin{s, addr, service})
	return protocol.Host{Context: parent, Packet: handlePacket, Stream: func(ctx context.Context, id int64, ip netip.Addr, c net.Conn, dst protocol.Destination) error {
		f, err := s.begin(ctx, addr, ip, id, "", service, "tcp")
		if err != nil {
			return err
		}
		return f.relay(c, dst)
	},
		Idle: s.cfg.Timeouts.UDP,
		ECH: func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			n := s.current.Load().nodes[addr]
			if n == nil || n.tls == nil {
				return nil, net.ErrClosed
			}
			if len(n.tls.EncryptedClientHelloKeys) == 0 {
				return []tls.EncryptedClientHelloKey{}, nil
			}
			return n.tls.EncryptedClientHelloKeys, nil
		},
		Certificate: s.certificate(addr),
		Current: func() *protocol.Server {
			n := s.current.Load().nodes[addr]
			if n == nil || !n.expires.IsZero() && !time.Now().Before(n.expires) {
				return nil
			}
			return n.serve
		},
		Authenticate: func(password string) string {
			n := s.current.Load().nodes[addr]
			if n == nil || n.serve.Authenticate == nil || !n.expires.IsZero() && !time.Now().Before(n.expires) {
				return ""
			}
			id := n.serve.Authenticate(password)
			u := n.users.Get(id)
			if u == nil {
				if logging.DebugEnabled() {
					logging.NextID().Debug("auth.failed", slog.String("inbound", n.display), slog.String("reason", "invalid_credentials"))
				}
				return ""
			}
			return strconv.FormatInt(id, 10) + "/" + u.token
		},
		TCP: func(identity string, ip netip.Addr, address string) (net.Conn, error) {
			dst, err := target(address)
			if err != nil {
				return nil, err
			}
			f, err := s.authenticated(addr, identity, ip, "tcp")
			if err != nil {
				return nil, err
			}
			c, err := f.dial(dst)
			if err != nil {
				f.end()
				return nil, err
			}
			c = relay.Meter(f.ctx, c, f.counter, f.a.owner.bandwidth, s.cfg.Timeouts.Idle, func(total relay.Totals, err error) {
				if logging.DebugEnabled() {
					f.log.closed("tcp", total.Upload, total.Download, logging.Reason(err))
				}
				f.end()
			})
			if s.cfg.Route.BlockBitTorrent {
				c = bittorrent.GuardWrites(c)
			}
			return c, nil
		},
		UDP: func(identity string, ip netip.Addr, local protocol.Datagrams) error {
			a, err := s.openUDP(addr, identity, ip, local)
			if err != nil {
				return err
			}
			a.forwardRequests()
			return a.Close()
		},
	}
}

func (s *Server) openUDP(addr, identity string, ip netip.Addr, local protocol.Datagrams) (*association, error) {
	f, err := s.authenticated(addr, identity, ip, "udp")
	if err != nil {
		return nil, err
	}
	return newAssociation(f, local), nil
}

func (n *node) needsTCP() bool {
	return n != nil && n.serve.TCP != nil && (n.serve.Packet == nil || n.tcp || n.protocol == "snell")
}
func (n *node) needsUDP() bool {
	return n != nil && (n.serve.Listen != nil || n.serve.Packet != nil && n.udp)
}

func (s *Server) bind(next *plan) (map[string]net.Listener, map[string]*port, error) {
	tcp := map[string]net.Listener{}
	udp := map[string]*port{}
	sockets := map[string]string{}
	rollback := func(err error) (map[string]net.Listener, map[string]*port, error) {
		for _, l := range tcp {
			l.Close()
		}
		for _, p := range udp {
			p.close()
		}
		return nil, nil, err
	}
	for addr, n := range next.nodes {
		if path := n.unix; path != "" {
			if _, ok := sockets[path]; ok {
				return rollback(fmt.Errorf("Unix socket %s already used", path))
			}
			sockets[path] = addr
			if s.listeners[path] == nil {
				ln, err := net.Listen("unix", path)
				if err != nil {
					return rollback(err)
				}
				tcp[path] = ln
			}
			if addr == path {
				continue
			}
		}
		ln := s.listeners[addr]
		if n.needsTCP() && ln != nil {
			old := s.current.Load().nodes[addr]
			if !reflect.DeepEqual(old.plugin, n.plugin) {
				return rollback(errors.New("changing a Shadowsocks plugin requires restart"))
			}
			before := old.transportLayer
			if (before.Listener() || n.transportLayer.Listener()) && !before.Same(n.transportLayer) {
				return rollback(errors.New("changing active XHTTP or mKCP transport settings requires restart"))
			}
		}
		if n.needsTCP() && ln == nil {
			var err error
			if n.plugin != nil {
				ln, err = sip003.Listen(s.ctx, addr, *n.plugin)
			} else if n.transportLayer.Listener() {
				ln, err = n.transportLayer.Listen(s.ctx, addr, s.certificate(addr))
			} else {
				ln, err = net.Listen("tcp", addr)
			}
			if err != nil {
				return rollback(err)
			}
			tcp[addr] = ln
		}
		if !n.needsUDP() {
			continue
		}
		if old := s.ports[addr]; old != nil {
			previous := s.current.Load().nodes[addr]
			if previous.protocol != n.protocol || old.listener != nil && previous.wire != n.wire {
				return rollback(errors.New("changing a UDP transport requires a restart"))
			}
			continue
		}
		bind := addr
		if ln != nil {
			bind = ln.Addr().String()
		}
		local, err := net.ResolveUDPAddr("udp", bind)
		if err != nil {
			return rollback(err)
		}
		pc, err := net.ListenUDP("udp", local)
		if err != nil {
			return rollback(err)
		}
		p := &port{pc: pc, done: make(chan struct{})}
		udp[addr] = p
		if n.serve.Listen != nil {
			p.listener, err = n.serve.Listen(pc, s.host(addr, n.serve))
			if err != nil {
				return rollback(err)
			}
		}
	}
	next.sockets = sockets
	return tcp, udp, nil
}

type packetOrigin struct {
	server  *Server
	address string
	service *protocol.Server
}
type packetKey struct{}

func (s *Server) packets(addr string, p *port) {
	var err error
	if p.listener != nil {
		err = p.listener.Serve()
	} else {
		data := make([]byte, 65536)
		var service *protocol.Server
		var handle protocol.PacketHandler
		for {
			var count int
			var src netip.AddrPort
			count, src, err = p.pc.ReadFromUDPAddrPort(data)
			if err != nil {
				break
			}
			n := s.current.Load().nodes[addr]
			if !n.needsUDP() || n.serve.Packet == nil {
				break
			}
			if n.serve != service {
				service = n.serve
				ctx := context.WithValue(s.ctx, packetKey{}, packetOrigin{s, addr, service})
				handle = service.Packet(ctx, p.pc)
			}
			handle(src, data[:count])
		}
	}
	select {
	case <-p.done:
		return
	default:
		s.fail(err)
	}
}
