package mieru

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in, func(u config.User) string { return u.Password })
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, _ protocol.Handle) (*protocol.Server, error) {
	if in.TLS != nil || c.ServerKey != "" {
		return nil, errors.New("invalid Mieru settings")
	}
	ids, keys, err := c.List(nil)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(in.Listen)
	if err != nil || addr.Port() == 0 {
		return nil, errors.New("Mieru requires a fixed port")
	}
	ip, port := addr.Addr().String(), int32(addr.Port())
	transport := pb.TransportProtocol_TCP
	if in.Transport == "udp" {
		transport = pb.TransportProtocol_UDP
	}
	cfg := &pb.ServerConfig{ListenIPAddress: &ip, PortBindings: []*pb.PortBinding{{Port: &port, Protocol: &transport}}}
	users := map[string]int64{}
	for i, id := range ids {
		key := keys[i]
		users[key] = id
		cfg.Users = append(cfg.Users, &pb.User{Name: &key, Password: &key})
	}
	if in.Pattern != "" {
		cfg.TrafficPattern, err = trafficpattern.Decode(in.Pattern)
		if err != nil {
			return nil, errors.New("invalid Mieru traffic pattern")
		}
	}
	settings := &server.ServerConfig{Config: cfg}
	if err = server.NewServer().Store(settings); err != nil {
		return nil, errors.New("invalid Mieru configuration")
	}
	return &protocol.Server{Managed: func(host protocol.Host) (protocol.Listener, error) {
		svc := server.NewServer()
		if err := svc.Store(settings); err != nil {
			return nil, err
		}
		if err := svc.Start(); err != nil {
			svc.Stop()
			return nil, err
		}
		ctx, cancel := context.WithCancel(host.Context)
		return &listener{svc: svc, users: users, host: host, ctx: ctx, cancel: cancel}, nil
	}}, nil
}

type listener struct {
	svc    server.Server
	users  map[string]int64
	host   protocol.Host
	ctx    context.Context
	cancel context.CancelFunc
}

func (l *listener) Close() error { l.cancel(); return l.svc.Stop() }
func (l *listener) Serve() error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, req, err := l.svc.Accept()
		if err != nil {
			if c != nil {
				c.Close()
			}
			if l.ctx.Err() != nil {
				return nil
			}
			if !l.svc.IsRunning() {
				return err
			}
			continue
		}
		wg.Go(func() {
			defer c.Close()
			id := l.users[c.(common.UserContext).UserName()]
			if id <= 0 {
				return
			}
			src := config.Host(c.RemoteAddr())
			dst := req.DstAddr
			if req.Command != 1 && req.Command != 3 {
				return
			}
			if model.WriteSocks5Response(c, 0, model.AddrSpec{IP: net.IPv4zero}) != nil {
				return
			}
			if req.Command == 1 {
				ip, _ := netip.AddrFromSlice(dst.IP)
				l.host.Stream(l.ctx, id, src, c, protocol.Destination{Domain: dst.FQDN, IP: ip.Unmap(), Port: uint16(dst.Port)})
			} else {
				conn := common.NewUDPAssociateWrapper(common.NewPacketOverStreamTunnel(c), common.UDPAssociateReadFromFQDN{})
				l.host.Packet(l.ctx, id, src, packets{conn})
			}
		})
	}
}

type packets struct{ net.PacketConn }

func (p packets) ReadFrom(data []byte) (int, string, error) {
	n, addr, err := p.PacketConn.ReadFrom(data)
	if err != nil {
		return 0, "", err
	}
	return n, addr.String(), nil
}
func (p packets) WriteTo(data []byte, addr string) (int, error) {
	a, err := netip.ParseAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return p.PacketConn.WriteTo(data, net.UDPAddrFromAddrPort(a))
}
