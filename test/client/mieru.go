package testclient

import (
	"net"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

func (e *Endpoint) newMieruClient() (mieruclient.Client, error) {
	mc := mieruclient.NewClient()
	ip := e.opts.Proxy.Addr().Unmap().String()
	port := int32(e.opts.Proxy.Port())
	name := "bench"
	username, password := e.opts.Username, e.opts.Password
	proto := pb.TransportProtocol_TCP
	if e.resolved.Transport == "udp" {
		proto = pb.TransportProtocol_UDP
	}
	profile := &pb.ClientProfile{
		ProfileName: &name,
		User:        &pb.User{Name: &username, Password: &password},
		Servers: []*pb.ServerEndpoint{{
			IpAddress:    &ip,
			PortBindings: []*pb.PortBinding{{Port: &port, Protocol: &proto}},
		}},
	}
	d := &net.Dialer{Timeout: e.timeout, LocalAddr: &net.TCPAddr{IP: e.resolved.LocalIP.AsSlice()}}
	if err := mc.Store(&mieruclient.ClientConfig{Profile: profile, Dialer: d}); err != nil {
		return nil, err
	}
	if err := mc.Start(); err != nil {
		return nil, err
	}
	return mc, nil
}
