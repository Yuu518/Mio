package testclient

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func (e *Endpoint) socksUDPAssociate(control net.Conn) (net.PacketConn, func(), error) {
	bindHint := M.Socksaddr{Addr: netip.IPv4Unspecified(), Port: 0}
	if e.resolved.LocalIP.Is6() {
		bindHint.Addr = netip.IPv6Unspecified()
	}
	resp, err := socks.ClientHandshake5(control, socks5.CommandUDPAssociate, bindHint, e.opts.Username, e.opts.Password)
	if err != nil {
		return nil, nil, err
	}
	_ = control.SetDeadline(time.Time{})
	relayIP := resp.Bind.Addr.Unmap()
	if !relayIP.IsValid() || relayIP.IsUnspecified() {
		relayIP = e.opts.Proxy.Addr().Unmap()
	}
	if !relayIP.IsLoopback() || resp.Bind.Port == 0 {
		return nil, nil, fmt.Errorf("SOCKS5 UDP relay bind %s:%d is not a valid loopback endpoint", relayIP, resp.Bind.Port)
	}
	network := "udp4"
	if relayIP.Is6() {
		network = "udp6"
	}
	udpConn, err := net.DialUDP(network, &net.UDPAddr{IP: e.resolved.LocalIP.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(relayIP, resp.Bind.Port)))
	if err != nil {
		return nil, nil, err
	}
	assoc := socks.NewAssociatePacketConn(udpConn, M.SocksaddrFrom(relayIP, resp.Bind.Port), control)
	return assoc, func() { assoc.Close(); udpConn.Close() }, nil
}
