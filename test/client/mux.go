package testclient

import (
	"context"
	"net"
	"net/netip"

	mux "github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

type streamDialer struct {
	N.Dialer
	conn net.Conn
	key  string
}

func (d streamDialer) DialContext(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	c, err := vless.NewClient(d.key, "", logger.NOP())
	if err != nil {
		return nil, err
	}
	return c.DialConn(d.conn, dst)
}
func Mux(ctx context.Context, raw net.Conn, dst netip.AddrPort, key, kind string) (net.Conn, func(), error) {
	client, err := mux.NewClient(mux.Options{Dialer: streamDialer{conn: raw, key: key}, Logger: logger.NOP(), Protocol: kind, Padding: true, MaxConnections: 1})
	if err != nil {
		return nil, nil, err
	}
	c, err := client.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(dst))
	return c, func() { client.Close() }, err
}
func UOT(ctx context.Context, raw net.Conn, dst netip.AddrPort, key string) (net.Conn, error) {
	d := streamDialer{conn: raw, key: key}
	c, err := d.DialContext(ctx, "tcp", uot.RequestDestination(2))
	if err != nil {
		return nil, err
	}
	req := uot.Request{IsConnect: true, Destination: M.SocksaddrFromNetIP(dst)}
	if err = uot.WriteRequest(c, req); err != nil {
		return nil, err
	}
	return uot.NewConn(c, req), nil
}
