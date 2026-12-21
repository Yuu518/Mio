package testclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/coder/websocket"
	"github.com/enfein/mieru/v3/apis/client"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/sagernet/sing-anytls"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
)

func WebSocket(ctx context.Context, raw net.Conn, url string) (net.Conn, error) {
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		return nil, err
	}
	return websocket.NetConn(ctx, c, websocket.MessageBinary), nil
}

func WebSocketEvents(ctx context.Context, w http.ResponseWriter, r *http.Request, done <-chan struct{}, events ...string) error {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return err
	}
	defer c.CloseNow()
	for _, event := range events {
		if err := c.Write(ctx, websocket.MessageText, []byte(event)); err != nil {
			return err
		}
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	return nil
}

func VMess(raw net.Conn, dst netip.AddrPort, key string) (net.Conn, error) {
	c, err := vmess.NewClient(key, "aes-128-gcm", 0)
	if err != nil {
		return nil, err
	}
	return c.DialConn(raw, M.SocksaddrFromNetIP(dst))
}
func Socks(raw net.Conn, dst netip.AddrPort, username, password string) error {
	_, err := socks.ClientHandshake5(raw, 1, M.SocksaddrFromNetIP(dst), username, password)
	return err
}
func Trojan(raw net.Conn, dst netip.AddrPort, key string) error {
	sum := sha256.Sum224([]byte(key))
	if _, err := raw.Write([]byte(hex.EncodeToString(sum[:]) + "\r\n\x01")); err != nil {
		return err
	}
	if err := M.SocksaddrSerializer.WriteAddrPort(raw, M.SocksaddrFromNetIP(dst)); err != nil {
		return err
	}
	_, err := raw.Write([]byte("\r\n"))
	return err
}
func AnyTLS(ctx context.Context, raw net.Conn, dst netip.AddrPort, key string) (net.Conn, func(), error) {
	c, err := anytls.NewClient(anytls.ClientOptions{Password: key, Logger: logger.NOP(), DisableReuse: true, IdleSessionTimeout: time.Minute, IdleSessionCheckInterval: time.Minute, DialOut: func(context.Context) (net.Conn, error) { return raw, nil }})
	if err != nil {
		return nil, nil, err
	}
	conn, err := c.DialContext(ctx, M.SocksaddrFromNetIP(dst))
	return conn, func() { c.Close() }, err
}
func Mieru(ctx context.Context, addr, dst netip.AddrPort, username, password, transport string) (net.Conn, func(), error) {
	c := client.NewClient()
	ip, port, name := addr.Addr().String(), int32(addr.Port()), "test"
	proto := pb.TransportProtocol_TCP
	if transport == "udp" {
		proto = pb.TransportProtocol_UDP
	}
	cfg := &pb.ClientProfile{ProfileName: &name, User: &pb.User{Name: &username, Password: &password}, Servers: []*pb.ServerEndpoint{{IpAddress: &ip, PortBindings: []*pb.PortBinding{{Port: &port, Protocol: &proto}}}}}
	if err := c.Store(&client.ClientConfig{Profile: cfg}); err != nil {
		return nil, nil, err
	}
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	conn, err := c.DialContext(ctx, net.TCPAddrFromAddrPort(dst))
	return conn, func() { c.Stop() }, err
}
