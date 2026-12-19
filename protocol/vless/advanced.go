package vless

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/buf"
	xn "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	xp "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xr "github.com/xtls/xray-core/core/runtime"
	vl "github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"

	"mio/config"
	"mio/protocol"
)

func parseDecryption(raw string) (*inbound.Config, error) {
	c := new(inbound.Config)
	if raw == "" || raw == "none" {
		return c, nil
	}
	invalid := errors.New("invalid VLESS decryption configuration")
	parts := strings.Split(raw, ".")
	if len(parts) < 4 || len(parts) > 32 || parts[0] != "mlkem768x25519plus" {
		return nil, invalid
	}
	switch parts[1] {
	case "native":
	case "xorpub":
		c.XorMode = 1
	case "random":
		c.XorMode = 2
	default:
		return nil, invalid
	}
	a, b, ranged := strings.Cut(strings.TrimSuffix(parts[2], "s"), "-")
	var err error
	c.SecondsFrom, err = strconv.ParseInt(a, 10, 32)
	if err != nil || c.SecondsFrom < 0 || c.SecondsFrom > 86400 {
		return nil, invalid
	}
	if ranged {
		c.SecondsTo, err = strconv.ParseInt(b, 10, 32)
		if err != nil || c.SecondsTo <= c.SecondsFrom || c.SecondsTo > 86400 {
			return nil, invalid
		}
	}
	i := 3
	for i < len(parts) && len(parts[i]) < 20 {
		nums := strings.Split(parts[i], "-")
		if len(nums) != 3 {
			return nil, invalid
		}
		for j, n := range nums {
			v, e := strconv.ParseUint(n, 10, 16)
			if e != nil || j == 0 && v > 100 || (i-3)%2 == 1 && v > 5000 {
				return nil, invalid
			}
		}
		i++
	}
	if i == len(parts) {
		return nil, invalid
	}
	c.Padding = strings.Join(parts[3:i], ".")
	var lengths, gaps [][3]int
	if encryption.ParsePadding(c.Padding, &lengths, &gaps) != nil {
		return nil, invalid
	}
	for _, s := range parts[i:] {
		key, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || len(key) != 32 && len(key) != 64 {
			return nil, invalid
		}
	}
	c.Decryption = strings.Join(parts[i:], ".")
	return c, nil
}

func advanced(in config.Inbound, ids []int64, keys []string, h protocol.Handle) (*protocol.Server, error) {
	cfg, err := parseDecryption(in.Decryption)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, key := range keys {
		routeID := key[:14] + key[18:]
		if seen[routeID] {
			return nil, errors.New("ambiguous VLESS routing UUID")
		}
		seen[routeID] = true
		account := &vl.Account{Id: key, Flow: in.Flow}
		cfg.Users = append(cfg.Users, &xp.User{Email: strconv.FormatInt(ids[i], 10), Account: serial.ToTypedMessage(account)})
	}
	var mu sync.Mutex
	var service *inbound.Handler
	retired := false
	acquire := func() (*inbound.Handler, error) {
		mu.Lock()
		defer mu.Unlock()
		if retired {
			return nil, net.ErrClosed
		}
		if service != nil {
			return service, nil
		}
		ctx := xr.ContextWithInstance(context.Background(), &xr.Instance{Policy: new(policy.Instance)})
		ctx = proxyman.ContextWithHandler(ctx, &proxyman.AlwaysOnInboundHandler{StreamSettings: &internet.MemoryStreamConfig{ProtocolName: in.Transport}})
		svc, err := inbound.New(ctx, cfg)
		if err == nil {
			service = svc
		}
		return svc, err
	}
	return &protocol.Server{TCP: func(ctx context.Context, c net.Conn) error {
		svc, err := acquire()
		if err != nil {
			return err
		}
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Source: xn.DestinationFromAddr(c.RemoteAddr()), Conn: c})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
		ctx = session.ContextWithContent(ctx, new(session.Content))
		return svc.Process(ctx, xn.Network_TCP, c, dispatcher{h, c})
	}, Retire: func() {
		mu.Lock()
		defer mu.Unlock()
		retired = true
		if service != nil {
			service.Close()
		}
	}}, nil
}

type dispatcher struct {
	protocol.Handle
	raw net.Conn
}

func (d dispatcher) Dispatch(context.Context, xn.Destination) (*buf.Link, error) {
	return nil, errors.New("unexpected VLESS dispatch")
}
func (d dispatcher) DispatchLink(ctx context.Context, dest xn.Destination, link *buf.Link) error {
	in := session.InboundFromContext(ctx)
	if in == nil || in.User == nil {
		return errors.New("missing VLESS identity")
	}
	id, err := strconv.ParseInt(in.User.Email, 10, 64)
	if err != nil || id <= 0 {
		return errors.New("invalid VLESS identity")
	}
	dst := protocol.Destination{Port: uint16(dest.Port)}
	if dest.Address.Family().IsDomain() {
		dst.Domain = dest.Address.Domain()
	} else {
		ip, _ := netip.AddrFromSlice(dest.Address.IP())
		dst.IP = ip.Unmap()
	}
	input := cnc.ConnectionOutputMulti(link.Reader)
	if dest.Network == xn.Network_UDP {
		input = cnc.ConnectionOutputMultiUDP(link.Reader)
	}
	c := cnc.NewConnection(input, cnc.ConnectionInputMulti(link.Writer), cnc.ConnectionLocalAddr(d.raw.LocalAddr()), cnc.ConnectionRemoteAddr(d.raw.RemoteAddr()))
	if dest.Network == xn.Network_UDP {
		packets := &datagrams{Conn: c, addr: dest.NetAddr()}
		packets.close = sync.OnceFunc(func() { c.Close(); d.raw.SetDeadline(time.Now()) })
		return d.Packet(ctx, id, config.Host(d.raw.RemoteAddr()), packets)
	}
	return d.Stream(ctx, id, &stream{c, d.raw}, dst)
}

type stream struct {
	net.Conn
	raw net.Conn
}

func (c *stream) SetDeadline(t time.Time) error { return c.raw.SetDeadline(t) }

type datagrams struct {
	net.Conn
	addr  string
	close func()
}

func (p *datagrams) Close() error { p.close(); return nil }
func (p *datagrams) ReadFrom(b []byte) (int, string, error) {
	n, err := p.Read(b)
	return n, p.addr, err
}
func (p *datagrams) WriteTo(b []byte, _ string) (int, error) { return p.Write(b) }
