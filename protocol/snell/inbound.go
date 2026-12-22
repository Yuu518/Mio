package snell

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"

	"mio/adapter"
	"mio/option"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in option.Inbound) (adapter.Credentials, error) {
	if in.ServerKeyFile != "" {
		return adapter.Credentials{}, errors.New("unexpected server-key-file")
	}
	c, err := adapter.ReadUsers(in)
	if err == nil && in.Authentication == "userkey" {
		c.ServerKey, err = adapter.ReadSecret(in.PSK)
	}
	return c, err
}

type quicService interface {
	singbridge.Service
	ParseQUICProxyInit([]byte) (*snell.QUICProxySession, []byte, error)
}

type panelState struct {
	usage    *activity
	v5       *snellv5.Service
	profiles profiles
}

func (Adapter) New(in option.Inbound, cred adapter.Credentials, handle adapter.Handle) (*adapter.Server, error) {
	return newServer(in, cred, handle, panelState{}, new(quicSessions))
}

func newServer(in option.Inbound, cred adapter.Credentials, handle adapter.Handle, previous panelState, sessions *quicSessions) (*adapter.Server, error) {
	if in.TLS != nil || in.Method != "" {
		return nil, errors.New("invalid Snell options")
	}
	ids, values, err := cred.List(nil)
	if err != nil {
		return nil, err
	}
	var usage *activity
	if in.Authentication == "psk" && cred.Users == nil {
		usage = previous.usage.update(cred, ids, values)
	}
	state := panelState{usage: usage}
	keys := make([][]byte, len(values))
	for i, s := range values {
		keys[i] = []byte(s)
	}
	h := singbridge.Handler{Handle: handle}
	if usage != nil && handle.Stream != nil {
		h.Stream = func(ctx context.Context, id int64, c net.Conn, dst adapter.Destination) error {
			recordActivity(ctx, id)
			return handle.Stream(ctx, id, c, dst)
		}
	}
	if handle.Packet != nil {
		h.Packet = func(ctx context.Context, id int64, src netip.Addr, local adapter.Datagrams) error {
			recordActivity(ctx, id)
			return handle.Packet(ctx, id, src, packetStream(local))
		}
	}
	auth := snell.MultiUserAuthenticationPSK
	psk := []byte(cred.ServerKey)
	switch in.Authentication {
	case "psk":
		if len(psk) != 0 || in.PSK != "" {
			return nil, errors.New("independent PSK mode does not use a shared PSK")
		}
	case "userkey":
		if len(psk) == 0 {
			return nil, errors.New("userkey mode needs shared PSK")
		}
		auth = snell.MultiUserAuthenticationUserKey
	case "":
		if len(ids) != 1 || in.UserID != ids[0] || len(psk) > 0 {
			return nil, errors.New("Snell single-psk requires one user with a psk-file")
		}
		psk = keys[0]
	default:
		return nil, errors.New("invalid Snell authentication mode")
	}
	udp := in.Allows("udp") && handle.Packet != nil
	var v5 quicService
	if in.Version == 5 || in.Version == 6 && udp {
		mode, e := snell.ParseObfsMode(in.Obfs)
		if e != nil {
			return nil, e
		}
		opts := snellv5.ServiceOptions{PSK: psk, ObfsMode: mode, MultiUserAuthentication: auth, Handler: h}
		if in.UserID != 0 {
			v5, err = snellv5.NewService(opts)
		} else {
			svc, e := snellv5.NewMultiService[int64](opts)
			if e != nil {
				return nil, e
			}
			if usage != nil && in.Version == 5 {
				if previous.v5 != nil {
					svc.Service = previous.v5
				}
				state.v5 = svc.Service
			}
			err = svc.UpdateUsers(ids, keys)
			v5 = svc
		}
		if err != nil {
			return nil, err
		}
	}
	var service singbridge.Service
	switch in.Version {
	case 5:
		if in.Mode != "" || in.Obfs != "" && in.Obfs != "none" && in.Obfs != "http" && in.Obfs != "tls" {
			return nil, errors.New("invalid Snell v5 configuration")
		}
		service = v5
	case 6:
		if in.Obfs != "" || in.Mode != "" && in.Mode != "default" && in.Mode != "unshaped" {
			return nil, errors.New("invalid Snell v6 configuration")
		}
		mode, e := snellv6.ParseMode(in.Mode)
		if e != nil {
			return nil, e
		}
		opts := snellv6.ServerOptions{PSK: psk, Mode: mode, MultiUserAuthentication: auth, Handler: h}
		if in.UserID != 0 {
			service, err = snellv6.NewService(opts)
		} else if usage != nil && mode == snellv6.ModeDefault {
			service, state.profiles, err = previous.profiles.update(opts, ids, keys)
		} else {
			svc, e := snellv6.NewMultiService[int64](opts)
			if e != nil {
				return nil, e
			}
			err = svc.UpdateUsers(ids, keys)
			service = svc
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("Snell version must be 5 or 6")
	}
	server := singbridge.WrapUser(service, in.UserID)
	if udp {
		proxy := &quicProxy{sessions: sessions, service: v5, single: in.UserID, handle: h.Handle, usage: usage}
		if in.Authentication == "psk" {
			proxy.users = cred
		}
		server.Packet = proxy.packet
	}
	serve := server.TCP
	start := newV5Reader
	if in.Version == 6 {
		start = newUnshapedReader
	}
	server.TCP = func(ctx context.Context, c net.Conn) error {
		if usage != nil {
			ctx = context.WithValue(ctx, activityKey{}, usage)
		}
		if in.Version == 6 && in.Mode != "unshaped" {
			return serve(ctx, &recordConn{singbridge.NewFrameConn(c)})
		}
		input := singbridge.NewFrameConn(c)
		if start != nil && (in.Obfs == "" || in.Obfs == "none") {
			return serve(ctx, &uploadConn{BufferedConn: input, start: start})
		}
		return serve(ctx, input)
	}
	shaped := in.Version == 6 && in.Mode != "unshaped"
	if in.Version == 5 {
		server.TCPFrameSize = snell.MaxPayloadLen
	} else if !shaped {
		server.TCPFrameSize = math.MaxUint16
	}
	server.Connected = func(local, remote net.Conn) (net.Conn, error) {
		return bufferedRecords(local, remote, shaped)
	}
	if usage != nil {
		server.Rekey = func(next adapter.Credentials) (*adapter.Server, error) {
			return newServer(in, next, handle, state, sessions)
		}
	}
	return server, nil
}
