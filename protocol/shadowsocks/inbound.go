package shadowsocks

import (
	"errors"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"

	"mio/adapter"
	"mio/option"
)

type Adapter struct{}

func (Adapter) Read(in option.Inbound) (adapter.Credentials, error) {
	return adapter.ReadUsers(in)
}

func (Adapter) New(in option.Inbound, cred adapter.Credentials, handle adapter.Handle) (*adapter.Server, error) {
	if in.TLS != nil && in.Transport != "ws" || in.Mode != "" || in.Obfs != "" || in.Authentication != "" || in.Version != 0 {
		return nil, errors.New("unexpected Shadowsocks options")
	}
	_, size := adapter.SS2022Method(in.Method)

	ids, values, err := cred.List(nil)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		if cred.ServerKey != "" {
			return nil, errors.New("unexpected Shadowsocks server key")
		}
		method, err := classicMethod(in.Method)
		if err != nil {
			return nil, err
		}
		keys := make([][]byte, len(values))
		for i, value := range values {
			keys[i] = shadowsocks.Key([]byte(value), method.size)
		}
		d := new(dispatcher)
		h := d.handler(handle)
		if len(ids) == 1 {
			d.single = ids[0]
			d.service, err = shadowaead.NewService(in.Method, keys[0], "", 120, h)
			if err != nil {
				return nil, err
			}
		} else {
			service, err := shadowaead.NewMultiService[int64](in.Method, 120, h)
			if err != nil {
				return nil, err
			}
			if err = service.UpdateUsers(ids, keys); err != nil {
				return nil, err
			}
			d.service = service
		}
		return &adapter.Server{TCP: method.server(ids, keys, h), TCPFrameSize: shadowaead.MaxPacketSize, Packet: d.packet}, nil
	}
	if cred.ServerKey == "" && (len(in.Users) != 1 || len(ids) != 1) {
		return nil, errors.New("SS2022 requires a server key unless there is exactly one local user")
	}
	s, err := newService2022(size, cred.ServerKey, ids, values, handle)
	if err != nil {
		return nil, err
	}
	return &adapter.Server{TCP: s.stream, TCPFrameSize: ss.MaxPacketSize, Packet: s.packet, Retire: s.retire}, nil
}
