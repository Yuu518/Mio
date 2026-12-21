package shadowsocks

import (
	"errors"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"

	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}

func (Adapter) New(in config.Inbound, cred protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	if in.TLS != nil && in.Transport != "ws" || in.Mode != "" || in.Obfs != "" || in.Authentication != "" || in.Version != 0 {
		return nil, errors.New("unexpected Shadowsocks options")
	}
	_, size := protocol.SS2022Method(in.Method)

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
		return &protocol.Server{TCP: method.server(ids, keys, h), TCPFrameSize: shadowaead.MaxPacketSize, Packet: d.packet}, nil
	}
	if cred.ServerKey == "" && (len(in.Users) != 1 || len(ids) != 1) {
		return nil, errors.New("SS2022 requires a server key unless there is exactly one local user")
	}
	s, err := newService2022(size, cred.ServerKey, ids, values, handle)
	if err != nil {
		return nil, err
	}
	return &protocol.Server{TCP: s.stream, TCPFrameSize: ss.MaxPacketSize, Packet: s.packet, Retire: s.retire}, nil
}
