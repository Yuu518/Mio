package vmess

import (
	"errors"

	vmess "github.com/sagernet/sing-vmess"

	"mio/adapter/identifier"
	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if c.ServerKey != "" || in.Method != "" || in.Authentication != "" || in.Version != 0 || in.Obfs != "" || in.Mode != "" {
		return nil, errors.New("invalid VMess options")
	}
	h, err := singbridge.Multiplex(in.Mux, h)
	if err != nil {
		return nil, err
	}
	ids, keys, err := c.List(identifier.Normalize)
	if err != nil {
		return nil, err
	}
	svc := vmess.NewService[int64](singbridge.Handler{Handle: h})
	if err = svc.UpdateUsers(ids, keys, make([]int, len(ids))); err != nil {
		return nil, err
	}
	server := singbridge.Wrap(svc)
	server.TCPFrameSize = vmess.WriteChunkSize
	return server, nil
}
