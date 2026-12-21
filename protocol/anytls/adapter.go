package anytls

import (
	"errors"
	"math"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing/common/logger"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}
func (Adapter) New(in config.Inbound, c protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil || c.ServerKey != "" {
		return nil, errors.New("AnyTLS requires TLS and user passwords")
	}
	ids, keys, err := c.List(nil)
	if err != nil {
		return nil, err
	}
	svc, err := anytls.NewMultiService[int64](anytls.ServiceOptions{Logger: logger.NOP(), Handler: singbridge.Handler{Handle: h}, PaddingScheme: []byte(in.Padding)})
	if err != nil {
		return nil, err
	}
	if err := svc.UpdateUsers(ids, keys); err != nil {
		return nil, err
	}
	server := singbridge.Wrap(svc)
	server.Connected = singbridge.LargeBufferConnected
	server.TCPFrameSize = math.MaxUint16
	return server, nil
}
