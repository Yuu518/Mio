package anytls

import (
	"errors"
	"math"

	"github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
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
	users := make([]anytls.User, len(ids))
	names := make(map[string]int64, len(ids))
	for i, id := range ids {
		users[i] = anytls.User{Name: keys[i], Password: keys[i]}
		names[keys[i]] = id
	}
	scheme := padding.DefaultPaddingScheme
	if len(in.Padding) > 0 {
		scheme = []byte(in.Padding)
	}
	svc, err := anytls.NewService(anytls.ServiceConfig{Users: users, Logger: logger.NOP(), Handler: singbridge.Handler{Handle: h, Names: names}, PaddingScheme: scheme})
	if err != nil {
		return nil, err
	}
	server := singbridge.Wrap(svc)
	server.Connected = singbridge.LargeBufferConnected
	server.TCPFrameSize = math.MaxUint16
	return server, nil
}
