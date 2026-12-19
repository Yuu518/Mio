package vless

import (
	"errors"

	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"

	"mio/adapter/identifier"
	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in, func(u config.User) string { return u.UUID })
}

func (Adapter) New(in config.Inbound, cred protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	if in.Decryption == "none" {
		in.Decryption = ""
	}
	if in.TLS == nil && in.Reality == nil && in.Decryption == "" && in.Transport != "xhttp" && in.Transport != "mkcp" {
		return nil, errors.New("VLESS requires TLS, REALITY or decryption")
	}
	if in.Version != 0 || in.Mode != "" || in.Authentication != "" || in.Obfs != "" || in.Method != "" || cred.ServerKey != "" {
		return nil, errors.New("unexpected VLESS options")
	}
	handle, err := singbridge.Multiplex(in.Mux, handle)
	if err != nil {
		return nil, err
	}
	ids, values, err := cred.List(identifier.Normalize)
	if err != nil {
		return nil, err
	}
	if in.Flow != "" && in.Flow != vless.FlowVision {
		return nil, errors.New("unsupported VLESS flow")
	}
	if in.Decryption != "" || in.Reality != nil && in.Flow != "" {
		return advanced(in, ids, values, handle)
	}
	service := vless.NewService[int64](logger.NOP(), singbridge.Handler{Handle: handle})
	flows := make([]string, len(ids))
	for i := range flows {
		flows[i] = in.Flow
	}
	service.UpdateUsers(ids, values, flows)
	return singbridge.Wrap(service), nil
}
