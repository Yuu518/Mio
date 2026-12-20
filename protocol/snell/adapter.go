package snell

import (
	"errors"
	"math"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"

	"mio/config"
	"mio/protocol"
	"mio/protocol/singbridge"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	if in.ServerKeyFile != "" {
		return protocol.Credentials{}, errors.New("unexpected server-key-file")
	}
	c, err := protocol.ReadUsers(in)
	if err == nil && in.Authentication == "userkey" {
		c.ServerKey, err = protocol.ReadSecret(in.PSK)
	}
	return c, err
}

type multiService interface {
	singbridge.Service
	UpdateUsers([]int64, [][]byte) error
}

func (Adapter) New(in config.Inbound, cred protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	if in.TLS != nil || in.Method != "" {
		return nil, errors.New("invalid Snell options")
	}
	ids, values, err := cred.List(nil)
	if err != nil {
		return nil, err
	}
	keys := make([][]byte, len(values))
	for i, s := range values {
		keys[i] = []byte(s)
	}
	h := singbridge.Handler{Handle: handle}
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
	wrap := func(svc singbridge.Service) *protocol.Server {
		server := singbridge.WrapUser(svc, in.UserID)
		if in.Version == 5 {
			server.TCPFrameSize = snell.MaxPayloadLen
		} else if in.Mode == "unshaped" {
			server.TCPFrameSize = math.MaxUint16
		}
		return server
	}
	var service multiService
	switch in.Version {
	case 5:
		if in.Mode != "" || in.Obfs != "" && in.Obfs != "none" && in.Obfs != "http" && in.Obfs != "tls" {
			return nil, errors.New("invalid Snell v5 configuration")
		}
		mode, e := snell.ParseObfsMode(in.Obfs)
		if e != nil {
			return nil, e
		}
		opts := snellv5.ServiceOptions{PSK: psk, ObfsMode: mode, MultiUserAuthentication: auth, Handler: h}
		if in.UserID != 0 {
			svc, err := snellv5.NewService(opts)
			if err != nil {
				return nil, err
			}
			return wrap(svc), nil
		}
		service, err = snellv5.NewMultiService[int64](opts)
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
			svc, err := snellv6.NewService(opts)
			if err != nil {
				return nil, err
			}
			return wrap(svc), nil
		}
		service, err = snellv6.NewMultiService[int64](opts)
	default:
		return nil, errors.New("Snell version must be 5 or 6")
	}
	if err != nil {
		return nil, err
	}
	if err = service.UpdateUsers(ids, keys); err != nil {
		return nil, err
	}
	return wrap(service), nil
}
