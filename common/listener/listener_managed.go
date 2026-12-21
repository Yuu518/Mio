package listener

import (
	"mio/adapter"
)

func ListenManaged(service *adapter.Server, host adapter.Host) (*Port, error) {
	l, err := service.Managed(host)
	if err != nil {
		return nil, err
	}
	return &Port{Listener: l, done: make(chan struct{})}, nil
}
