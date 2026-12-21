package listener

import (
	"context"
	"crypto/tls"
	"net"

	"mio/option"
	"mio/transport/sip003"
	"mio/transport/xtransport"
)

func ListenTCP(ctx context.Context, addr string, plugin *option.Plugin, layer *xtransport.Transport, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (net.Listener, error) {
	var ln net.Listener
	var err error
	if plugin != nil {
		ln, err = sip003.Listen(ctx, addr, *plugin)
	} else if layer.Listener() {
		ln, err = layer.Listen(ctx, addr, certificate)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	return ln, err
}
