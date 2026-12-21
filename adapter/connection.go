package adapter

import (
	"context"
	"net/netip"
)

type Destination struct {
	IP     netip.Addr
	Domain string
	Port   uint16
}

type sourcePortKey struct{}

func WithSourcePort(ctx context.Context, port uint16) context.Context {
	if port == 0 {
		return ctx
	}
	return context.WithValue(ctx, sourcePortKey{}, port)
}

func SourcePort(ctx context.Context) uint16 {
	port, _ := ctx.Value(sourcePortKey{}).(uint16)
	return port
}

type Datagrams interface {
	ReadFrom([]byte) (int, string, error)
	WriteTo([]byte, string) (int, error)
	Close() error
}
