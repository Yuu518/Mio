package mio

import (
	"context"

	"mio/adapter"
	"mio/option"
	"mio/server"
)

type Server = server.Server

func Check(c option.Options, lookup adapter.Lookup) error {
	return server.Check(c, lookup)
}

func Start(c option.Options, lookup adapter.Lookup) (*Server, error) {
	return server.Start(c, lookup)
}

func StartContext(parent context.Context, c option.Options, lookup adapter.Lookup) (*Server, error) {
	return server.StartContext(parent, c, lookup)
}
